//! End-to-end tests for the whole AnyMail pipeline.
//!
//! These exercise real components across crate boundaries instead of unit
//! mocking:
//!
//! 1. inbound SMTP over TCP → maildir + SQLite metadata + attachment offload,
//!    then outbound enqueue → queue worker → transport;
//! 2. the queue's retry/backoff → bounce state machine on real SQLite;
//! 3. STARTTLS (RFC 3207) with a real certificate and a real TLS handshake;
//! 4. the `anymail` binary as a black box (`check-config`, `gen-dkim-key`,
//!    `accounts`).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anymail_core::config::{QueueConfig, SmtpConfig, StoreConfig};
use anymail_core::queue::{MailTransport, OutboundQueue, QueuePayload, QueueStats, QueueWorker};
use anymail_core::{LoginThrottle, Mail, Receipt};
use anymail_imap::{ImapContext, ImapOptions, ImapServer};
use anymail_send::SendError;
use anymail_smtp::server::{tls_acceptor, SmtpServer};
use anymail_smtp::session::{SessionConfig, SessionContext};
use anymail_smtp::submission::{SubmissionConfig, SubmissionContext, SubmissionServer};
use anymail_smtp::{MailHandler, ReceivePolicy};
use anymail_store::{build_attachment_store, Database, MaildirWriter, ReceivedMessage};
use base64::Engine as _;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::oneshot;

// ---------------------------------------------------------------------------
// Shared fixtures
// ---------------------------------------------------------------------------

/// A minimal SMTP client that works over both plain TCP and TLS.
struct Client<S> {
    io: BufReader<S>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Client<S> {
    fn new(io: S) -> Self {
        Self {
            io: BufReader::new(io),
        }
    }

    async fn send(&mut self, line: &str) {
        self.io
            .get_mut()
            .write_all(format!("{line}\r\n").as_bytes())
            .await
            .unwrap();
        self.io.get_mut().flush().await.unwrap();
    }

    /// Reads one (possibly multi-line) reply.
    async fn reply(&mut self) -> Vec<String> {
        let mut lines = Vec::new();
        loop {
            let mut line = String::new();
            let n = self.io.read_line(&mut line).await.unwrap();
            if n == 0 {
                break;
            }
            let trimmed = line.trim_end().to_string();
            let last = trimmed.as_bytes().get(3) == Some(&b' ');
            lines.push(trimmed);
            if last {
                break;
            }
        }
        lines
    }

    async fn expect(&mut self, code: &str) -> Vec<String> {
        let lines = self.reply().await;
        assert!(
            lines.first().map(|l| l.starts_with(code)).unwrap_or(false),
            "expected {code}, got {lines:?}"
        );
        lines
    }

    async fn ehlo(&mut self) -> Vec<String> {
        self.send("EHLO client.test").await;
        self.expect("250").await
    }

    /// Runs MAIL/RCPT/DATA for one message.
    async fn deliver(&mut self, raw: &str) {
        self.send("MAIL FROM:<sender@example.com>").await;
        self.expect("250").await;
        self.send("RCPT TO:<alice@example.com>").await;
        self.expect("250").await;
        self.send("DATA").await;
        self.expect("354").await;
        for line in raw.trim_end_matches("\r\n").split("\r\n") {
            // RFC 5321 §4.5.2 dot-stuffing.
            let line = if line.starts_with('.') {
                format!(".{line}")
            } else {
                line.to_string()
            };
            self.send(&line).await;
        }
        self.send(".").await;
        self.expect("250").await;
    }

    async fn quit(&mut self) {
        self.send("QUIT").await;
        self.expect("221").await;
    }

    fn into_inner(self) -> S {
        self.io.into_inner()
    }
}

/// Builds the receiving stack (handler + session context) used by the tests.
fn session_context(
    dir: &Path,
    db: Arc<Database>,
    smtp: SmtpConfig,
    tls_offered: bool,
) -> Arc<SessionContext> {
    let store_cfg = StoreConfig {
        maildir: dir.to_path_buf(),
        attachment_store: "local".into(),
        attachment_threshold: 64,
        ..StoreConfig::default()
    };
    let attachments = build_attachment_store(&store_cfg).unwrap();
    let handler = Arc::new(MailHandler::new(
        Arc::clone(&db),
        MaildirWriter::new(dir),
        attachments,
        store_cfg.attachment_threshold,
        0,
    ));
    Arc::new(SessionContext {
        config: SessionConfig {
            policy: Arc::new(ReceivePolicy::new(smtp, "mail.example.com")),
            tls_offered,
        },
        handler,
        db,
        spf: None,
        auth: None,
    })
}

fn local_policy() -> SmtpConfig {
    SmtpConfig {
        local_domains: vec!["example.com".into()],
        greylist: false,
        max_message_size: 1024 * 1024,
        ..SmtpConfig::default()
    }
}

/// A multipart message with a base64 attachment.
fn mime_message(attachment: &[u8]) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(attachment);
    format!(
        "From: sender@example.com\r\n\
         To: alice@example.com\r\n\
         Subject: Full flow\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=\"BOUNDARY\"\r\n\
         \r\n\
         --BOUNDARY\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         \r\n\
         hello from the full flow test\r\n\
         --BOUNDARY\r\n\
         Content-Type: application/octet-stream\r\n\
         Content-Disposition: attachment; filename=\"payload.bin\"\r\n\
         Content-Transfer-Encoding: base64\r\n\
         \r\n\
         {encoded}\r\n\
         --BOUNDARY--\r\n"
    )
}

fn outbound_mail() -> Mail {
    Mail {
        from: "you@example.com".into(),
        from_alias: None,
        to: vec!["them@remote.org".into()],
        subject: "outbound".into(),
        text: Some("hello from the queue".into()),
        html: None,
    }
}

/// Spawns a server and returns its address plus a shutdown sender.
async fn spawn_server(
    ctx: Arc<SessionContext>,
    tls: Option<tokio_rustls::TlsAcceptor>,
) -> (SocketAddr, oneshot::Sender<()>, tokio::task::JoinHandle<()>) {
    let server = SmtpServer::bind("127.0.0.1:0", ctx, tls).await.unwrap();
    let addr = server.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let task = tokio::spawn(server.run(async move {
        let _ = rx.await;
    }));
    (addr, tx, task)
}

async fn stop_server(tx: oneshot::Sender<()>, task: tokio::task::JoinHandle<()>) {
    let _ = tx.send(());
    let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
}

// ---------------------------------------------------------------------------
// Queue worker transport double
// ---------------------------------------------------------------------------

/// Transport that records deliveries, or always fails with a retryable error.
struct RecordingTransport {
    fail_retryable: bool,
    attempts: AtomicU32,
    delivered: Mutex<Vec<QueuePayload>>,
}

impl RecordingTransport {
    fn new(fail_retryable: bool) -> Self {
        Self {
            fail_retryable,
            attempts: AtomicU32::new(0),
            delivered: Mutex::new(Vec::new()),
        }
    }
}

/// A transient failure, expressed in the variant of the compiled backend.
fn retryable_error() -> SendError {
    #[cfg(feature = "backend-direct")]
    {
        SendError::Delivery {
            host: "mx.remote.org".into(),
            message: "451 temporary failure".into(),
        }
    }
    #[cfg(feature = "backend-directmail")]
    {
        SendError::Dm(aliyun_dm::DmError::Api {
            http_status: 500,
            code: Some("Throttling".into()),
            message: "slow down".into(),
            request_id: None,
        })
    }
}

impl MailTransport for RecordingTransport {
    async fn deliver(&self, payload: &QueuePayload) -> Result<Receipt, SendError> {
        self.attempts.fetch_add(1, Ordering::Relaxed);
        if self.fail_retryable {
            return Err(retryable_error());
        }
        self.delivered.lock().unwrap().push(payload.clone());
        Ok(Receipt {
            backend: "test",
            ..Receipt::default()
        })
    }
}

fn queue_cfg() -> QueueConfig {
    QueueConfig {
        max_attempts: 3,
        backoff_base_secs: 1,
        backoff_max_secs: 1,
        poll_interval_secs: 1,
        batch_size: 8,
        bounce_from: None,
        delivery_timeout_secs: 120,
        lease_secs: 600,
        dead_retention_secs: 7 * 24 * 3600,
    }
}

// ---------------------------------------------------------------------------
// 1. Inbound → storage → outbound queue → delivery
// ---------------------------------------------------------------------------

#[tokio::test]
async fn inbound_message_is_stored_and_outbound_queue_delivers() {
    let dir = tempfile::tempdir().unwrap();
    let db = Arc::new(Database::open_in_memory().unwrap());
    let ctx = session_context(dir.path(), Arc::clone(&db), local_policy(), false);
    let (addr, stop_tx, task) = spawn_server(ctx, None).await;

    let payload = b"full-flow-attachment-payload".repeat(20);
    let stream = TcpStream::connect(addr).await.unwrap();
    let mut client = Client::new(stream);
    client.expect("220").await;
    client.ehlo().await;
    client.deliver(&mime_message(&payload)).await;
    client.quit().await;
    drop(client);
    stop_server(stop_tx, task).await;

    // -- storage side: metadata, maildir file and offloaded attachment -----
    let messages = db.list_mailbox("alice@example.com", 10).unwrap();
    assert_eq!(messages.len(), 1, "one stored message expected");
    let msg = &messages[0];
    assert_eq!(msg.subject, "Full flow");
    assert_eq!(msg.sender, "sender@example.com");
    assert_eq!(msg.spf.as_deref(), Some("unknown"));
    assert!(msg.size as usize > mime_message(&payload).len());

    let raw = std::fs::read(&msg.maildir_path).unwrap();
    assert!(msg.maildir_path.contains("example.com/alice/new/"));
    let raw_text = String::from_utf8_lossy(&raw);
    assert!(
        raw_text.contains("Received: from client.test"),
        "{raw_text}"
    );
    assert!(
        raw_text.contains("Authentication-Results: mail.example.com; spf=unknown"),
        "{raw_text}"
    );
    assert!(raw_text.contains("hello from the full flow test"));

    assert_eq!(msg.attachments.len(), 1, "attachment must be offloaded");
    let attachment = &msg.attachments[0];
    assert_eq!(attachment.filename, "payload.bin");
    assert_eq!(attachment.size, payload.len() as u64);
    assert_eq!(std::fs::read(&attachment.uri).unwrap(), payload);

    // -- outbound side: enqueue, run the worker once, assert sent ----------
    db.enqueue(outbound_mail()).await.unwrap();
    let transport = Arc::new(RecordingTransport::new(false));
    let worker = QueueWorker::new(Arc::clone(&db), Arc::clone(&transport), queue_cfg());

    let outcome = worker.run_once().await.unwrap();
    assert_eq!(outcome.claimed, 1);
    assert_eq!(outcome.delivered, 1);
    assert_eq!(
        db.stats().await.unwrap(),
        QueueStats {
            pending: 0,
            sent: 1,
            dead: 0,
        }
    );

    let delivered = transport.delivered.lock().unwrap();
    assert_eq!(delivered.len(), 1);
    match &delivered[0] {
        QueuePayload::Mail(mail) => {
            assert_eq!(mail.subject, "outbound");
            assert_eq!(mail.to, vec!["them@remote.org".to_string()]);
            assert_eq!(mail.text.as_deref(), Some("hello from the queue"));
        }
        other => panic!("expected mail payload, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// 2. Retry with backoff, then bounce after the attempt budget
// ---------------------------------------------------------------------------

#[tokio::test]
async fn queue_retries_with_backoff_then_marks_dead() {
    let db = Arc::new(Database::open_in_memory().unwrap());
    db.enqueue(outbound_mail()).await.unwrap();

    let transport = Arc::new(RecordingTransport::new(true));
    let worker = QueueWorker::new(
        Arc::clone(&db),
        Arc::clone(&transport),
        QueueConfig {
            max_attempts: 2,
            backoff_base_secs: 1,
            backoff_max_secs: 1,
            ..queue_cfg()
        },
    );

    // First attempt fails transiently: the message stays pending.
    let first = worker.run_once().await.unwrap();
    assert_eq!(first.retried, 1);
    assert_eq!(first.dead, 0);
    let stats = db.stats().await.unwrap();
    assert_eq!(stats.pending, 1);
    assert_eq!(stats.sent, 0);
    assert_eq!(stats.dead, 0);

    // The backoff base is 1s, so the next scan may run after it elapses.
    tokio::time::sleep(Duration::from_millis(1100)).await;

    // Second attempt reaches max_attempts: permanent failure.
    let second = worker.run_once().await.unwrap();
    assert_eq!(second.dead, 1);
    assert_eq!(second.retried, 0);
    let stats = db.stats().await.unwrap();
    // The failed message is dead and a bounce back to the sender is pending.
    assert_eq!(stats.pending, 1);
    assert_eq!(stats.dead, 1);
    assert_eq!(transport.attempts.load(Ordering::Relaxed), 2);
}

// ---------------------------------------------------------------------------
// 3. STARTTLS end-to-end with a real TLS handshake
// ---------------------------------------------------------------------------

#[tokio::test]
async fn starttls_upgrade_accepts_mail() {
    use rustls::pki_types::ServerName;

    let dir = tempfile::tempdir().unwrap();

    // Self-signed certificate for `localhost`.
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");
    std::fs::write(&cert_path, certified.cert.pem()).unwrap();
    std::fs::write(&key_path, certified.key_pair.serialize_pem()).unwrap();
    let acceptor = tls_acceptor(&cert_path, &key_path).unwrap();

    let db = Arc::new(Database::open_in_memory().unwrap());
    let ctx = session_context(dir.path(), Arc::clone(&db), local_policy(), true);
    let (addr, stop_tx, task) = spawn_server(ctx, Some(acceptor)).await;

    // Plain phase: STARTTLS must be advertised.
    let stream = TcpStream::connect(addr).await.unwrap();
    let mut client = Client::new(stream);
    client.expect("220").await;
    let capabilities = client.ehlo().await;
    assert!(
        capabilities.iter().any(|l| l.contains("STARTTLS")),
        "{capabilities:?}"
    );
    client.send("STARTTLS").await;
    client.expect("220").await;

    // TLS phase: trust exactly the generated certificate.
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certified.cert.der().clone()).unwrap();
    let tls_config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_config));
    let server_name = ServerName::try_from("localhost".to_string()).unwrap();
    let tls_stream = connector
        .connect(server_name, client.into_inner())
        .await
        .expect("TLS handshake");

    // Session state must be reset after the handshake (RFC 3207 §4.2).
    let mut client = Client::new(tls_stream);
    client.ehlo().await;
    let raw = "From: sender@example.com\r\n\
               To: alice@example.com\r\n\
               Subject: Secure\r\n\
               \r\n\
               over TLS\r\n";
    client.deliver(raw).await;
    client.quit().await;
    drop(client);
    stop_server(stop_tx, task).await;

    let messages = db.list_mailbox("alice@example.com", 10).unwrap();
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].subject, "Secure");
}

// ---------------------------------------------------------------------------
// 3b. Submission: authenticated raw message → queue → transport
// ---------------------------------------------------------------------------

fn add_account(db: &Database, address: &str, password: &str) {
    use argon2::password_hash::SaltString;
    use argon2::{Argon2, PasswordHasher};

    let salt = SaltString::from_b64("ZnVsbC1mbG93LXNhbHQ").unwrap();
    let hash = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .unwrap()
        .to_string();
    db.upsert_account(address, &hash).unwrap();
}

#[tokio::test]
async fn submission_queues_raw_message_then_worker_delivers_it() {
    let db = Arc::new(Database::open_in_memory().unwrap());
    add_account(&db, "alice@example.com", "secret-password");

    let ctx = Arc::new(SubmissionContext {
        config: SubmissionConfig {
            max_message_size: 1024 * 1024,
            allow_plaintext_auth: true,
        },
        db: Arc::clone(&db),
        helo_domain: "mail.example.com".into(),
        tls_offered: false,
        throttle: Arc::new(LoginThrottle::default()),
    });
    let server = SubmissionServer::bind("127.0.0.1:0", ctx, None)
        .await
        .unwrap();
    let addr = server.local_addr().unwrap();
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let task = tokio::spawn(server.run(async move {
        let _ = stop_rx.await;
    }));

    let stream = TcpStream::connect(addr).await.unwrap();
    let mut client = Client::new(stream);
    client.expect("220").await;
    let capabilities = client.ehlo().await;
    assert!(
        capabilities
            .iter()
            .any(|line| line.contains("AUTH PLAIN LOGIN")),
        "{capabilities:?}"
    );

    let credentials =
        base64::engine::general_purpose::STANDARD.encode(b"\0alice@example.com\0secret-password");
    client.send(&format!("AUTH PLAIN {credentials}")).await;
    client.expect("235").await;
    client.send("MAIL FROM:<alice@example.com>").await;
    client.expect("250").await;
    client.send("RCPT TO:<bob@remote.org>").await;
    client.expect("250").await;
    client.send("DATA").await;
    client.expect("354").await;
    for line in [
        "From: alice@example.com",
        "To: bob@remote.org",
        "Subject: submitted",
        "",
        "hello over 587",
    ] {
        client.send(line).await;
    }
    client.send(".").await;
    let queued = client.expect("250").await;
    assert!(queued[0].contains("queued as"), "{queued:?}");
    client.quit().await;
    drop(client);
    stop_server(stop_tx, task).await;

    let transport = Arc::new(RecordingTransport::new(false));
    let worker = QueueWorker::new(Arc::clone(&db), Arc::clone(&transport), queue_cfg());
    let outcome = worker.run_once().await.unwrap();
    assert_eq!(outcome.delivered, 1);

    let delivered = transport.delivered.lock().unwrap();
    match &delivered[0] {
        QueuePayload::Raw { from, to, data } => {
            assert_eq!(from, "alice@example.com");
            assert_eq!(to, &vec!["bob@remote.org".to_string()]);
            let text = String::from_utf8_lossy(data);
            assert!(text.contains("Subject: submitted"), "{text}");
            assert!(text.contains("hello over 587"), "{text}");
        }
        other => panic!("expected raw payload, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// 3c. IMAP over TCP: login, select, fetch, store
// ---------------------------------------------------------------------------

struct ImapClient {
    reader: BufReader<tokio::io::ReadHalf<TcpStream>>,
    writer: tokio::io::WriteHalf<TcpStream>,
}

impl ImapClient {
    fn new(stream: TcpStream) -> Self {
        let (reader, writer) = tokio::io::split(stream);
        Self {
            reader: BufReader::new(reader),
            writer,
        }
    }

    async fn send(&mut self, line: &str) {
        self.writer
            .write_all(format!("{line}\r\n").as_bytes())
            .await
            .unwrap();
        self.writer.flush().await.unwrap();
    }

    async fn line(&mut self) -> String {
        let mut line = String::new();
        let read = self.reader.read_line(&mut line).await.unwrap();
        assert!(read > 0, "IMAP server closed the connection");
        line.trim_end().to_string()
    }

    async fn command(&mut self, line: &str) -> Vec<String> {
        let tag = line.split(' ').next().unwrap().to_string();
        self.send(line).await;
        let mut lines = Vec::new();
        loop {
            let line = self.line().await;
            let done = line.starts_with(&format!("{tag} "));
            lines.push(line);
            if done {
                return lines;
            }
        }
    }
}

#[tokio::test]
async fn imap_serves_inbox_over_tcp() {
    let dir = tempfile::tempdir().unwrap();
    let db = Arc::new(Database::open_in_memory().unwrap());
    add_account(&db, "alice@example.com", "secret-password");
    let maildir = Arc::new(MaildirWriter::new(dir.path()));
    let raw = "From: bob@remote.org\r\n\
               To: alice@example.com\r\n\
               Subject: Imap hello\r\n\
               \r\n\
               imap body\r\n";
    let path = maildir
        .deliver("alice@example.com", raw.as_bytes())
        .unwrap();
    db.insert_message(&ReceivedMessage {
        mailbox: "alice@example.com".into(),
        sender: "bob@remote.org".into(),
        subject: "Imap hello".into(),
        message_id: None,
        maildir_path: path.to_string_lossy().into_owned(),
        size: raw.len() as u64,
        spf: None,
        dkim: None,
        dmarc: None,
        attachments: Vec::new(),
        received_at: chrono::Utc::now().timestamp(),
    })
    .unwrap();

    let ctx = Arc::new(ImapContext {
        options: ImapOptions {
            max_append_size: 1024 * 1024,
            allow_plaintext_auth: true,
            tls_offered: false,
            helo_domain: "mail.example.com".into(),
        },
        db: Arc::clone(&db),
        maildir,
        throttle: Arc::new(LoginThrottle::default()),
    });
    let server = ImapServer::bind("127.0.0.1:0", ctx, None).await.unwrap();
    let addr = server.local_addr().unwrap();
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let task = tokio::spawn(server.run(async move {
        let _ = stop_rx.await;
    }));

    let mut client = ImapClient::new(TcpStream::connect(addr).await.unwrap());
    let greeting = client.line().await;
    assert!(greeting.starts_with("* OK"), "{greeting}");
    assert!(greeting.contains("IMAP4rev1"), "{greeting}");

    let lines = client
        .command("a1 LOGIN alice@example.com secret-password")
        .await;
    assert!(lines.last().unwrap().starts_with("a1 OK"), "{lines:?}");

    let lines = client.command("a2 SELECT INBOX").await;
    assert!(lines.iter().any(|line| line == "* 1 EXISTS"), "{lines:?}");

    let lines = client.command("a3 FETCH 1 (UID FLAGS RFC822.SIZE)").await;
    let fetch = &lines[0];
    assert!(fetch.contains("UID 1"), "{fetch}");
    assert!(fetch.contains("FLAGS ()"), "{fetch}");

    let lines = client.command("a4 STORE 1 +FLAGS (\\Seen)").await;
    assert!(
        lines.iter().any(|line| line.contains("\\Seen")),
        "{lines:?}"
    );
    let lines = client.command("a5 SEARCH SEEN").await;
    assert_eq!(lines[0], "* SEARCH 1");

    let lines = client.command("a6 LOGOUT").await;
    assert!(lines.last().unwrap().starts_with("a6 OK"), "{lines:?}");
    drop(client);
    stop_server(stop_tx, task).await;
}

// ---------------------------------------------------------------------------
// 4. CLI black box
// ---------------------------------------------------------------------------

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_anymail")
}

fn run_cli(args: &[&str]) -> std::process::Output {
    std::process::Command::new(binary())
        .args(args)
        .output()
        .expect("spawn anymail")
}

fn write_config(dir: &Path, backend: &str) -> PathBuf {
    let path = dir.join("anymail.toml");
    let maildir = dir.join("mail");
    let db_path = dir.join("anymail.db");
    let toml = format!(
        r#"
[server]
listen = "127.0.0.1:0"
helo_domain = "mail.example.com"

[send]
backend = "{backend}"

[send.directmail]
token = "test-token"
service_url = "http://127.0.0.1:8081/v1/send"

[smtp]
local_domains = ["example.com"]
greylist = false

[store]
maildir = "{}"
db_path = "{}"
attachment_store = "local"

[queue]
max_attempts = 2
backoff_base_secs = 1
backoff_max_secs = 1

[metrics]
listen = "127.0.0.1:0"
"#,
        maildir.display(),
        db_path.display()
    );
    std::fs::write(&path, toml).unwrap();
    path
}

#[test]
fn cli_check_config_keys_and_accounts() {
    let dir = tempfile::tempdir().unwrap();
    let config = write_config(dir.path(), anymail_send::BACKEND_NAME);
    let config_arg = config.to_string_lossy().into_owned();

    // check-config succeeds for the compiled backend.
    let output = run_cli(&["--config", &config_arg, "check-config"]);
    assert!(
        output.status.success(),
        "check-config failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("config OK"), "{stdout}");
    assert!(stdout.contains("example.com"), "{stdout}");

    // ...and fails when the config names the other backend.
    let other = if anymail_send::BACKEND_NAME == "direct" {
        "directmail"
    } else {
        "direct"
    };
    let other_dir = tempfile::tempdir().unwrap();
    let mismatched = write_config(other_dir.path(), other);
    let mismatched_arg = mismatched.to_string_lossy().into_owned();
    let output = run_cli(&["--config", &mismatched_arg, "check-config"]);
    assert!(!output.status.success(), "mismatched backend must fail");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("backend"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    // gen-dkim-key writes a PKCS#1 PEM with 0600 permissions.
    let key_path = dir.path().join("dkim.key");
    let key_arg = key_path.to_string_lossy().into_owned();
    let output = run_cli(&["--config", &config_arg, "gen-dkim-key", "--out", &key_arg]);
    assert!(
        output.status.success(),
        "gen-dkim-key failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let pem = std::fs::read_to_string(&key_path).unwrap();
    assert!(pem.starts_with("-----BEGIN RSA PRIVATE KEY-----"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&key_path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "DKIM key must be 0600");
    }

    // accounts add/list round-trips through SQLite.
    let output = run_cli(&[
        "--config",
        &config_arg,
        "accounts",
        "add",
        "alice@example.com",
        "--password",
        "correct-horse",
    ]);
    assert!(
        output.status.success(),
        "accounts add failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let output = run_cli(&["--config", &config_arg, "accounts", "list"]);
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("alice@example.com"));

    let db = Database::open(dir.path().join("anymail.db")).unwrap();
    assert!(db.account_exists("ALICE@example.com").unwrap());
}

#[test]
fn cli_backup_and_verify_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let config = write_config(dir.path(), anymail_send::BACKEND_NAME);
    let config_arg = config.to_string_lossy().into_owned();

    // One real message file plus its metadata row.
    let message_path = dir.path().join("mail/example.com/alice/new/1");
    std::fs::create_dir_all(message_path.parent().unwrap()).unwrap();
    std::fs::write(&message_path, b"Subject: hi\r\n\r\nbody").unwrap();
    {
        let db = Database::open(dir.path().join("anymail.db")).unwrap();
        db.insert_message(&ReceivedMessage {
            mailbox: "alice@example.com".into(),
            sender: "bob@remote.org".into(),
            subject: "hi".into(),
            message_id: None,
            maildir_path: message_path.to_string_lossy().into_owned(),
            size: 20,
            spf: None,
            dkim: None,
            dmarc: None,
            attachments: Vec::new(),
            received_at: 0,
        })
        .unwrap();
        assert_eq!(db.schema_version().unwrap(), anymail_store::SCHEMA_VERSION);
    }

    let output = run_cli(&["--config", &config_arg, "verify"]);
    assert!(
        output.status.success(),
        "verify failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let backup_dir = dir.path().join("backup");
    let output = run_cli(&[
        "--config",
        &config_arg,
        "backup",
        "--out",
        backup_dir.to_str().unwrap(),
    ]);
    assert!(
        output.status.success(),
        "backup failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(backup_dir.join("anymail.db").is_file());
    assert!(backup_dir.join("maildir/example.com/alice/new/1").is_file());
    assert!(backup_dir.join("manifest.json").is_file());

    // The snapshot is a complete, openable database.
    let restored = Database::open(backup_dir.join("anymail.db")).unwrap();
    assert_eq!(restored.all_messages().unwrap().len(), 1);
    assert_eq!(
        restored.schema_version().unwrap(),
        anymail_store::SCHEMA_VERSION
    );

    // Removing a referenced file must make verification fail.
    std::fs::remove_file(&message_path).unwrap();
    let output = run_cli(&["--config", &config_arg, "verify"]);
    assert!(
        !output.status.success(),
        "verify must fail when a message file is missing"
    );
}

#[tokio::test]
async fn per_ip_connection_limit_rejects_excess_smtp_sessions() {
    let dir = tempfile::tempdir().unwrap();
    let db = Arc::new(Database::open_in_memory().unwrap());
    let ctx = session_context(dir.path(), db, local_policy(), false);
    let server = SmtpServer::bind("127.0.0.1:0", ctx, None)
        .await
        .unwrap()
        .with_connection_limits(10, 1);
    let addr = server.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let task = tokio::spawn(server.run(async move {
        let _ = rx.await;
    }));

    // The first session holds the only per-IP slot.
    let mut first = Client::new(TcpStream::connect(addr).await.unwrap());
    first.expect("220").await;

    // The second is rejected before any session state is created.
    let mut second = Client::new(TcpStream::connect(addr).await.unwrap());
    second.expect("421").await;

    // The accepted session is unaffected.
    first.ehlo().await;
    first.quit().await;
    drop(first);
    drop(second);
    stop_server(tx, task).await;
}
