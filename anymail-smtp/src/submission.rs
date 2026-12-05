//! Authenticated mail submission (RFC 6409).
//!
//! The submission listener accepts mail only from authenticated users and
//! relays the raw message through the outbound queue. Unlike the receiving
//! port it does not enforce local domains: an authenticated user may send to
//! any recipient.
//!
//! Authentication is verified against the Argon2 hashes in the `accounts`
//! table. `AUTH PLAIN` and `AUTH LOGIN` are supported; plaintext
//! authentication is refused unless STARTTLS is active (or the operator
//! explicitly opts in for testing).

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anymail_core::queue::OutboundQueue;
use anymail_core::{IpConcurrency, LoginThrottle, RejectionCounter};
use anymail_store::Database;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;

use crate::server::TlsError;
use crate::session::{
    declared_size, is_valid_address, parse_mail_from, parse_rcpt_to, split_command,
};

/// Maximum command line length accepted on the submission port.
const MAX_COMMAND_LINE: usize = 8192;
/// Maximum length of a single DATA line.
const MAX_DATA_LINE: usize = 64 * 1024;

/// Per-connection submission policy.
#[derive(Debug, Clone)]
pub struct SubmissionConfig {
    /// Maximum accepted message size in bytes.
    pub max_message_size: usize,
    /// Whether AUTH is allowed before STARTTLS.
    pub allow_plaintext_auth: bool,
}

impl Default for SubmissionConfig {
    fn default() -> Self {
        Self {
            max_message_size: 25 * 1024 * 1024,
            allow_plaintext_auth: false,
        }
    }
}

/// Everything a submission session needs.
pub struct SubmissionContext {
    pub config: SubmissionConfig,
    pub db: Arc<Database>,
    /// Domain announced in the greeting.
    pub helo_domain: String,
    /// Whether this listener can upgrade to TLS (advertises STARTTLS).
    pub tls_offered: bool,
    /// Shared failed-login throttle.
    pub throttle: Arc<LoginThrottle>,
}

/// How a submission session ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubmissionOutcome {
    /// The connection was closed.
    Done,
    /// The client asked for STARTTLS.
    StartTls,
}

/// A framed submission connection.
pub struct SubmissionConnection<S> {
    io: S,
    buf: Vec<u8>,
    pos: usize,
}

impl<S> SubmissionConnection<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// Wraps a byte stream.
    pub fn new(io: S) -> Self {
        Self {
            io,
            buf: Vec::with_capacity(8192),
            pos: 0,
        }
    }

    /// Consumes the connection, returning the stream and pipelined bytes.
    pub fn into_parts(self) -> (S, Vec<u8>) {
        (self.io, self.buf[self.pos..].to_vec())
    }

    async fn read_line(
        &mut self,
        max: usize,
        timeout: Duration,
    ) -> std::io::Result<Option<Vec<u8>>> {
        loop {
            if let Some(index) = self.buf[self.pos..].iter().position(|&b| b == b'\n') {
                let end = self.pos + index;
                let mut line = self.buf[self.pos..end].to_vec();
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                self.pos = end + 1;
                if self.pos > 64 * 1024 {
                    self.buf.drain(..self.pos);
                    self.pos = 0;
                }
                return Ok(Some(line));
            }
            if self.buf.len() - self.pos > max {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "line too long",
                ));
            }
            let mut chunk = [0u8; 4096];
            let read = tokio::time::timeout(timeout, self.io.read(&mut chunk))
                .await
                .map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::TimedOut, "session idle timeout")
                })??;
            if read == 0 {
                return Ok(None);
            }
            self.buf.extend_from_slice(&chunk[..read]);
        }
    }

    async fn reply(&mut self, text: &str) -> std::io::Result<()> {
        let mut payload = String::with_capacity(text.len() + 2);
        payload.push_str(text);
        payload.push_str("\r\n");
        self.io.write_all(payload.as_bytes()).await?;
        self.io.flush().await
    }

    /// Runs the session. `encrypted` indicates whether the stream is already
    /// protected by TLS (implicit TLS or a completed STARTTLS handshake).
    pub async fn run(
        &mut self,
        peer: SocketAddr,
        ctx: &SubmissionContext,
        encrypted: bool,
        greet: bool,
    ) -> std::io::Result<SubmissionOutcome> {
        let timeout = Duration::from_secs(300);
        if greet {
            self.reply(&format!("220 {} ESMTP AnyMail submission", ctx.helo_domain))
                .await?;
        }

        let mut helo: Option<String> = None;
        let mut auth_user: Option<String> = None;
        let mut tx: Option<Transaction> = None;

        loop {
            let line = match self.read_line(MAX_COMMAND_LINE, timeout).await {
                Ok(Some(line)) => line,
                Ok(None) => return Ok(SubmissionOutcome::Done),
                Err(err) if err.kind() == std::io::ErrorKind::TimedOut => {
                    let _ = self
                        .reply("421 4.4.2 Idle timeout, closing connection")
                        .await;
                    return Ok(SubmissionOutcome::Done);
                }
                Err(err) if err.kind() == std::io::ErrorKind::InvalidData => {
                    let _ = self.reply("500 5.5.2 Line too long").await;
                    return Ok(SubmissionOutcome::Done);
                }
                Err(err) => return Err(err),
            };

            let text = String::from_utf8_lossy(&line).into_owned();
            let (verb, rest) = split_command(&text);
            let verb_upper = verb.to_ascii_uppercase();

            match verb_upper.as_str() {
                "EHLO" | "HELO" => {
                    if rest.is_empty() {
                        self.reply("501 5.5.4 Syntax: EHLO hostname").await?;
                        continue;
                    }
                    helo = Some(rest.to_string());
                    tx = None;
                    if verb_upper == "EHLO" {
                        let mut capabilities = vec![
                            ctx.helo_domain.clone(),
                            format!("SIZE {}", ctx.config.max_message_size),
                            "8BITMIME".to_string(),
                        ];
                        if ctx_has_tls(ctx) {
                            capabilities.push("STARTTLS".to_string());
                        }
                        capabilities.push("AUTH PLAIN LOGIN".to_string());
                        capabilities.push("ENHANCEDSTATUSCODES".to_string());
                        capabilities.push("HELP".to_string());
                        let mut response = String::new();
                        for (index, capability) in capabilities.iter().enumerate() {
                            let last = index + 1 == capabilities.len();
                            response.push_str(if last { "250 " } else { "250-" });
                            response.push_str(capability);
                            response.push_str("\r\n");
                        }
                        self.io.write_all(response.as_bytes()).await?;
                        self.io.flush().await?;
                    } else {
                        self.reply(&format!("250 {}", ctx.helo_domain)).await?;
                    }
                }

                "AUTH" => {
                    if auth_user.is_some() {
                        self.reply("503 5.5.1 Already authenticated").await?;
                        continue;
                    }
                    if !encrypted && !ctx.config.allow_plaintext_auth {
                        self.reply(
                            "538 5.7.11 Encryption required for requested authentication mechanism",
                        )
                        .await?;
                        continue;
                    }
                    match self.authenticate(rest, ctx, peer.ip().to_string()).await? {
                        AuthOutcome::Success(user) => {
                            auth_user = Some(user);
                            self.reply("235 2.7.0 Authentication successful").await?;
                        }
                        AuthOutcome::Invalid => {
                            self.reply("535 5.7.8 Authentication credentials invalid")
                                .await?;
                        }
                        AuthOutcome::Throttled(remaining) => {
                            self.reply(&format!(
                                "454 4.7.0 Too many failed attempts, retry in {} seconds",
                                remaining.as_secs().max(1)
                            ))
                            .await?;
                        }
                    }
                }

                "MAIL" => {
                    if helo.is_none() {
                        self.reply("503 5.5.1 Send HELO/EHLO first").await?;
                        continue;
                    }
                    let Some(user) = auth_user.clone() else {
                        self.reply("530 5.7.0 Authentication required").await?;
                        continue;
                    };
                    if tx.is_some() {
                        self.reply("503 5.5.1 Nested MAIL command").await?;
                        continue;
                    }
                    let Some((sender, params)) = parse_mail_from(rest) else {
                        self.reply("501 5.5.4 Syntax: MAIL FROM:<address>").await?;
                        continue;
                    };
                    if sender.is_empty() || !is_valid_address(&sender) {
                        self.reply("501 5.1.7 Bad sender address syntax").await?;
                        continue;
                    }
                    // RFC 6409: the envelope sender must be the authenticated
                    // identity so users cannot forge each other.
                    if !sender.eq_ignore_ascii_case(&user) {
                        self.reply("550 5.7.1 Sender address must match the authenticated user")
                            .await?;
                        continue;
                    }
                    if let Some(size) = declared_size(&params) {
                        if size > ctx.config.max_message_size as u64 {
                            self.reply("552 5.3.4 Message size exceeds fixed maximum")
                                .await?;
                            continue;
                        }
                    }
                    tx = Some(Transaction {
                        sender,
                        recipients: Vec::new(),
                    });
                    self.reply("250 2.1.0 Ok").await?;
                }

                "RCPT" => {
                    let Some(mut transaction) = tx.take() else {
                        self.reply("503 5.5.1 Need MAIL command first").await?;
                        continue;
                    };
                    let Some((recipient, _params)) = parse_rcpt_to(rest) else {
                        self.reply("501 5.5.4 Syntax: RCPT TO:<address>").await?;
                        tx = Some(transaction);
                        continue;
                    };
                    if transaction.recipients.len() >= 100 {
                        self.reply("452 4.5.3 Too many recipients").await?;
                        tx = Some(transaction);
                        continue;
                    }
                    if !is_valid_address(&recipient) {
                        self.reply("501 5.1.3 Bad recipient address syntax").await?;
                        tx = Some(transaction);
                        continue;
                    }
                    transaction.recipients.push(recipient);
                    tx = Some(transaction);
                    self.reply("250 2.1.5 Ok").await?;
                }

                "DATA" => {
                    let Some(transaction) = tx.as_ref() else {
                        self.reply("503 5.5.1 Need MAIL command first").await?;
                        continue;
                    };
                    if transaction.recipients.is_empty() {
                        self.reply("503 5.5.1 Need RCPT command first").await?;
                        continue;
                    }
                    self.reply("354 End data with <CR><LF>.<CR><LF>").await?;

                    let max = ctx.config.max_message_size;
                    let mut data = Vec::new();
                    let mut too_big = false;
                    loop {
                        let line = match self.read_line(MAX_DATA_LINE, timeout).await {
                            Ok(Some(line)) => line,
                            Ok(None) => return Ok(SubmissionOutcome::Done),
                            Err(err) if err.kind() == std::io::ErrorKind::TimedOut => {
                                let _ = self
                                    .reply("421 4.4.2 Timeout while reading message data")
                                    .await;
                                return Ok(SubmissionOutcome::Done);
                            }
                            Err(err) => return Err(err),
                        };
                        if line == b"." {
                            break;
                        }
                        let line = if line.first() == Some(&b'.') {
                            &line[1..]
                        } else {
                            &line[..]
                        };
                        if !too_big {
                            if data.len() + line.len() + 2 > max {
                                too_big = true;
                                data.clear();
                            } else {
                                data.extend_from_slice(line);
                                data.extend_from_slice(b"\r\n");
                            }
                        }
                    }

                    if too_big {
                        tx = None;
                        self.reply("552 5.3.4 Message size exceeds fixed maximum")
                            .await?;
                        continue;
                    }

                    let Some(transaction) = tx.take() else {
                        continue;
                    };
                    // RFC 5322 §3.6.3: Bcc recipients are an envelope concern;
                    // the header must not be relayed to the recipients.
                    let data = strip_bcc_headers(&data);
                    if let Err(reason) = validate_from_header(&data, &transaction.sender) {
                        tracing::warn!(
                            sender = %transaction.sender,
                            reason,
                            "submission rejected: From header does not match the authenticated user"
                        );
                        self.reply("550 5.7.1 From header must match the authenticated user")
                            .await?;
                        continue;
                    }
                    match ctx
                        .db
                        .enqueue_raw(&transaction.sender, &transaction.recipients, &data)
                        .await
                    {
                        Ok(id) => {
                            tracing::info!(
                                queue_id = id,
                                sender = %transaction.sender,
                                recipients = transaction.recipients.len(),
                                bytes = data.len(),
                                "submission accepted"
                            );
                            self.reply(&format!("250 2.0.0 Ok: queued as {id}")).await?;
                        }
                        Err(err) => {
                            tracing::error!(error = %err, "submission enqueue failed");
                            self.reply("451 4.3.0 Local error in processing").await?;
                        }
                    }
                }

                "RSET" => {
                    tx = None;
                    self.reply("250 2.0.0 Ok").await?;
                }

                "NOOP" => self.reply("250 2.0.0 Ok").await?,
                "VRFY" => self.reply("252 2.5.2 Cannot VRFY user").await?,
                "HELP" => self.reply("214 2.0.0 See RFC 6409").await?,

                "STARTTLS" => {
                    if !ctx_has_tls(ctx) {
                        self.reply("502 5.5.1 STARTTLS not available").await?;
                        continue;
                    }
                    if tx.is_some() {
                        self.reply("503 5.5.1 STARTTLS not allowed during a transaction")
                            .await?;
                        continue;
                    }
                    self.reply("220 2.0.0 Ready to start TLS").await?;
                    return Ok(SubmissionOutcome::StartTls);
                }

                "QUIT" => {
                    self.reply("221 2.0.0 Bye").await?;
                    return Ok(SubmissionOutcome::Done);
                }

                _ => {
                    self.reply("500 5.5.2 Command unrecognized").await?;
                }
            }
        }
    }

    /// Runs one AUTH exchange, returning the authenticated address.
    async fn authenticate(
        &mut self,
        rest: &str,
        ctx: &SubmissionContext,
        peer_ip: String,
    ) -> std::io::Result<AuthOutcome> {
        let mut parts = rest.splitn(2, ' ');
        let mechanism = parts.next().unwrap_or_default().to_ascii_uppercase();
        let initial = parts.next().map(str::trim).filter(|s| !s.is_empty());

        match mechanism.as_str() {
            "PLAIN" => {
                let response = match initial {
                    Some(value) => value.to_string(),
                    None => {
                        self.reply("334 ").await?;
                        self.read_auth_line().await?
                    }
                };
                let decoded = match STANDARD.decode(response.trim()) {
                    Ok(decoded) => decoded,
                    Err(_) => return Ok(AuthOutcome::Invalid),
                };
                self.verify_credentials(&decoded, ctx, &peer_ip).await
            }
            "LOGIN" => {
                let username = match initial {
                    Some(value) => match decode_text(value) {
                        Some(value) => value,
                        None => return Ok(AuthOutcome::Invalid),
                    },
                    None => {
                        self.reply("334 VXNlcm5hbWU6").await?;
                        match decode_text(&self.read_auth_line().await?) {
                            Some(value) => value,
                            None => return Ok(AuthOutcome::Invalid),
                        }
                    }
                };
                self.reply("334 UGFzc3dvcmQ6").await?;
                let password = match decode_text(&self.read_auth_line().await?) {
                    Some(value) => value,
                    None => return Ok(AuthOutcome::Invalid),
                };
                self.verify_password(&username, &password, ctx, &peer_ip)
                    .await
            }
            _ => Ok(AuthOutcome::Invalid),
        }
    }

    /// `AUTH PLAIN` response: `[authzid] \0 authcid \0 passwd`.
    async fn verify_credentials(
        &self,
        decoded: &[u8],
        ctx: &SubmissionContext,
        peer_ip: &str,
    ) -> std::io::Result<AuthOutcome> {
        let parts: Vec<&[u8]> = decoded.split(|byte| *byte == 0).collect();
        let (Some(username), Some(password)) = (
            parts.len().checked_sub(2).and_then(|i| parts.get(i)),
            parts.last(),
        ) else {
            return Ok(AuthOutcome::Invalid);
        };
        let Ok(username) = std::str::from_utf8(username) else {
            return Ok(AuthOutcome::Invalid);
        };
        let Ok(password) = std::str::from_utf8(password) else {
            return Ok(AuthOutcome::Invalid);
        };
        self.verify_password(username, password, ctx, peer_ip).await
    }

    async fn verify_password(
        &self,
        username: &str,
        password: &str,
        ctx: &SubmissionContext,
        peer_ip: &str,
    ) -> std::io::Result<AuthOutcome> {
        let key = LoginThrottle::key(username, peer_ip);
        if let Some(remaining) = ctx.throttle.check(&key) {
            return Ok(AuthOutcome::Throttled(remaining));
        }
        let db = Arc::clone(&ctx.db);
        let username = username.to_owned();
        let password = password.to_owned();
        let verify_user = username.clone();
        let verified =
            tokio::task::spawn_blocking(move || db.verify_account(&verify_user, &password))
                .await
                .map_err(std::io::Error::other)?
                .map_err(std::io::Error::other)?;
        if verified {
            ctx.throttle.record_success(&key);
            Ok(AuthOutcome::Success(username.to_ascii_lowercase()))
        } else {
            Ok(match ctx.throttle.record_failure(&key) {
                Some(remaining) => AuthOutcome::Throttled(remaining),
                None => AuthOutcome::Invalid,
            })
        }
    }

    async fn read_auth_line(&mut self) -> std::io::Result<String> {
        match self
            .read_line(MAX_COMMAND_LINE, Duration::from_secs(300))
            .await?
        {
            Some(line) => Ok(String::from_utf8_lossy(&line).into_owned()),
            None => Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "client closed during AUTH",
            )),
        }
    }
}

/// Result of one authentication exchange.
enum AuthOutcome {
    /// Credentials are valid; carries the canonical account address.
    Success(String),
    /// Credentials are invalid.
    Invalid,
    /// The account/IP pair is temporarily locked out.
    Throttled(Duration),
}

/// Removes every `Bcc:` header field (including folded continuations) from a
/// raw message. The envelope recipients are unaffected.
pub(crate) fn strip_bcc_headers(data: &[u8]) -> Vec<u8> {
    let Some((pos, _)) = find_header_end(data) else {
        return data.to_vec();
    };
    let header_block = &data[..pos];
    let tail = &data[pos..];
    let eol: &[u8] = if header_block.windows(2).any(|window| window == b"\r\n") {
        b"\r\n"
    } else {
        b"\n"
    };

    let mut kept: Vec<&[u8]> = Vec::new();
    let mut skipping = false;
    for line in header_block.split(|&byte| byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if matches!(line.first(), Some(b' ' | b'\t')) {
            // Folded continuation belongs to the preceding field.
            if !skipping {
                kept.push(line);
            }
            continue;
        }
        let is_bcc = line.len() >= 4 && line[..4].eq_ignore_ascii_case(b"Bcc:");
        skipping = is_bcc;
        if !is_bcc {
            kept.push(line);
        }
    }

    let mut out = Vec::with_capacity(data.len());
    for (index, line) in kept.iter().enumerate() {
        if index > 0 {
            out.extend_from_slice(eol);
        }
        out.extend_from_slice(line);
    }
    out.extend_from_slice(tail);
    out
}

/// Ensures the visible `From:` header identifies the authenticated sender.
///
/// RFC 6409 §4.3 makes the submission server responsible for the originator.
/// Without this check any authenticated user could put a colleague's address
/// in `From:` and still pass DMARC, because the outbound backend signs with a
/// key for the *visible* From domain.
///
/// Exactly one `From` field containing exactly one address is required, and
/// that address must equal the authenticated identity. Controlled aliases are
/// not implemented yet, so they are rejected rather than silently allowed.
fn validate_from_header(data: &[u8], authenticated: &str) -> Result<(), &'static str> {
    let Some(message) = mail_parser::MessageParser::default().parse(data) else {
        return Err("unparseable message");
    };
    let mut from_fields = message
        .headers()
        .iter()
        .filter(|header| header.name().eq_ignore_ascii_case("from"));
    if from_fields.next().is_none() {
        return Err("missing From header");
    }
    if from_fields.next().is_some() {
        return Err("multiple From headers");
    }
    let Some(addresses) = message.from().and_then(|address| address.as_list()) else {
        return Err("missing From header");
    };
    if addresses.len() != 1 {
        return Err("From must contain exactly one address");
    }
    let Some(address) = addresses[0].address() else {
        return Err("From has no usable address");
    };
    if !address.eq_ignore_ascii_case(authenticated) {
        return Err("From does not match the authenticated user");
    }
    Ok(())
}

/// Position and length of the blank line that terminates the header block.
///
/// Accepts both CRLF (RFC 5322) and bare-LF messages so Bcc stripping also
/// works on client submissions that use LF line endings.
fn find_header_end(data: &[u8]) -> Option<(usize, usize)> {
    if let Some(index) = data.windows(4).position(|window| window == b"\r\n\r\n") {
        return Some((index, 4));
    }
    if let Some(index) = data.windows(2).position(|window| window == b"\n\n") {
        return Some((index, 2));
    }
    data.windows(2)
        .position(|window| window == b"\r\r")
        .map(|index| (index, 2))
}

/// Whether TLS is available for this session.
fn ctx_has_tls(ctx: &SubmissionContext) -> bool {
    ctx.tls_offered
}

fn decode_text(encoded: &str) -> Option<String> {
    STANDARD
        .decode(encoded.trim())
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
}

struct Transaction {
    sender: String,
    recipients: Vec<String>,
}

/// The submission TCP server.
pub struct SubmissionServer {
    listener: TcpListener,
    ctx: Arc<SubmissionContext>,
    tls: Option<TlsAcceptor>,
    max_connections: usize,
    per_ip: Arc<IpConcurrency>,
    rejections: RejectionCounter,
}

impl SubmissionServer {
    /// Binds to `addr` (e.g. `0.0.0.0:587`).
    pub async fn bind(
        addr: &str,
        ctx: Arc<SubmissionContext>,
        tls: Option<TlsAcceptor>,
    ) -> std::io::Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        Ok(Self {
            listener,
            ctx,
            tls,
            max_connections: 256,
            per_ip: IpConcurrency::new(20),
            rejections: RejectionCounter::default(),
        })
    }

    /// Applies the `[submission]` concurrency limits.
    pub fn with_connection_limits(mut self, max_connections: usize, per_ip: usize) -> Self {
        self.max_connections = max_connections.max(1);
        self.per_ip = IpConcurrency::new(per_ip);
        self
    }

    /// Shares a process-wide rejection counter with the metrics layer.
    pub fn with_rejections(mut self, rejections: RejectionCounter) -> Self {
        self.rejections = rejections;
        self
    }

    /// Local address actually bound.
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Accepts connections until `shutdown` resolves.
    pub async fn run<S>(self, shutdown: S)
    where
        S: Future<Output = ()>,
    {
        let permits = Arc::new(Semaphore::new(self.max_connections));
        let mut sessions = JoinSet::new();
        let mut shutdown = std::pin::pin!(shutdown);

        loop {
            tokio::select! {
                _ = &mut shutdown => break,
                accepted = self.listener.accept() => {
                    let (stream, peer) = match accepted {
                        Ok(pair) => pair,
                        Err(err) => {
                            tracing::warn!(error = %err, "submission accept failed");
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            continue;
                        }
                    };
                    let Some(slot) = self.per_ip.try_acquire(peer.ip()) else {
                        self.rejections.inc();
                        tracing::warn!(peer = %peer, "rejecting submission: per-IP limit");
                        let mut stream = stream;
                        let _ = stream
                            .write_all(b"421 4.7.0 Too many concurrent connections\r\n")
                            .await;
                        let _ = stream.shutdown().await;
                        continue;
                    };
                    let ctx = Arc::clone(&self.ctx);
                    let tls = self.tls.clone();
                    let permits = Arc::clone(&permits);
                    sessions.spawn(async move {
                        let _slot = slot;
                        let Ok(_permit) = permits.acquire_owned().await else {
                            return;
                        };
                        serve_connection(stream, peer, ctx, tls).await;
                    });
                }
            }
        }

        tracing::info!("submission listener stopped accepting; draining sessions");
        let drain = async { while sessions.join_next().await.is_some() {} };
        if tokio::time::timeout(Duration::from_secs(30), drain)
            .await
            .is_err()
        {
            tracing::warn!("drain timeout exceeded; aborting remaining submissions");
            sessions.abort_all();
        }
    }
}

async fn serve_connection(
    stream: TcpStream,
    peer: SocketAddr,
    ctx: Arc<SubmissionContext>,
    tls: Option<TlsAcceptor>,
) {
    let _ = stream.set_nodelay(true);
    tracing::debug!(%peer, "submission connection accepted");

    let mut conn = SubmissionConnection::new(stream);
    match conn.run(peer, &ctx, false, true).await {
        Ok(SubmissionOutcome::StartTls) => {
            let (stream, leftover) = conn.into_parts();
            if !leftover.is_empty() {
                tracing::warn!(%peer, "client pipelined data before STARTTLS; dropping");
                return;
            }
            let Some(acceptor) = tls else {
                return;
            };
            match acceptor.accept(stream).await {
                Ok(tls_stream) => {
                    tracing::debug!(%peer, "submission STARTTLS established");
                    let mut conn = SubmissionConnection::new(tls_stream);
                    let _ = conn.run(peer, &ctx, true, false).await;
                }
                Err(err) => tracing::debug!(%peer, error = %err, "submission TLS handshake failed"),
            }
        }
        Ok(SubmissionOutcome::Done) => {}
        Err(err) => tracing::debug!(%peer, error = %err, "submission session ended with io error"),
    }
    tracing::debug!(%peer, "submission connection closed");
}

/// Builds a TLS acceptor (shared code path with the receiving server).
pub fn submission_tls_acceptor(
    cert_path: impl AsRef<std::path::Path>,
    key_path: impl AsRef<std::path::Path>,
) -> Result<TlsAcceptor, TlsError> {
    crate::server::tls_acceptor(cert_path, key_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use anymail_core::queue::{QueuePayload, QueueStatus};
    use argon2::password_hash::SaltString;
    use argon2::{Argon2, PasswordHasher};
    use tokio::io::{AsyncBufReadExt, BufReader, DuplexStream, ReadHalf, WriteHalf};

    struct Harness {
        client: BufReader<ReadHalf<DuplexStream>>,
        writer: WriteHalf<DuplexStream>,
        server: tokio::task::JoinHandle<std::io::Result<SubmissionOutcome>>,
        db: Arc<Database>,
    }

    impl Harness {
        fn new(allow_plaintext_auth: bool) -> Self {
            let db = Arc::new(Database::open_in_memory().unwrap());
            let salt = SaltString::from_b64("c3VibWlzc2lvbg").unwrap();
            let hash = Argon2::default()
                .hash_password(b"secret-password", &salt)
                .unwrap()
                .to_string();
            db.upsert_account("alice@example.com", &hash).unwrap();

            let ctx = SubmissionContext {
                config: SubmissionConfig {
                    max_message_size: 4096,
                    allow_plaintext_auth,
                },
                db: Arc::clone(&db),
                helo_domain: "mail.example.com".into(),
                tls_offered: false,
                throttle: Arc::new(LoginThrottle::default()),
            };
            let (server_io, client_io) = tokio::io::duplex(64 * 1024);
            let (client_read, client_write) = tokio::io::split(client_io);
            let peer: SocketAddr = "192.0.2.10:2525".parse().unwrap();
            let server = tokio::spawn(async move {
                let mut conn = SubmissionConnection::new(server_io);
                conn.run(peer, &ctx, false, true).await
            });
            Self {
                client: BufReader::new(client_read),
                writer: client_write,
                server,
                db,
            }
        }

        async fn send(&mut self, line: &str) {
            self.writer
                .write_all(format!("{line}\r\n").as_bytes())
                .await
                .unwrap();
            self.writer.flush().await.unwrap();
        }

        async fn reply(&mut self) -> Vec<String> {
            let mut lines = Vec::new();
            loop {
                let mut line = String::new();
                let n = self.client.read_line(&mut line).await.unwrap();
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

        async fn authenticate_plain(&mut self) {
            let credentials = STANDARD.encode(b"\0alice@example.com\0secret-password");
            self.send(&format!("AUTH PLAIN {credentials}")).await;
            self.expect("235").await;
        }

        async fn close(self) -> SubmissionOutcome {
            drop(self.writer);
            self.server.await.unwrap().unwrap()
        }
    }

    #[tokio::test]
    async fn ehlo_advertises_auth_and_size() {
        let mut h = Harness::new(true);
        h.expect("220").await;
        h.send("EHLO client.test").await;
        let lines = h.expect("250").await;
        assert!(
            lines.iter().any(|l| l.contains("AUTH PLAIN LOGIN")),
            "{lines:?}"
        );
        assert!(lines.iter().any(|l| l.contains("SIZE 4096")), "{lines:?}");
        assert!(!lines.iter().any(|l| l.contains("STARTTLS")), "{lines:?}");
        h.send("QUIT").await;
        h.expect("221").await;
        assert_eq!(h.close().await, SubmissionOutcome::Done);
    }

    #[tokio::test]
    async fn failed_logins_lock_the_account() {
        let mut h = Harness::new(true);
        h.expect("220").await;
        h.send("EHLO client.test").await;
        h.expect("250").await;
        let bad = STANDARD.encode(b"\0alice@example.com\0wrong-password");
        for _ in 0..4 {
            h.send(&format!("AUTH PLAIN {bad}")).await;
            h.expect("535").await;
        }
        // The fifth failure trips the lockout.
        h.send(&format!("AUTH PLAIN {bad}")).await;
        h.expect("454").await;
        // Even valid credentials are refused while locked out.
        let good = STANDARD.encode(b"\0alice@example.com\0secret-password");
        h.send(&format!("AUTH PLAIN {good}")).await;
        h.expect("454").await;
        drop(h);
    }

    #[tokio::test]
    async fn mail_requires_authentication() {
        let mut h = Harness::new(true);
        h.expect("220").await;
        h.send("EHLO client.test").await;
        h.expect("250").await;
        h.send("MAIL FROM:<alice@example.com>").await;
        h.expect("530").await;
        drop(h);
    }

    #[tokio::test]
    async fn plaintext_auth_is_refused_when_disabled() {
        let mut h = Harness::new(false);
        h.expect("220").await;
        h.send("EHLO client.test").await;
        h.expect("250").await;
        let credentials = STANDARD.encode(b"\0alice@example.com\0secret-password");
        h.send(&format!("AUTH PLAIN {credentials}")).await;
        h.expect("538").await;
        drop(h);
    }

    #[tokio::test]
    async fn wrong_password_is_rejected() {
        let mut h = Harness::new(true);
        h.expect("220").await;
        h.send("EHLO client.test").await;
        h.expect("250").await;
        let credentials = STANDARD.encode(b"\0alice@example.com\0wrong");
        h.send(&format!("AUTH PLAIN {credentials}")).await;
        h.expect("535").await;
        drop(h);
    }

    #[tokio::test]
    async fn auth_login_succeeds() {
        let mut h = Harness::new(true);
        h.expect("220").await;
        h.send("EHLO client.test").await;
        h.expect("250").await;
        h.send("AUTH LOGIN").await;
        h.expect("334").await;
        h.send(&STANDARD.encode(b"alice@example.com")).await;
        h.expect("334").await;
        h.send(&STANDARD.encode(b"secret-password")).await;
        h.expect("235").await;
        drop(h);
    }

    #[tokio::test]
    async fn submission_is_queued_as_raw_message() {
        let mut h = Harness::new(true);
        h.expect("220").await;
        h.send("EHLO client.test").await;
        h.expect("250").await;
        h.authenticate_plain().await;
        h.send("MAIL FROM:<alice@example.com>").await;
        h.expect("250").await;
        h.send("RCPT TO:<bob@remote.org>").await;
        h.expect("250").await;
        h.send("DATA").await;
        h.expect("354").await;
        h.send("From: alice@example.com").await;
        h.send("To: bob@remote.org").await;
        h.send("Subject: submitted").await;
        h.send("").await;
        h.send("..dotted body").await;
        h.send(".").await;
        h.expect("250").await;
        h.send("QUIT").await;
        h.expect("221").await;
        let db = Arc::clone(&h.db);
        assert_eq!(h.close().await, SubmissionOutcome::Done);

        let claimed = db.claim_due(10).await.unwrap();
        assert_eq!(claimed.len(), 1);
        match &claimed[0].payload {
            QueuePayload::Raw { from, to, data } => {
                assert_eq!(from, "alice@example.com");
                assert_eq!(to, &vec!["bob@remote.org".to_string()]);
                let text = String::from_utf8_lossy(data);
                assert!(text.contains("Subject: submitted"));
                // Dot-stuffing was removed.
                assert!(text.contains("\r\n.dotted body\r\n"), "{text}");
            }
            other => panic!("expected raw payload, got {other:?}"),
        }
        // The queue status is pending until the worker runs.
        assert_eq!(db.stats().await.unwrap().pending, 1);
        assert_eq!(QueueStatus::Pending.as_str(), "pending");
    }

    #[tokio::test]
    async fn sender_must_match_authenticated_user() {
        let mut h = Harness::new(true);
        h.expect("220").await;
        h.send("EHLO client.test").await;
        h.expect("250").await;
        h.authenticate_plain().await;
        h.send("MAIL FROM:<mallory@example.com>").await;
        h.expect("550").await;
        h.send("MAIL FROM:<alice@example.com>").await;
        h.expect("250").await;
        drop(h);
    }

    #[tokio::test]
    async fn forged_from_header_is_rejected() {
        let mut h = Harness::new(true);
        h.expect("220").await;
        h.send("EHLO client.test").await;
        h.expect("250").await;
        h.authenticate_plain().await;
        h.send("MAIL FROM:<alice@example.com>").await;
        h.expect("250").await;
        h.send("RCPT TO:<bob@remote.org>").await;
        h.expect("250").await;
        h.send("DATA").await;
        h.expect("354").await;
        h.send("From: ceo@example.com").await;
        h.send("To: bob@remote.org").await;
        h.send("Subject: spoof").await;
        h.send("").await;
        h.send("body").await;
        h.send(".").await;
        h.expect("550").await;
        h.send("QUIT").await;
        h.expect("221").await;
        let db = Arc::clone(&h.db);
        assert_eq!(h.close().await, SubmissionOutcome::Done);
        assert_eq!(db.stats().await.unwrap().pending, 0);
    }

    #[test]
    fn from_header_must_match_the_authenticated_user() {
        let ok = b"From: Alice <alice@example.com>\r\nTo: bob@remote.org\r\n\r\nbody\r\n";
        assert!(validate_from_header(ok, "alice@example.com").is_ok());
        assert!(validate_from_header(ok, "ALICE@example.com").is_ok());

        let forged = b"From: ceo@example.com\r\nTo: bob@remote.org\r\n\r\nbody\r\n";
        assert!(validate_from_header(forged, "alice@example.com").is_err());

        let two_fields = b"From: alice@example.com\r\nFrom: ceo@example.com\r\n\r\nbody\r\n";
        assert!(validate_from_header(two_fields, "alice@example.com").is_err());

        let two_addresses = b"From: alice@example.com, ceo@example.com\r\n\r\nbody\r\n";
        assert!(validate_from_header(two_addresses, "alice@example.com").is_err());

        let missing = b"To: bob@remote.org\r\n\r\nbody\r\n";
        assert!(validate_from_header(missing, "alice@example.com").is_err());
    }

    #[test]
    fn bcc_header_is_stripped_with_folded_continuation() {
        let raw = concat!(
            "From: alice@example.com\r\n",
            "To: bob@remote.org\r\n",
            "Bcc: hidden@remote.org,\r\n",
            " second-hidden@remote.org\r\n",
            "Subject: hello\r\n",
            "\r\n",
            "body\r\n",
        );
        let stripped = strip_bcc_headers(raw.as_bytes());
        let text = String::from_utf8(stripped).unwrap();
        assert!(!text.to_ascii_lowercase().contains("bcc:"));
        assert!(!text.contains("hidden@remote.org"));
        assert!(text.contains("To: bob@remote.org\r\n"));
        assert!(text.contains("Subject: hello\r\n\r\nbody\r\n"));
    }

    #[test]
    fn bcc_header_is_stripped_from_lf_only_message() {
        let raw = "From: alice@example.com\nTo: bob@remote.org\nBcc: hidden@remote.org\n\nbody\n";
        let stripped = strip_bcc_headers(raw.as_bytes());
        let text = String::from_utf8(stripped).unwrap();
        assert!(!text.to_ascii_lowercase().contains("bcc:"));
        assert!(!text.contains("hidden@remote.org"));
        assert!(text.contains("To: bob@remote.org\n\nbody\n"));
    }

    #[test]
    fn bcc_strip_preserves_message_without_bcc() {
        let raw = b"From: a@b.org\r\nTo: c@d.org\r\n\r\nbody\r\n";
        assert_eq!(strip_bcc_headers(raw), raw);
    }

    #[tokio::test]
    async fn oversized_message_is_rejected() {
        let mut h = Harness::new(true);
        h.expect("220").await;
        h.send("EHLO client.test").await;
        h.expect("250").await;
        h.authenticate_plain().await;
        h.send("MAIL FROM:<alice@example.com>").await;
        h.expect("250").await;
        h.send("RCPT TO:<bob@remote.org>").await;
        h.expect("250").await;
        h.send("DATA").await;
        h.expect("354").await;
        h.send(&"x".repeat(5000)).await;
        h.send(".").await;
        h.expect("552").await;
        h.send("QUIT").await;
        h.expect("221").await;
        let db = Arc::clone(&h.db);
        assert_eq!(h.close().await, SubmissionOutcome::Done);
        assert_eq!(db.stats().await.unwrap().pending, 0);
    }
}
