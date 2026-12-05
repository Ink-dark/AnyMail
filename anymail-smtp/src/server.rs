//! TCP accept loop and STARTTLS upgrade (FR-R1, FR-R2).

use std::future::Future;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anymail_core::{IpConcurrency, RejectionCounter};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;

use crate::session::{Connection, SessionConfig, SessionContext, SessionOutcome};

/// Failure while building the TLS acceptor.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TlsError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("no certificate found in {0}")]
    NoCertificates(String),
    #[error("no private key found in {0}")]
    NoPrivateKey(String),
    #[error("invalid TLS configuration: {0}")]
    Config(String),
}

/// Builds a TLS acceptor from a PEM certificate chain and private key
/// (Let's Encrypt `fullchain.pem` + `privkey.pem`).
pub fn tls_acceptor(
    cert_path: impl AsRef<Path>,
    key_path: impl AsRef<Path>,
) -> Result<TlsAcceptor, TlsError> {
    let cert_path = cert_path.as_ref();
    let key_path = key_path.as_ref();

    let cert_file = std::fs::File::open(cert_path)?;
    let mut cert_reader = std::io::BufReader::new(cert_file);
    let certificates: Vec<_> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<_, _>>()
        .map_err(|e| TlsError::Config(format!("parse {}: {e}", cert_path.display())))?;
    if certificates.is_empty() {
        return Err(TlsError::NoCertificates(cert_path.display().to_string()));
    }

    let key_file = std::fs::File::open(key_path)?;
    let mut key_reader = std::io::BufReader::new(key_file);
    let key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| TlsError::Config(format!("parse {}: {e}", key_path.display())))?
        .ok_or_else(|| TlsError::NoPrivateKey(key_path.display().to_string()))?;

    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certificates, key)
        .map_err(|e| TlsError::Config(e.to_string()))?;

    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// The inbound SMTP server.
pub struct SmtpServer {
    listener: TcpListener,
    ctx: Arc<SessionContext>,
    tls: Option<TlsAcceptor>,
    max_connections: usize,
    per_ip: IpConcurrency,
    rejections: RejectionCounter,
}

impl SmtpServer {
    /// Binds to `addr` (e.g. `0.0.0.0:25`).
    pub async fn bind(
        addr: &str,
        ctx: Arc<SessionContext>,
        tls: Option<TlsAcceptor>,
    ) -> std::io::Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        Ok(Self {
            listener,
            ctx,
            tls,
            max_connections: 256,
            per_ip: IpConcurrency::new(0),
            rejections: RejectionCounter::default(),
        })
    }

    /// Applies the configured global and per-IP connection caps.
    pub fn with_connection_limits(mut self, max_connections: usize, per_ip: usize) -> Self {
        if max_connections > 0 {
            self.max_connections = max_connections;
        }
        self.per_ip = IpConcurrency::new(per_ip);
        self
    }

    /// Shares the rejection counter with the metrics registry.
    pub fn with_rejections(mut self, rejections: RejectionCounter) -> Self {
        self.rejections = rejections;
        self
    }

    /// Local address actually bound (useful when binding to port 0).
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Accepts connections until `shutdown` resolves, then waits up to 30s
    /// for in-flight sessions to finish.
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
                            tracing::warn!(error = %err, "accept failed");
                            // Avoid a hot loop on persistent errors (EMFILE).
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            continue;
                        }
                    };
                    let Some(slot) = self.per_ip.try_acquire(peer.ip()) else {
                        self.rejections.record();
                        tracing::warn!(
                            peer = %peer,
                            "rejecting SMTP connection: per-IP limit reached"
                        );
                        let mut stream = stream;
                        let _ = stream
                            .write_all(
                                b"421 4.7.0 Too many connections from your address\r\n",
                            )
                            .await;
                        let _ = stream.shutdown().await;
                        continue;
                    };
                    let ctx = Arc::clone(&self.ctx);
                    let tls = self.tls.clone();
                    let permits = Arc::clone(&permits);
                    sessions.spawn(async move {
                        let Ok(_permit) = permits.acquire_owned().await else {
                            return;
                        };
                        let _slot = slot;
                        serve_connection(stream, peer, ctx, tls).await;
                    });
                }
            }
        }

        tracing::info!("SMTP listener stopped accepting; draining sessions");
        let drain = async { while sessions.join_next().await.is_some() {} };
        if tokio::time::timeout(Duration::from_secs(30), drain)
            .await
            .is_err()
        {
            tracing::warn!("drain timeout exceeded; aborting remaining sessions");
            sessions.abort_all();
        }
    }
}

async fn serve_connection(
    stream: TcpStream,
    peer: SocketAddr,
    ctx: Arc<SessionContext>,
    tls: Option<TlsAcceptor>,
) {
    let _ = stream.set_nodelay(true);
    tracing::debug!(%peer, "connection accepted");

    let offer_tls = tls.is_some();
    let mut conn = Connection::new(stream);
    let outcome = conn.run(peer, &phase(&ctx, offer_tls)).await;
    match outcome {
        Ok(SessionOutcome::StartTls) => {
            let (stream, leftover) = conn.into_parts();
            if !leftover.is_empty() {
                // RFC 3207 §4.2: no pipelining across the TLS handshake.
                tracing::warn!(%peer, "client pipelined data before STARTTLS; dropping");
                return;
            }
            let Some(acceptor) = tls else {
                return;
            };
            match acceptor.accept(stream).await {
                Ok(tls_stream) => {
                    tracing::debug!(%peer, "STARTTLS established");
                    let mut conn = Connection::new(tls_stream);
                    let _ = conn.run_after_tls(peer, &phase(&ctx, false)).await;
                }
                Err(err) => tracing::debug!(%peer, error = %err, "TLS handshake failed"),
            }
        }
        Ok(SessionOutcome::Done) => {}
        Err(err) => tracing::debug!(%peer, error = %err, "session ended with io error"),
    }
    tracing::debug!(%peer, "connection closed");
}

/// Clone of the context with the STARTTLS capability toggled.
fn phase(ctx: &SessionContext, tls_offered: bool) -> SessionContext {
    SessionContext {
        config: SessionConfig {
            policy: Arc::clone(&ctx.config.policy),
            tls_offered,
        },
        handler: Arc::clone(&ctx.handler),
        db: Arc::clone(&ctx.db),
        spf: ctx.spf.clone(),
        auth: ctx.auth.clone(),
        filters: ctx.filters.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anymail_core::config::SmtpConfig;
    use anymail_store::{build_attachment_store, Database, MaildirWriter};
    use std::io::Write as _;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    #[tokio::test]
    async fn rejects_certificate_file_without_certificates() {
        let dir = tempfile::tempdir().unwrap();
        let cert = dir.path().join("cert.pem");
        std::fs::File::create(&cert)
            .unwrap()
            .write_all(b"not a cert")
            .unwrap();
        let key = dir.path().join("key.pem");
        std::fs::File::create(&key)
            .unwrap()
            .write_all(b"not a key")
            .unwrap();
        assert!(matches!(
            tls_acceptor(&cert, &key),
            Err(TlsError::NoCertificates(_))
        ));
    }

    #[tokio::test]
    async fn missing_key_file_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let cert = dir.path().join("cert.pem");
        let key = dir.path().join("missing.pem");
        assert!(matches!(tls_acceptor(&cert, &key), Err(TlsError::Io(_))));
    }

    #[tokio::test]
    async fn accepts_and_serves_a_plain_session() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::open_in_memory().unwrap());
        let store_cfg = anymail_core::config::StoreConfig {
            maildir: dir.path().to_path_buf(),
            ..anymail_core::config::StoreConfig::default()
        };
        let handler = Arc::new(crate::MailHandler::new(
            Arc::clone(&db),
            MaildirWriter::new(dir.path()),
            build_attachment_store(&store_cfg).unwrap(),
            store_cfg.attachment_threshold,
            0,
        ));
        let ctx = Arc::new(SessionContext {
            config: SessionConfig {
                policy: Arc::new(crate::ReceivePolicy::new(
                    SmtpConfig {
                        local_domains: vec!["example.com".into()],
                        greylist: false,
                        ..SmtpConfig::default()
                    },
                    "mail.example.com",
                )),
                tls_offered: false,
            },
            handler,
            db,
            spf: None,
            auth: None,
            filters: None,
        });

        let server = SmtpServer::bind("127.0.0.1:0", ctx, None).await.unwrap();
        let addr = server.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(server.run(async {
            let _ = rx.await;
        }));

        let stream = TcpStream::connect(addr).await.unwrap();
        let (read, mut write) = tokio::io::split(stream);
        let mut reader = BufReader::new(read);

        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("220 mail.example.com"), "{line:?}");

        write.write_all(b"EHLO client.test\r\n").await.unwrap();
        loop {
            let mut l = String::new();
            reader.read_line(&mut l).await.unwrap();
            let last = l.as_bytes().get(3) == Some(&b' ');
            if last {
                break;
            }
        }
        write.write_all(b"QUIT\r\n").await.unwrap();
        let mut bye = String::new();
        reader.read_line(&mut bye).await.unwrap();
        assert!(bye.starts_with("221"), "{bye:?}");

        let _ = tx.send(());
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("server stops")
            .unwrap();
    }
}
