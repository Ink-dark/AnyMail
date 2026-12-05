//! TCP listeners for plain IMAP (STARTTLS) and implicit TLS (IMAPS).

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

use crate::session::{ImapConnection, ImapContext, ImapOutcome};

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

/// Builds a TLS acceptor from a PEM certificate chain and private key.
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

/// The IMAP server.
pub struct ImapServer {
    listener: TcpListener,
    ctx: Arc<ImapContext>,
    tls: Option<TlsAcceptor>,
    implicit_tls: bool,
    max_connections: usize,
    per_ip: IpConcurrency,
    rejections: RejectionCounter,
}

impl ImapServer {
    /// Binds a plaintext listener that advertises STARTTLS when `tls` is set.
    pub async fn bind(
        addr: &str,
        ctx: Arc<ImapContext>,
        tls: Option<TlsAcceptor>,
    ) -> std::io::Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        Ok(Self {
            listener,
            ctx,
            tls,
            implicit_tls: false,
            max_connections: 256,
            per_ip: IpConcurrency::new(0),
            rejections: RejectionCounter::default(),
        })
    }

    /// Binds an implicit-TLS listener (port 993).
    pub async fn bind_implicit(
        addr: &str,
        ctx: Arc<ImapContext>,
        tls: TlsAcceptor,
    ) -> std::io::Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        Ok(Self {
            listener,
            ctx,
            tls: Some(tls),
            implicit_tls: true,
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
                            tracing::warn!(error = %err, "IMAP accept failed");
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            continue;
                        }
                    };
                    let Some(slot) = self.per_ip.try_acquire(peer.ip()) else {
                        self.rejections.record();
                        tracing::warn!(
                            peer = %peer,
                            "rejecting IMAP connection: per-IP limit reached"
                        );
                        if self.implicit_tls {
                            // No plaintext greeting is allowed before TLS.
                            drop(stream);
                        } else {
                            let mut stream = stream;
                            let _ = stream
                                .write_all(
                                    b"* BYE Too many connections from your address\r\n",
                                )
                                .await;
                            let _ = stream.shutdown().await;
                        }
                        continue;
                    };
                    let ctx = Arc::clone(&self.ctx);
                    let tls = self.tls.clone();
                    let implicit = self.implicit_tls;
                    let permits = Arc::clone(&permits);
                    sessions.spawn(async move {
                        let Ok(_permit) = permits.acquire_owned().await else {
                            return;
                        };
                        let _slot = slot;
                        serve_connection(stream, peer, ctx, tls, implicit).await;
                    });
                }
            }
        }

        tracing::info!("IMAP listener stopped accepting; draining sessions");
        let drain = async { while sessions.join_next().await.is_some() {} };
        if tokio::time::timeout(Duration::from_secs(30), drain)
            .await
            .is_err()
        {
            tracing::warn!("drain timeout exceeded; aborting remaining IMAP sessions");
            sessions.abort_all();
        }
    }
}

async fn serve_connection(
    stream: TcpStream,
    peer: SocketAddr,
    ctx: Arc<ImapContext>,
    tls: Option<TlsAcceptor>,
    implicit_tls: bool,
) {
    let _ = stream.set_nodelay(true);
    tracing::debug!(%peer, implicit_tls, "IMAP connection accepted");

    if implicit_tls {
        let Some(acceptor) = tls else {
            tracing::warn!(%peer, "implicit TLS listener without a TLS acceptor");
            return;
        };
        match acceptor.accept(stream).await {
            Ok(tls_stream) => {
                let mut connection = ImapConnection::new(tls_stream);
                let _ = connection.run(peer, &ctx, true, true).await;
            }
            Err(err) => tracing::debug!(%peer, error = %err, "IMAP TLS handshake failed"),
        }
        return;
    }

    let mut connection = ImapConnection::new(stream);
    match connection.run(peer, &ctx, false, true).await {
        Ok(ImapOutcome::StartTls) => {
            let (stream, leftover) = connection.into_parts();
            if !leftover.is_empty() {
                tracing::warn!(%peer, "client pipelined data before IMAP STARTTLS; dropping");
                return;
            }
            let Some(acceptor) = tls else {
                return;
            };
            match acceptor.accept(stream).await {
                Ok(tls_stream) => {
                    tracing::debug!(%peer, "IMAP STARTTLS established");
                    let mut connection = ImapConnection::new(tls_stream);
                    let _ = connection.run(peer, &ctx, true, false).await;
                }
                Err(err) => tracing::debug!(%peer, error = %err, "IMAP TLS handshake failed"),
            }
        }
        Ok(ImapOutcome::Done) => {}
        Err(err) => tracing::debug!(%peer, error = %err, "IMAP session ended with io error"),
    }
    tracing::debug!(%peer, "IMAP connection closed");
}
