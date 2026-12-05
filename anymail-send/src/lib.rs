//! # anymail-send
//!
//! Outbound mail backends for AnyMail. The backend is a **compile-time**
//! choice via mutually exclusive (and mandatory) Cargo features:
//!
//! * `backend-direct` (default): direct SMTP delivery to the recipient MX
//!   with self-managed DKIM signing (lettre + its DKIM signer).
//! * `backend-directmail`: relay through the specialized Python service in
//!   `services/directmail`, which wraps the official Aliyun Python SDK and
//!   supports advanced attachments. The old native FFI code is kept in
//!   `directmail_native.rs` but is no longer part of the module tree.
//!
//! Both expose the same unified API (`Sender::send(&Mail)`) so the upper
//! layer never knows which backend is compiled in. Building with zero or
//! both features triggers `compile_error!`.

#[cfg(all(feature = "backend-direct", feature = "backend-directmail"))]
compile_error!("只能启用一个发信后端 feature：backend-direct 与 backend-directmail 互斥");

#[cfg(not(any(feature = "backend-direct", feature = "backend-directmail")))]
compile_error!("必须启用一个发信后端 feature：backend-direct 或 backend-directmail");

use std::fmt;

/// Error type returned by [`Sender::send`]. Variants are backend-specific;
/// since exactly one backend exists per build, the type is fully known at
/// compile time.
#[cfg(feature = "backend-direct")]
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SendError {
    #[error("invalid mail: {0}")]
    InvalidMail(String),
    #[error("DNS lookup for {domain} failed: {message}")]
    Dns { domain: String, message: String },
    #[error("delivery via {host} failed: {message}")]
    Delivery { host: String, message: String },
    /// Permanent failure that must bounce immediately (e.g. null MX).
    #[error("permanent failure for {host}: {message}")]
    Permanent { host: String, message: String },
    #[error("DKIM signing failed: {0}")]
    Dkim(String),
    #[error("configuration error: {0}")]
    Config(String),
}

/// Error type returned by [`Sender::send`] (DirectMail backend).
#[cfg(feature = "backend-directmail")]
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SendError {
    #[error("invalid mail: {0}")]
    InvalidMail(String),
    #[error("configuration error: {0}")]
    Config(String),
    /// The Python relay failed. `status` is `None` for transport errors.
    #[error("DirectMail service error (status {status:?}): {message}")]
    Dm {
        status: Option<u16>,
        message: String,
    },
}

impl SendError {
    /// Heuristic for the outbound retry queue: transient errors (DNS
    /// temp-fail, 4xx SMTP, throttling) should be retried with backoff,
    /// permanent ones should bounce immediately.
    pub fn is_retryable(&self) -> bool {
        match self {
            #[cfg(feature = "backend-direct")]
            SendError::Dns { .. } | SendError::Delivery { .. } => true,
            #[cfg(feature = "backend-direct")]
            SendError::InvalidMail(_)
            | SendError::Dkim(_)
            | SendError::Config(_)
            | SendError::Permanent { .. } => false,
            #[cfg(feature = "backend-directmail")]
            SendError::Dm { status, .. } => {
                // Connection failures are transient; so are throttling and
                // 5xx responses from the relay.
                status.is_none_or(|code| code == 429 || code >= 500)
            }
            #[cfg(feature = "backend-directmail")]
            SendError::InvalidMail(_) | SendError::Config(_) => false,
        }
    }
}

/// A logical mail message, backend-independent.
#[derive(Debug, Clone)]
pub struct Mail {
    /// Envelope/From address, e.g. `you@yourdomain.com`.
    pub from: String,
    /// Optional display name for the sender.
    pub from_alias: Option<String>,
    /// Recipient addresses.
    pub to: Vec<String>,
    /// Subject.
    pub subject: String,
    /// Plain-text body.
    pub text: Option<String>,
    /// HTML body.
    pub html: Option<String>,
}

impl Mail {
    /// Validates the bare minimum: a parseable From and at least one
    /// recipient, and some body content.
    pub fn validate(&self) -> Result<(), SendError> {
        if self.from.is_empty() || !self.from.contains('@') {
            return Err(SendError::InvalidMail(format!(
                "bad from address {:?}",
                self.from
            )));
        }
        if self.to.is_empty() {
            return Err(SendError::InvalidMail("no recipients".into()));
        }
        for r in &self.to {
            if !r.contains('@') {
                return Err(SendError::InvalidMail(format!("bad recipient {r:?}")));
            }
        }
        if self.text.is_none() && self.html.is_none() {
            return Err(SendError::InvalidMail("empty body".into()));
        }
        Ok(())
    }
}

impl fmt::Display for Mail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "<{} -> {:?} subject={:?}>",
            self.from, self.to, self.subject
        )
    }
}

/// Per-message metadata for backends that need delivery context.
///
/// The queue provides a stable idempotency key so a lost HTTP response never
/// turns into a duplicate send; the direct backend ignores it.
#[derive(Debug, Clone, Default)]
pub struct SendMeta {
    /// Trace id propagated to the sidecar (and its logs).
    pub trace_id: Option<String>,
    /// Stable `<batch_id>:<recipient>` key (see the sidecar contract).
    pub idempotency_key: Option<String>,
}

/// Receipt of a successful send.
#[derive(Debug, Clone, Default)]
pub struct Receipt {
    /// Which backend handled the message (`"direct"` or `"directmail"`).
    pub backend: &'static str,
    /// Message-ID header of the delivered message (direct backend).
    pub message_id: Option<String>,
    /// DirectMail request id (directmail backend).
    pub request_id: Option<String>,
    /// DirectMail envelope id (directmail backend).
    pub env_id: Option<String>,
}

/// Name of the compiled backend, for metrics and diagnostics.
pub const BACKEND_NAME: &str = if cfg!(feature = "backend-direct") {
    "direct"
} else {
    "directmail"
};

#[cfg(feature = "backend-direct")]
mod arc;
#[cfg(feature = "backend-direct")]
mod direct;
#[cfg(feature = "backend-direct")]
mod dkim;
#[cfg(feature = "backend-direct")]
mod dmarc_report;
#[cfg(feature = "backend-direct")]
mod tls_policy;

#[cfg(feature = "backend-direct")]
pub use arc::{ArcSigner, ArcSignerConfig};
#[cfg(feature = "backend-direct")]
pub use direct::DirectConfig;
#[cfg(feature = "backend-direct")]
pub use dkim::{DkimKey, DkimKeyRing, DkimSignerConfig};
#[cfg(feature = "backend-direct")]
pub use dmarc_report::{AggregateRecord, DkimAuth, DmarcAggregate, SpfAuth};
#[cfg(feature = "backend-direct")]
pub use tls_policy::{MtaStsPolicy, PolicyMode, TlsRequirement};

#[cfg(feature = "backend-directmail")]
mod directmail;
#[cfg(feature = "backend-directmail")]
pub use directmail::DirectMailConfig;

/// Backend configuration consumed by [`Sender::from_config`].
#[cfg(feature = "backend-direct")]
pub type BackendConfig = DirectConfig;

/// Backend configuration consumed by [`Sender::from_config`].
#[cfg(feature = "backend-directmail")]
pub type BackendConfig = DirectMailConfig;

/// Unified sender handle. Construction is backend-specific (through
/// [`Sender::from_config`]) but the [`Sender::send`] signature is identical
/// for every backend, so callers never branch on the backend.
#[cfg(feature = "backend-direct")]
pub use direct::Sender;

#[cfg(feature = "backend-directmail")]
pub use directmail::Sender;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backend_name_matches_feature() {
        if cfg!(feature = "backend-direct") {
            assert_eq!(BACKEND_NAME, "direct");
        } else {
            assert_eq!(BACKEND_NAME, "directmail");
        }
    }

    #[test]
    fn mail_validation() {
        let mut m = Mail {
            from: "you@example.com".into(),
            from_alias: None,
            to: vec!["a@b.org".into()],
            subject: "s".into(),
            text: Some("hi".into()),
            html: None,
        };
        assert!(m.validate().is_ok());
        m.to.clear();
        assert!(m.validate().is_err());
    }
}
