//! Configuration model mirroring `anymail.toml` (PRD §8).

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Top-level configuration, loaded from `anymail.toml`.
///
/// Every section has defaults so an operator only writes the keys that differ
/// from the reference deployment.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AnyMailConfig {
    pub server: ServerConfig,
    pub send: SendConfig,
    pub smtp: SmtpConfig,
    pub submission: SubmissionConfig,
    pub imap: ImapConfig,
    pub store: StoreConfig,
    pub queue: QueueConfig,
    pub metrics: MetricsConfig,
    pub security: SecurityConfig,
}

impl AnyMailConfig {
    /// Loads and validates configuration from a TOML file.
    pub fn load(path: impl AsRef<std::path::Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        let raw = std::fs::read_to_string(path).map_err(|e| ConfigError::Io {
            path: path.display().to_string(),
            message: e.to_string(),
        })?;
        Self::from_toml_str(&raw)
    }

    /// Parses and validates configuration from a TOML string.
    pub fn from_toml_str(raw: &str) -> Result<Self, ConfigError> {
        let cfg: AnyMailConfig =
            toml::from_str(raw).map_err(|e| ConfigError::Parse(e.to_string()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Semantic checks that TOML parsing alone cannot express. The most
    /// important one is PRD §8: the configured backend must be the one this
    /// binary was compiled with.
    pub fn validate(&self) -> Result<(), ConfigError> {
        #[cfg(all(feature = "backend-direct", feature = "backend-directmail"))]
        compile_error!("anymail-core: exactly one backend feature must be enabled");

        match self.send.backend {
            SendBackend::Direct if cfg!(feature = "backend-direct") => {}
            SendBackend::DirectMail if cfg!(feature = "backend-directmail") => {}
            SendBackend::Direct => {
                return Err(ConfigError::Semantic(
                    "[send].backend = \"direct\" but this binary was built with the \
                     directmail backend; rebuild with --features backend-direct"
                        .into(),
                ))
            }
            SendBackend::DirectMail => {
                return Err(ConfigError::Semantic(
                    "[send].backend = \"directmail\" but this binary was built with the \
                     direct backend; rebuild with --features backend-directmail"
                        .into(),
                ))
            }
        }

        if self.server.listen.parse::<std::net::SocketAddr>().is_err() {
            return Err(ConfigError::Semantic(format!(
                "invalid [server].listen {:?}",
                self.server.listen
            )));
        }
        if self.server.helo_domain.is_empty() {
            return Err(ConfigError::Semantic(
                "[server].helo_domain must be set (it must match the PTR record)".into(),
            ));
        }
        if self.smtp.local_domains.is_empty() {
            return Err(ConfigError::Semantic(
                "[smtp].local_domains must list at least one domain (anti-open-relay)".into(),
            ));
        }
        for domain in &self.smtp.local_domains {
            if domain.is_empty() || domain.contains('@') {
                return Err(ConfigError::Semantic(format!(
                    "[smtp].local_domains entry {domain:?} is not a bare domain"
                )));
            }
        }
        if self.metrics.listen.parse::<std::net::SocketAddr>().is_err() {
            return Err(ConfigError::Semantic(format!(
                "invalid [metrics].listen {:?}",
                self.metrics.listen
            )));
        }
        if self
            .submission
            .listen
            .parse::<std::net::SocketAddr>()
            .is_err()
        {
            return Err(ConfigError::Semantic(format!(
                "invalid [submission].listen {:?}",
                self.submission.listen
            )));
        }
        if self.imap.listen.parse::<std::net::SocketAddr>().is_err() {
            return Err(ConfigError::Semantic(format!(
                "invalid [imap].listen {:?}",
                self.imap.listen
            )));
        }
        if let Some(imaps) = &self.imap.imaps_listen {
            if imaps.parse::<std::net::SocketAddr>().is_err() {
                return Err(ConfigError::Semantic(format!(
                    "invalid [imap].imaps_listen {imaps:?}"
                )));
            }
        }
        for (name, value) in [
            ("[smtp].max_connections", self.smtp.max_connections),
            (
                "[submission].max_connections",
                self.submission.max_connections,
            ),
            ("[imap].max_connections", self.imap.max_connections),
        ] {
            if value == 0 {
                return Err(ConfigError::Semantic(format!(
                    "{name} must be > 0 (use max_connections_per_ip = 0 to disable the per-IP cap)"
                )));
            }
        }
        if self.queue.max_attempts == 0 {
            return Err(ConfigError::Semantic(
                "[queue].max_attempts must be > 0".into(),
            ));
        }
        if self.queue.backoff_base_secs == 0 {
            return Err(ConfigError::Semantic(
                "[queue].backoff_base_secs must be > 0".into(),
            ));
        }
        if self.queue.delivery_timeout_secs == 0 {
            return Err(ConfigError::Semantic(
                "[queue].delivery_timeout_secs must be > 0".into(),
            ));
        }
        if self.queue.lease_secs <= self.queue.delivery_timeout_secs {
            return Err(ConfigError::Semantic(format!(
                "[queue].lease_secs ({}) must exceed delivery_timeout_secs ({}) so a slow \
                 attempt cannot be claimed twice",
                self.queue.lease_secs, self.queue.delivery_timeout_secs
            )));
        }
        if self.queue.dead_retention_secs == 0 {
            return Err(ConfigError::Semantic(
                "[queue].dead_retention_secs must be > 0".into(),
            ));
        }
        if self.queue.backoff_max_secs < self.queue.backoff_base_secs {
            return Err(ConfigError::Semantic(
                "[queue].backoff_max_secs must be >= backoff_base_secs".into(),
            ));
        }
        if self.security.max_login_attempts == 0 {
            return Err(ConfigError::Semantic(
                "[security].max_login_attempts must be > 0".into(),
            ));
        }
        if self.security.login_window_secs == 0 {
            return Err(ConfigError::Semantic(
                "[security].login_window_secs must be > 0".into(),
            ));
        }
        if self.security.lockout_secs == 0 {
            return Err(ConfigError::Semantic(
                "[security].lockout_secs must be > 0".into(),
            ));
        }
        Ok(())
    }
}

/// Errors produced while loading or validating configuration.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigError {
    #[error("failed to read {path}: {message}")]
    Io { path: String, message: String },
    #[error("invalid TOML: {0}")]
    Parse(String),
    #[error("semantic error: {0}")]
    Semantic(String),
}

/// `[server]` — inbound listener identity.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    /// Address the SMTP receiver binds, e.g. `0.0.0.0:25`.
    pub listen: String,
    /// HELO/EHLO domain announced by this server; must match the PTR record
    /// of the egress IP (PRD §10).
    pub helo_domain: String,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: "0.0.0.0:25".into(),
            helo_domain: "mail.example.com".into(),
        }
    }
}

/// Which send backend is configured. Must match the compiled feature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SendBackend {
    /// Direct MX delivery with self-managed DKIM.
    Direct,
    /// Aliyun DirectMail relay.
    DirectMail,
}

impl Default for SendBackend {
    /// Defaults to the backend this binary was compiled with, so a config
    /// without a `[send]` section still boots.
    fn default() -> Self {
        if cfg!(feature = "backend-directmail") {
            Self::DirectMail
        } else {
            Self::Direct
        }
    }
}

/// `[send]` — backend selection and per-backend options.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SendConfig {
    pub backend: SendBackend,
    pub direct: DirectSection,
    pub directmail: DirectMailSection,
}

/// `[send.direct]`
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DirectSection {
    /// DKIM selector (`s=`), published at `<selector>._domainkey.<domain>`.
    pub dkim_selector: Option<String>,
    /// Path to the PKCS#1 PEM private key (2048-bit per FR-A2).
    pub dkim_key_path: Option<PathBuf>,
    /// Signing domain override (`d=`); defaults to the From domain.
    pub dkim_domain: Option<String>,
    /// Outbound rate limit in messages/minute; keep low during IP warm-up.
    pub rate_limit_per_minute: u32,
    /// Require STARTTLS for outbound delivery. When true (default), a missing
    /// or failing upgrade aborts the attempt instead of sending plaintext.
    pub require_tls: bool,
    /// Opportunistic STARTTLS; only used when `require_tls = false`.
    pub opportunistic_tls: bool,
    /// Per-MX connect timeout.
    pub connect_timeout_secs: u64,
}

impl Default for DirectSection {
    fn default() -> Self {
        Self {
            dkim_selector: Some("default".into()),
            dkim_key_path: None,
            dkim_domain: None,
            rate_limit_per_minute: 30,
            require_tls: true,
            opportunistic_tls: true,
            connect_timeout_secs: 30,
        }
    }
}

/// `[send.directmail]` — AccessKeys are read from the environment
/// (`ALIBABA_CLOUD_ACCESS_KEY_ID` / `ALIBABA_CLOUD_ACCESS_KEY_SECRET`),
/// never from this file (PRD §8).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DirectMailSection {
    pub region: String,
    pub endpoint: Option<String>,
    pub from_alias: Option<String>,
    pub timeout_secs: u64,
}

impl Default for DirectMailSection {
    fn default() -> Self {
        Self {
            region: "cn-hangzhou".into(),
            endpoint: None,
            from_alias: Some("noreply".into()),
            timeout_secs: 10,
        }
    }
}

/// `[smtp]` — receiving policy.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SmtpConfig {
    /// Domains this server accepts mail for (anti-open-relay allowlist).
    pub local_domains: Vec<String>,
    /// TLS certificate chain (Let's Encrypt `fullchain.pem`).
    pub tls_cert: Option<PathBuf>,
    /// TLS private key (`privkey.pem`).
    pub tls_key: Option<PathBuf>,
    /// Maximum accepted message size in bytes.
    pub max_message_size: u32,
    /// Enable greylisting of unknown (ip, sender, recipient) triples with a
    /// 4xx soft rejection (FR-R6).
    pub greylist: bool,
    /// Greylist defer window in seconds.
    pub greylist_window_secs: u64,
    /// Maximum concurrent inbound SMTP connections.
    pub max_connections: usize,
    /// Maximum concurrent connections from one peer IP (0 = unlimited).
    pub max_connections_per_ip: usize,
}

impl Default for SmtpConfig {
    fn default() -> Self {
        Self {
            local_domains: vec!["example.com".into()],
            tls_cert: None,
            tls_key: None,
            max_message_size: 25 * 1024 * 1024,
            greylist: true,
            greylist_window_secs: 300,
            max_connections: 256,
            max_connections_per_ip: 20,
        }
    }
}

impl SmtpConfig {
    /// Whether both TLS files are configured (STARTTLS is only advertised then).
    pub fn tls_enabled(&self) -> bool {
        self.tls_cert.is_some() && self.tls_key.is_some()
    }
}

/// `[submission]` — authenticated mail submission (RFC 6409).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SubmissionConfig {
    /// Address the submission listener binds, e.g. `0.0.0.0:587`.
    pub listen: String,
    /// Maximum accepted message size in bytes.
    pub max_message_size: u32,
    /// Whether AUTH is allowed before STARTTLS. Keep `false` in production.
    pub allow_plaintext_auth: bool,
    /// Maximum concurrent submission connections.
    pub max_connections: usize,
    /// Maximum concurrent connections from one peer IP (0 = unlimited).
    pub max_connections_per_ip: usize,
}

impl Default for SubmissionConfig {
    fn default() -> Self {
        Self {
            listen: "0.0.0.0:587".into(),
            max_message_size: 25 * 1024 * 1024,
            allow_plaintext_auth: false,
            max_connections: 256,
            max_connections_per_ip: 20,
        }
    }
}

/// `[imap]` — IMAP4rev1 mail access.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ImapConfig {
    /// IMAP listener with STARTTLS, e.g. `0.0.0.0:143`.
    pub listen: String,
    /// Optional implicit-TLS listener, e.g. `0.0.0.0:993`.
    pub imaps_listen: Option<String>,
    /// Whether LOGIN/AUTHENTICATE are allowed without TLS.
    pub allow_plaintext_auth: bool,
    /// Maximum size accepted by `APPEND`.
    pub max_append_size: u32,
    /// Maximum concurrent IMAP connections (shared by 143 and 993).
    pub max_connections: usize,
    /// Maximum concurrent connections from one peer IP (0 = unlimited).
    pub max_connections_per_ip: usize,
}

impl Default for ImapConfig {
    fn default() -> Self {
        Self {
            listen: "0.0.0.0:143".into(),
            imaps_listen: None,
            allow_plaintext_auth: false,
            max_append_size: 25 * 1024 * 1024,
            max_connections: 256,
            max_connections_per_ip: 20,
        }
    }
}

/// `[store]`
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct StoreConfig {
    /// Maildir root, e.g. `/var/mail/anymail`.
    pub maildir: PathBuf,
    /// SQLite metadata database path.
    pub db_path: PathBuf,
    /// Attachment offload threshold in bytes (FR-R5: >2MB to object storage).
    pub attachment_threshold: u64,
    /// Attachment backend: `local` or `oss`.
    pub attachment_store: String,
    /// OSS bucket (attachment_store = "oss").
    pub oss_bucket: Option<String>,
    /// OSS region, e.g. `oss-cn-hangzhou`.
    pub oss_region: Option<String>,
    /// OSS endpoint override.
    pub oss_endpoint: Option<String>,
    /// Per-mailbox quota in bytes; `0` disables quota enforcement.
    pub mailbox_quota_bytes: u64,
}

impl Default for StoreConfig {
    fn default() -> Self {
        Self {
            maildir: PathBuf::from("/var/mail/anymail"),
            db_path: PathBuf::from("/var/lib/anymail/anymail.db"),
            attachment_threshold: 2 * 1024 * 1024,
            attachment_store: "local".into(),
            oss_bucket: None,
            oss_region: None,
            oss_endpoint: None,
            mailbox_quota_bytes: 0,
        }
    }
}

/// `[queue]`
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct QueueConfig {
    /// Maximum delivery attempts before a message is marked dead.
    pub max_attempts: u32,
    /// Base delay for exponential backoff: attempt `n` waits
    /// `base * 2^(n-1)`.
    pub backoff_base_secs: u64,
    /// Upper bound for a single backoff delay.
    pub backoff_max_secs: u64,
    /// How often the worker scans for due messages.
    pub poll_interval_secs: u64,
    /// Maximum messages claimed per scan.
    pub batch_size: usize,
    /// Envelope sender used for delivery status notifications (bounces).
    /// When unset the service uses `MAILER-DAEMON@<helo_domain>`.
    pub bounce_from: Option<String>,
    /// Hard timeout for one delivery attempt (DNS + connect + TLS + DATA).
    /// Timed-out attempts are retried with backoff.
    pub delivery_timeout_secs: u64,
    /// How long a claimed row stays invisible to other workers. Must exceed
    /// `delivery_timeout_secs` so a slow attempt is never delivered twice.
    pub lease_secs: u64,
    /// Dead rows older than this are purged so the queue does not grow
    /// without bound. Diagnostics remain in the logs.
    pub dead_retention_secs: u64,
}

impl Default for QueueConfig {
    fn default() -> Self {
        Self {
            max_attempts: 8,
            backoff_base_secs: 60,
            backoff_max_secs: 12 * 3600,
            poll_interval_secs: 10,
            batch_size: 16,
            bounce_from: None,
            delivery_timeout_secs: 120,
            lease_secs: 600,
            dead_retention_secs: 7 * 24 * 3600,
        }
    }
}

/// `[security]` — authentication hardening.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SecurityConfig {
    /// Failed logins allowed per `login_window_secs` before a lockout.
    pub max_login_attempts: u32,
    /// Window over which failed logins are counted.
    pub login_window_secs: u64,
    /// How long an account/IP pair stays locked after too many failures.
    pub lockout_secs: u64,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            max_login_attempts: 5,
            login_window_secs: 300,
            lockout_secs: 900,
        }
    }
}

/// `[metrics]`
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MetricsConfig {
    /// Address for the `/healthz` and `/metrics` endpoints.
    pub listen: String,
}

impl Default for MetricsConfig {
    fn default() -> Self {
        Self {
            listen: "0.0.0.0:9100".into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
[server]
listen = "0.0.0.0:25"
helo_domain = "mail.yourdomain.com"

[send]
backend = "direct"

[send.direct]
dkim_selector = "default"
dkim_key_path = "/etc/anymail/dkim.key"

[send.directmail]
region = "cn-hangzhou"
from_alias = "noreply"

[smtp]
local_domains = ["yourdomain.com"]

[store]
maildir = "/var/mail/anymail"
oss_bucket = "anymail-attachments"

[queue]
max_attempts = 8

[metrics]
listen = "0.0.0.0:9100"
"#;

    /// The sample config wired to whichever backend this build selected.
    fn sample() -> String {
        let backend = if cfg!(feature = "backend-direct") {
            "direct"
        } else {
            "directmail"
        };
        SAMPLE.replace("backend = \"direct\"", &format!("backend = \"{backend}\""))
    }

    #[test]
    fn parses_prd_sample_config() {
        let cfg = AnyMailConfig::from_toml_str(&sample()).expect("valid");
        assert_eq!(cfg.server.helo_domain, "mail.yourdomain.com");
        if cfg!(feature = "backend-direct") {
            assert_eq!(cfg.send.backend, SendBackend::Direct);
        } else {
            assert_eq!(cfg.send.backend, SendBackend::DirectMail);
        }
        assert_eq!(cfg.send.direct.dkim_selector.as_deref(), Some("default"));
        assert_eq!(cfg.smtp.local_domains, vec!["yourdomain.com"]);
        assert_eq!(cfg.store.maildir, PathBuf::from("/var/mail/anymail"));
        assert_eq!(cfg.store.oss_bucket.as_deref(), Some("anymail-attachments"));
    }

    #[test]
    fn defaults_roundtrip_without_sections() {
        let cfg =
            AnyMailConfig::from_toml_str("[smtp]\nlocal_domains = [\"a.test\"]\n").expect("valid");
        assert_eq!(cfg.queue.max_attempts, 8);
        assert_eq!(cfg.metrics.listen, "0.0.0.0:9100");
        assert_eq!(cfg.store.attachment_threshold, 2 * 1024 * 1024);
    }

    #[test]
    fn rejects_backend_feature_mismatch() {
        let other = if cfg!(feature = "backend-direct") {
            "directmail"
        } else {
            "direct"
        };
        let raw = SAMPLE.replace("backend = \"direct\"", &format!("backend = \"{other}\""));
        let err = AnyMailConfig::from_toml_str(&raw).expect_err("mismatch must fail");
        assert!(matches!(err, ConfigError::Semantic(_)));
    }

    #[test]
    fn rejects_invalid_listen() {
        let raw = sample().replace("listen = \"0.0.0.0:25\"", "listen = \"nope\"");
        assert!(AnyMailConfig::from_toml_str(&raw).is_err());
    }

    #[test]
    fn rejects_zero_connection_limits() {
        let raw = sample().replace("[smtp]", "[smtp]\nmax_connections = 0");
        let err = AnyMailConfig::from_toml_str(&raw).expect_err("zero cap must fail");
        assert!(err.to_string().contains("max_connections"), "{err}");
    }

    #[test]
    fn rejects_lease_shorter_than_delivery_timeout() {
        let raw = sample().replace(
            "[queue]",
            "[queue]\ndelivery_timeout_secs = 300\nlease_secs = 300",
        );
        let err = AnyMailConfig::from_toml_str(&raw).expect_err("lease must exceed timeout");
        assert!(err.to_string().contains("lease_secs"), "{err}");
    }

    #[test]
    fn queue_timing_defaults_are_safe() {
        let cfg = AnyMailConfig::from_toml_str(
            "[server]\nhelo_domain = \"mail.example.com\"\n[smtp]\nlocal_domains = [\"example.com\"]\n",
        )
        .expect("valid");
        assert!(cfg.queue.lease_secs > cfg.queue.delivery_timeout_secs);
        assert_eq!(cfg.queue.dead_retention_secs, 7 * 24 * 3600);
    }

    #[test]
    fn connection_limits_default_to_sane_values() {
        let cfg = AnyMailConfig::from_toml_str(
            "[server]\nhelo_domain = \"mail.example.com\"\n[smtp]\nlocal_domains = [\"example.com\"]\n",
        )
        .expect("valid");
        assert_eq!(cfg.smtp.max_connections, 256);
        assert_eq!(cfg.smtp.max_connections_per_ip, 20);
        assert_eq!(cfg.submission.max_connections_per_ip, 20);
        assert_eq!(cfg.imap.max_connections_per_ip, 20);
    }

    #[test]
    fn rejects_open_relay_config_without_domains() {
        let raw = sample().replace("local_domains = [\"yourdomain.com\"]", "local_domains = []");
        let err = AnyMailConfig::from_toml_str(&raw).expect_err("empty local domains");
        assert!(err.to_string().contains("local_domains"));
    }

    #[test]
    fn rejects_bad_backoff_window() {
        let raw = sample().replace(
            "max_attempts = 8",
            "backoff_base_secs = 100\nbackoff_max_secs = 10",
        );
        assert!(AnyMailConfig::from_toml_str(&raw).is_err());
    }

    #[test]
    fn loads_from_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("anymail.toml");
        std::fs::write(&path, sample()).unwrap();
        let cfg = AnyMailConfig::load(&path).unwrap();
        assert_eq!(cfg.server.listen, "0.0.0.0:25");
        assert!(AnyMailConfig::load(dir.path().join("missing.toml")).is_err());
    }
}
