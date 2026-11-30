//! Configuration model mirroring `anymail.toml` (PRD §8).

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Top-level configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AnyMailConfig {
    pub server: ServerConfig,
    pub send: SendConfig,
    pub smtp: SmtpConfig,
    pub store: StoreConfig,
    pub queue: QueueConfig,
    pub metrics: MetricsConfig,
}

impl Default for AnyMailConfig {
    fn default() -> Self {
        Self {
            server: ServerConfig::default(),
            send: SendConfig::default(),
            smtp: SmtpConfig::default(),
            store: StoreConfig::default(),
            queue: QueueConfig::default(),
            metrics: MetricsConfig::default(),
        }
    }
}

impl AnyMailConfig {
    /// Loads configuration from a TOML file.
    pub fn load(path: impl AsRef<std::path::Path>) -> Result<Self, ConfigError> {
        let raw = std::fs::read_to_string(path.as_ref()).map_err(|e| ConfigError::Io {
            path: path.as_ref().display().to_string(),
            message: e.to_string(),
        })?;
        Self::from_toml_str(&raw)
    }

    /// Parses configuration from a TOML string.
    pub fn from_toml_str(raw: &str) -> Result<Self, ConfigError> {
        let cfg: AnyMailConfig =
            toml::from_str(raw).map_err(|e| ConfigError::Parse(e.to_string()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates semantic consistency (PRD §6: the configured backend must
    /// match the compiled feature, which is a compile-time fact).
    pub fn validate(&self) -> Result<(), ConfigError> {
        match self.send.backend {
            #[cfg(feature = "backend-direct")]
            SendBackend::Direct => {}
            #[cfg(feature = "backend-directmail")]
            SendBackend::DirectMail => {}
            #[cfg(not(feature = "backend-direct"))]
            SendBackend::Direct => {
                return Err(ConfigError::Semantic(
                    "config backend = \"direct\" but this binary was built with the \
                     directmail backend (feature mismatch)"
                        .into(),
                ));
            }
            #[cfg(not(feature = "backend-directmail"))]
            SendBackend::DirectMail => {
                return Err(ConfigError::Semantic(
                    "config backend = \"directmail\" but this binary was built with the \
                     direct backend (feature mismatch)"
                        .into(),
                ));
            }
        }
        if self.server.listen.parse::<std::net::SocketAddr>().is_err() {
            return Err(ConfigError::Semantic(format!("invalid [server].listen {:?}", self.server.listen)));
        }
        if self.server.helo_domain.is_empty() {
            return Err(ConfigError::Semantic("[server].helo_domain must be set".into()));
        }
        if self.smtp.local_domains.is_empty() {
            return Err(ConfigError::Semantic("[smtp].local_domains must contain at least one domain".into()));
        }
        if self.metrics.listen.parse::<std::net::SocketAddr>().is_err() {
            return Err(ConfigError::Semantic(format!("invalid [metrics].listen {:?}", self.metrics.listen)));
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
    /// HELO/EHLO domain announced by this server (also the PTR target).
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

/// Which send backend is compiled in and configured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SendBackend {
    /// Direct MX delivery with self-signed DKIM.
    Direct,
    /// Aliyun DirectMail relay.
    DirectMail,
}

/// `[send]` — backend selection and per-backend options.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SendConfig {
    pub backend: SendBackend,
    pub direct: DirectSection,
    pub directmail: DirectMailSection,
}

impl Default for SendConfig {
    fn default() -> Self {
        Self {
            backend: SendBackend::Direct,
            direct: DirectSection::default(),
            directmail: DirectMailSection::default(),
        }
    }
}

/// `[send.direct]`
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DirectSection {
    /// DKIM selector (`s=`), published at `<selector>._domainkey.<domain>`.
    pub dkim_selector: Option<String>,
    /// Path to the PKCS#1 PEM private key (2048-bit, FR-A2).
    pub dkim_key_path: Option<PathBuf>,
    /// Signing domain override; defaults to the From domain.
    pub dkim_domain: Option<String>,
    /// Outbound rate limit (messages/minute); lower during IP warm-up.
    pub rate_limit_per_minute: u32,
    /// Opportunistic STARTTLS for MTA-to-MTA delivery.
    pub opportunistic_tls: bool,
    /// Per-MX connect timeout seconds.
    pub connect_timeout_secs: u64,
}

impl Default for DirectSection {
    fn default() -> Self {
        Self {
            dkim_selector: Some("default".into()),
            dkim_key_path: None,
            dkim_domain: None,
            rate_limit_per_minute: 30,
            opportunistic_tls: true,
            connect_timeout_secs: 30,
        }
    }
}

/// `[send.directmail]` — AccessKeys are read from the environment
/// (`ALIBABA_CLOUD_ACCESS_KEY_ID` / `_SECRET`), never from this file.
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
    /// Domains this server receives mail for (anti-open-relay allowlist).
    pub local_domains: Vec<String>,
    /// TLS certificate chain (Let's Encrypt `fullchain.pem`).
    pub tls_cert: Option<PathBuf>,
    /// TLS private key (`privkey.pem`).
    pub tls_key: Option<PathBuf>,
    /// Maximum accepted message size in bytes (DATA).
    pub max_message_size: u32,
    /// Enable greylisting of unknown (ip, sender, recipient) triples with
    /// a 4xx soft rejection (FR-R6).
    pub greylist: bool,
    /// Greylist defer window in seconds.
    pub greylist_window_secs: u64,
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
        }
    }
}

impl SmtpConfig {
    /// Whether both TLS files are configured (STARTTLS advertised only then).
    pub fn tls_enabled(&self) -> bool {
        self.tls_cert.is_some() && self.tls_key.is_some()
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
    /// Attachment offload threshold in bytes (FR-R5: >2MB to object store).
    pub attachment_threshold: u64,
    /// Attachment backend: `local` (filesystem) or `oss`.
    pub attachment_store: String,
    /// OSS bucket (attachment_store = "oss").
    pub oss_bucket: Option<String>,
    /// OSS region, e.g. `oss-cn-hangzhou`.
    pub oss_region: Option<String>,
    /// OSS endpoint override.
    pub oss_endpoint: Option<String>,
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
        }
    }
}

/// `[queue]`
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct QueueConfig {
    /// Maximum delivery attempts before a message is marked dead.
    pub max_attempts: u32,
    /// Base delay in seconds for exponential backoff (attempt n waits
    /// base * 2^(n-1)).
    pub backoff_base_secs: u64,
    /// Upper bound for a single backoff delay.
    pub backoff_max_secs: u64,
}

impl Default for QueueConfig {
    fn default() -> Self {
        Self {
            max_attempts: 8,
            backoff_base_secs: 60,
            backoff_max_secs: 12 * 3600,
        }
    }
}

/// `[metrics]`
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MetricsConfig {
    /// Address for the `/healthz` + `/metrics` endpoints.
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

[queue]
max_attempts = 8

[metrics]
listen = "0.0.0.0:9100"
"#;

    #[test]
    fn parses_prd_sample_config() {
        let cfg = AnyMailConfig::from_toml_str(SAMPLE).expect("valid");
        assert_eq!(cfg.server.helo_domain, "mail.yourdomain.com");
        assert_eq!(cfg.send.backend, SendBackend::Direct);
        assert_eq!(cfg.send.direct.dkim_selector.as_deref(), Some("default"));
        assert_eq!(cfg.smtp.local_domains, vec!["yourdomain.com"]);
        assert_eq!(cfg.store.maildir, PathBuf::from("/var/mail/anymail"));
    }

    #[test]
    fn rejects_feature_mismatch() {
        // Default backend is "direct"; with the directmail-only build this
        // must be rejected at validation time.
        let raw = SAMPLE.replace("backend = \"direct\"", "backend = \"directmail\"");
        #[cfg(not(feature = "backend-directmail"))]
        assert!(AnyMailConfig::from_toml_str(&raw).is_err());
        #[cfg(feature = "backend-directmail")]
        assert!(AnyMailConfig::from_toml_str(&raw).is_ok());
    }

    #[test]
    fn rejects_bad_listen() {
        let raw = SAMPLE.replace("listen = \"0.0.0.0:25\"", "listen = \"nope\"");
        assert!(AnyMailConfig::from_toml_str(&raw).is_err());
    }
}
