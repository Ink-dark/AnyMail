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
    pub api: ApiConfig,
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

        if matches!(self.send.backend, SendBackend::DirectMail) {
            let url = self.send.directmail.service_url.trim();
            if url.is_empty() {
                return Err(ConfigError::Semantic(
                    "[send.directmail].service_url must be set when backend = \"directmail\""
                        .into(),
                ));
            }
            if !url.starts_with("http://") && !url.starts_with("https://") {
                return Err(ConfigError::Semantic(format!(
                    "[send.directmail].service_url must be an http(s) URL, got {url:?}"
                )));
            }
            // The sidecar fails closed without a token; catch the mistake at
            // startup instead of on the first outbound message.
            let token = self
                .send
                .directmail
                .token
                .as_deref()
                .map(str::trim)
                .unwrap_or_default();
            if token.is_empty() {
                return Err(ConfigError::Semantic(
                    "[send.directmail].token must be set when backend = \"directmail\"".into(),
                ));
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
        if self.api.listen.parse::<std::net::SocketAddr>().is_err() {
            return Err(ConfigError::Semantic(format!(
                "invalid [api].listen {:?}",
                self.api.listen
            )));
        }
        // Same port on any interface would collide at bind time; keep the two
        // listeners unambiguous instead of relying on bind-order luck.
        let api_port = self.api.listen.rsplit_once(':').map(|(_, port)| port);
        let metrics_port = self.metrics.listen.rsplit_once(':').map(|(_, port)| port);
        if api_port.is_some() && api_port == metrics_port {
            return Err(ConfigError::Semantic(
                "[api].listen and [metrics].listen must use different ports: one serves \
                 /status and the business API, the other serves /_ops"
                    .into(),
            ));
        }
        if self.api.status_rate_limit_per_min == 0 {
            return Err(ConfigError::Semantic(
                "[api].status_rate_limit_per_min must be > 0".into(),
            ));
        }
        for (index, token) in self.api.service_tokens.iter().enumerate() {
            if token.token.trim().is_empty() {
                return Err(ConfigError::Semantic(format!(
                    "[api].service_tokens[{index}].token must not be empty"
                )));
            }
            if !token.account.contains('@') {
                return Err(ConfigError::Semantic(format!(
                    "[api].service_tokens[{index}].account {:?} is not an email address",
                    token.account
                )));
            }
            if token.scopes.is_empty() {
                return Err(ConfigError::Semantic(format!(
                    "[api].service_tokens[{index}].scopes must list at least one scope"
                )));
            }
            for scope in &token.scopes {
                if !KNOWN_SCOPES.contains(&scope.as_str()) {
                    return Err(ConfigError::Semantic(format!(
                        "[api].service_tokens[{index}].scopes contains unknown scope {scope:?}"
                    )));
                }
            }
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
        if self.smtp.max_connections == 0 {
            return Err(ConfigError::Semantic(
                "[smtp].max_connections must be > 0".into(),
            ));
        }
        if self.submission.max_connections == 0 {
            return Err(ConfigError::Semantic(
                "[submission].max_connections must be > 0".into(),
            ));
        }
        if self.imap.max_connections == 0 {
            return Err(ConfigError::Semantic(
                "[imap].max_connections must be > 0".into(),
            ));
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
        if self.queue.backoff_max_secs < self.queue.backoff_base_secs {
            return Err(ConfigError::Semantic(
                "[queue].backoff_max_secs must be >= backoff_base_secs".into(),
            ));
        }
        if self.queue.delivery_timeout_secs == 0 {
            return Err(ConfigError::Semantic(
                "[queue].delivery_timeout_secs must be > 0".into(),
            ));
        }
        if self.queue.lease_secs <= self.queue.delivery_timeout_secs {
            return Err(ConfigError::Semantic(
                "[queue].lease_secs must exceed delivery_timeout_secs so a slow attempt \
                 cannot be claimed twice"
                    .into(),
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

/// `[send.directmail]` — points at the specialized Python service in
/// `services/directmail`. DirectMail credentials live in that service's
/// environment, never in this file (PRD §8).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DirectMailSection {
    /// Relay endpoint, e.g. `http://127.0.0.1:8081/v1/send`.
    pub service_url: String,
    /// Bearer token; must match `RELAY_TOKEN` in the service (required).
    pub token: Option<String>,
    pub from_alias: Option<String>,
    /// DirectMail region forwarded with each request.
    pub region: Option<String>,
    pub timeout_secs: u64,
}

impl Default for DirectMailSection {
    fn default() -> Self {
        Self {
            service_url: "http://127.0.0.1:8081/v1/send".into(),
            token: None,
            from_alias: Some("noreply".into()),
            region: None,
            timeout_secs: 30,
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
    /// Maximum concurrent inbound SMTP sessions.
    pub max_connections: usize,
    /// Maximum concurrent sessions per peer IP; `0` disables the cap.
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
    /// Maximum concurrent submission sessions.
    pub max_connections: usize,
    /// Maximum concurrent sessions per peer IP; `0` disables the cap.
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
    /// Maximum concurrent IMAP sessions.
    pub max_connections: usize,
    /// Maximum concurrent sessions per peer IP; `0` disables the cap.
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
    /// Upper bound for one delivery attempt. A timed-out attempt is retried
    /// with backoff instead of blocking the worker forever.
    pub delivery_timeout_secs: u64,
    /// How long a claimed row stays invisible to other workers. Must exceed
    /// `delivery_timeout_secs`, otherwise a second worker can claim the same
    /// message while the first attempt is still running.
    pub lease_secs: u64,
    /// Dead rows older than this are deleted automatically. `0` keeps them
    /// forever (manual `/_ops/queue/purge` still works).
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
            delivery_timeout_secs: 300,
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

/// `[api]` — public HTTP surface: `/status/*` and the future `/api/v1/*`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ApiConfig {
    /// Address for `/status/*` and `/api/v1/*`. Bind it behind the reverse
    /// proxy; it exposes no write access on its own.
    pub listen: String,
    /// Bearer token required by `/_ops/*`. When unset, `/_ops` only accepts
    /// loopback peers (defence in depth on top of the `127.0.0.1` bind).
    pub admin_token: Option<String>,
    /// Anonymous `/status/*` requests allowed per minute and source IP.
    pub status_rate_limit_per_min: u32,
    /// Service accounts usable as `Authorization: Bearer <token>`. Keep this
    /// file at mode 0600: the tokens are stored verbatim, like `admin_token`.
    #[serde(default)]
    pub service_tokens: Vec<ServiceTokenConfig>,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:8080".into(),
            admin_token: None,
            status_rate_limit_per_min: 10,
            service_tokens: Vec::new(),
        }
    }
}

/// One service account for the business API.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceTokenConfig {
    /// Bearer token presented by scripts / desktop clients.
    pub token: String,
    /// Mailbox account this token acts as; also scopes mailbox ownership.
    pub account: String,
    /// Granted scopes, e.g. `["mail:read"]`.
    #[serde(default)]
    pub scopes: Vec<String>,
}

/// Scopes understood by the service-token authorizer.
pub const KNOWN_SCOPES: &[&str] = &["mail:send", "mail:read", "stats:read", "account:manage"];

/// `[metrics]` — loopback-only `/ _ops` surface.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MetricsConfig {
    /// Address for the `/_ops/*` endpoints. Keep it on loopback (or a
    /// private network) so metrics and admin actions are never public.
    pub listen: String,
}

impl Default for MetricsConfig {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:9100".into(),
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
service_url = "http://127.0.0.1:8081/v1/send"
token = "test-token"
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
        // The directmail build needs its relay token (P0-3 fail-closed check).
        let toml = if cfg!(feature = "backend-directmail") {
            "[smtp]\nlocal_domains = [\"a.test\"]\n[send.directmail]\ntoken = \"t\"\n"
        } else {
            "[smtp]\nlocal_domains = [\"a.test\"]\n"
        };
        let cfg = AnyMailConfig::from_toml_str(toml).expect("valid");
        assert_eq!(cfg.queue.max_attempts, 8);
        assert_eq!(cfg.metrics.listen, "127.0.0.1:9100");
        assert_eq!(cfg.api.listen, "127.0.0.1:8080");
        assert_eq!(cfg.api.status_rate_limit_per_min, 10);
        assert!(cfg.api.admin_token.is_none());
        assert_eq!(cfg.store.attachment_threshold, 2 * 1024 * 1024);
    }

    #[test]
    fn rejects_conflicting_api_and_metrics_listeners() {
        let raw = format!("{}\n[api]\nlisten = \"127.0.0.1:9100\"\n", sample());
        let err = AnyMailConfig::from_toml_str(&raw).expect_err("shared port must fail");
        assert!(matches!(err, ConfigError::Semantic(_)), "{err}");
    }

    #[test]
    fn accepts_and_validates_service_tokens() {
        let raw = format!(
            "{}\n[[api.service_tokens]]\ntoken = \"abc\"\naccount = \"alice@example.com\"\nscopes = [\"mail:read\"]\n",
            sample()
        );
        let cfg = AnyMailConfig::from_toml_str(&raw).expect("valid");
        assert_eq!(cfg.api.service_tokens.len(), 1);
        assert_eq!(cfg.api.service_tokens[0].scopes, vec!["mail:read"]);

        let bad_scope = format!(
            "{}\n[[api.service_tokens]]\ntoken = \"abc\"\naccount = \"alice@example.com\"\nscopes = [\"mail:delete\"]\n",
            sample()
        );
        assert!(AnyMailConfig::from_toml_str(&bad_scope).is_err());

        let bad_account = format!(
            "{}\n[[api.service_tokens]]\ntoken = \"abc\"\naccount = \"alice\"\nscopes = [\"mail:read\"]\n",
            sample()
        );
        assert!(AnyMailConfig::from_toml_str(&bad_account).is_err());
    }

    #[test]
    fn rejects_zero_status_rate_limit() {
        let raw = format!("{}\n[api]\nstatus_rate_limit_per_min = 0\n", sample());
        let err = AnyMailConfig::from_toml_str(&raw).expect_err("zero limit must fail");
        assert!(matches!(err, ConfigError::Semantic(_)), "{err}");
    }

    #[cfg(feature = "backend-directmail")]
    #[test]
    fn directmail_requires_a_relay_token() {
        let err = AnyMailConfig::from_toml_str("[send]\nbackend = \"directmail\"\n")
            .expect_err("missing token must fail");
        assert!(matches!(err, ConfigError::Semantic(_)), "{err}");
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
    fn rejects_open_relay_config_without_domains() {
        let raw = sample().replace("local_domains = [\"yourdomain.com\"]", "local_domains = []");
        let err = AnyMailConfig::from_toml_str(&raw).expect_err("empty local domains");
        assert!(err.to_string().contains("local_domains"));
    }

    #[test]
    fn rejects_zero_connection_limits() {
        let raw = sample().replace("[smtp]", "[smtp]\nmax_connections = 0");
        let err = AnyMailConfig::from_toml_str(&raw).expect_err("global cap cannot be zero");
        assert!(err.to_string().contains("max_connections"), "{err}");
    }

    #[test]
    fn rejects_lease_shorter_than_delivery_timeout() {
        let raw = sample().replace(
            "max_attempts = 8",
            "delivery_timeout_secs = 600\nlease_secs = 300",
        );
        let err = AnyMailConfig::from_toml_str(&raw).expect_err("lease must exceed timeout");
        assert!(err.to_string().contains("lease_secs"), "{err}");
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
