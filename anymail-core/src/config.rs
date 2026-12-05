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
    pub api: ApiConfig,
    pub filter: FilterConfig,
    pub security: SecurityConfig,
}

/// Scopes an API token may be granted.
///
/// Kept in one place so configuration validation and the request handlers
/// cannot drift apart.
pub const API_SCOPES: &[&str] = &[
    "mail:send",
    "mail:read",
    "outbound:read",
    "events:read",
    "stats:read",
    "account:manage",
    "ops:read",
    "ops:write",
];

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

        if self.send.direct.dkim_selector.is_none() && self.send.direct.dkim_key_path.is_some() {
            return Err(ConfigError::Semantic(
                "[send.direct] dkim_key_path requires dkim_selector".into(),
            ));
        }
        let mut dkim_selectors = std::collections::HashSet::new();
        for (index, signer) in self.send.direct.dkim.iter().enumerate() {
            if signer.domain.trim().is_empty() {
                return Err(ConfigError::Semantic(format!(
                    "[[send.direct.dkim]] entry {index} must set a domain (use \"*\" to follow the From domain)"
                )));
            }
            if signer.selector.trim().is_empty() {
                return Err(ConfigError::Semantic(format!(
                    "[[send.direct.dkim]] entry {index} must set a selector"
                )));
            }
            if signer.key_path.as_os_str().is_empty() {
                return Err(ConfigError::Semantic(format!(
                    "[[send.direct.dkim]] entry {index} must set key_path"
                )));
            }
            let domain = signer
                .domain
                .trim()
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if !dkim_selectors.insert((domain, signer.selector.trim().to_ascii_lowercase())) {
                return Err(ConfigError::Semantic(format!(
                    "[[send.direct.dkim]] entry {index} duplicates the selector {:?} for domain {:?}",
                    signer.selector, signer.domain
                )));
            }
        }
        if let Some(arc) = &self.send.direct.arc {
            if arc.domain.trim().is_empty()
                || arc.selector.trim().is_empty()
                || arc.key_path.as_os_str().is_empty()
            {
                return Err(ConfigError::Semantic(
                    "[send.direct.arc] requires domain, selector and key_path".into(),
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
        if self.api.max_body_bytes == 0 {
            return Err(ConfigError::Semantic(
                "[api].max_body_bytes must be > 0".into(),
            ));
        }
        if self.api.idempotency_ttl_secs == 0 {
            return Err(ConfigError::Semantic(
                "[api].idempotency_ttl_secs must be > 0".into(),
            ));
        }
        if self.api.max_event_connections == 0 {
            return Err(ConfigError::Semantic(
                "[api].max_event_connections must be > 0".into(),
            ));
        }
        if self.api.event_heartbeat_secs == 0 {
            return Err(ConfigError::Semantic(
                "[api].event_heartbeat_secs must be > 0".into(),
            ));
        }
        if self.api.session_ttl_secs == 0 {
            return Err(ConfigError::Semantic(
                "[api].session_ttl_secs must be > 0".into(),
            ));
        }
        if self.api.session_scopes.is_empty() {
            return Err(ConfigError::Semantic(
                "[api].session_scopes must grant at least one scope".into(),
            ));
        }
        for scope in &self.api.session_scopes {
            if !API_SCOPES.contains(&scope.as_str()) {
                return Err(ConfigError::Semantic(format!(
                    "[api].session_scopes has unknown scope {scope:?}; known scopes: {}",
                    API_SCOPES.join(", ")
                )));
            }
        }
        for origin in &self.api.cors_origins {
            if origin.is_empty() || origin == "*" || !origin.contains("://") {
                return Err(ConfigError::Semantic(format!(
                    "[api].cors_origins entry {origin:?} must be an exact origin such as \
                     \"https://app.example.com\""
                )));
            }
        }
        let mut seen_tokens = std::collections::HashSet::new();
        for (index, token) in self.api.tokens.iter().enumerate() {
            if token.token.len() < 16 {
                return Err(ConfigError::Semantic(format!(
                    "[[api.tokens]] entry {index} is too short: use at least 16 characters"
                )));
            }
            if !seen_tokens.insert(token.token.as_str()) {
                return Err(ConfigError::Semantic(
                    "duplicate [[api.tokens]] token".into(),
                ));
            }
            if token.scopes.is_empty() {
                return Err(ConfigError::Semantic(format!(
                    "[[api.tokens]] entry {index} must grant at least one scope"
                )));
            }
            for scope in &token.scopes {
                if !API_SCOPES.contains(&scope.as_str()) {
                    return Err(ConfigError::Semantic(format!(
                        "[[api.tokens]] entry {index} has unknown scope {scope:?}; known scopes: {}",
                        API_SCOPES.join(", ")
                    )));
                }
            }
            if token.rate_limit_per_minute == 0 {
                return Err(ConfigError::Semantic(format!(
                    "[[api.tokens]] entry {index} rate_limit_per_minute must be > 0"
                )));
            }
        }
        if self.api.status_rate_limit_per_min == 0 {
            return Err(ConfigError::Semantic(
                "[api].status_rate_limit_per_min must be > 0".into(),
            ));
        }
        for (index, token) in self.api.service_tokens.iter().enumerate() {
            if token.token.trim().is_empty() {
                return Err(ConfigError::Semantic(format!(
                    "[[api.service_tokens]] entry {index} token must not be empty"
                )));
            }
            if !token.account.contains('@') {
                return Err(ConfigError::Semantic(format!(
                    "[[api.service_tokens]] entry {index} account {:?} is not an email address",
                    token.account
                )));
            }
            if token.scopes.is_empty() {
                return Err(ConfigError::Semantic(format!(
                    "[[api.service_tokens]] entry {index} must grant at least one scope"
                )));
            }
            for scope in &token.scopes {
                if !API_SCOPES.contains(&scope.as_str()) {
                    return Err(ConfigError::Semantic(format!(
                        "[[api.service_tokens]] entry {index} has unknown scope {scope:?}; known scopes: {}",
                        API_SCOPES.join(", ")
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
        if self.smtp.max_received_hops == 0 {
            return Err(ConfigError::Semantic(
                "[smtp].max_received_hops must be > 0".into(),
            ));
        }
        if let Some(url) = &self.filter.rspamd_url {
            if !(url.starts_with("http://") || url.starts_with("https://")) {
                return Err(ConfigError::Semantic(format!(
                    "[filter].rspamd_url {url:?} must start with http:// or https://"
                )));
            }
        }
        if let Some(addr) = &self.filter.clamav_addr {
            let valid = addr
                .rsplit_once(':')
                .is_some_and(|(host, port)| !host.is_empty() && port.parse::<u16>().is_ok());
            if !valid {
                return Err(ConfigError::Semantic(format!(
                    "[filter].clamav_addr {addr:?} must be host:port"
                )));
            }
        }
        if self.filter.timeout_secs == 0 {
            return Err(ConfigError::Semantic(
                "[filter].timeout_secs must be > 0".into(),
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
    /// Additional per-domain keys, enabled for multi-domain deployments and
    /// selector rotation (`[[send.direct.dkim]]`).
    pub dkim: Vec<DkimSignerSection>,
    /// Probe MTA-STS before delivering and require TLS when the recipient
    /// domain publishes an `enforce` policy.
    pub mta_sts_probe: bool,
    /// Probe DANE/TLSA at `_25._tcp.<mx>` and require TLS when present.
    pub dane_probe: bool,
    /// ARC sealing key for forwarded mail (`[send.direct.arc]`).
    pub arc: Option<ArcSignerSection>,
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

/// `[[send.direct.dkim]]` — one signing key.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DkimSignerSection {
    /// Signing domain (`d=`); `*` follows the message's From domain.
    pub domain: String,
    /// Selector (`s=`), e.g. `20241201`.
    pub selector: String,
    /// PKCS#1 PEM private key.
    pub key_path: PathBuf,
}

/// `[send.direct.arc]` — ARC sealing (RFC 8617).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ArcSignerSection {
    /// Sealing domain (`d=`).
    pub domain: String,
    /// Selector (`s=`).
    pub selector: String,
    /// PKCS#1 PEM private key.
    pub key_path: PathBuf,
}

impl Default for DirectSection {
    fn default() -> Self {
        Self {
            dkim_selector: Some("default".into()),
            dkim_key_path: None,
            dkim_domain: None,
            dkim: Vec::new(),
            mta_sts_probe: true,
            dane_probe: true,
            arc: None,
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
    /// Relay endpoint, e.g. `http://127.0.0.1:8081/v1/send`.
    pub service_url: String,
    /// Bearer token; must match `RELAY_TOKEN` in the sidecar.
    pub token: Option<String>,
    pub from_alias: Option<String>,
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
    /// Maximum concurrent inbound SMTP connections.
    pub max_connections: usize,
    /// Maximum concurrent connections from one peer IP (0 = unlimited).
    pub max_connections_per_ip: usize,
    /// Reject messages with more than this many `Received:` headers
    /// (RFC 5321 §4.5.3.1.7 loop defence).
    pub max_received_hops: usize,
    /// Reject messages whose `Received:` chain already names this server.
    pub reject_loops: bool,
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
            max_received_hops: 50,
            reject_loops: true,
        }
    }
}

impl SmtpConfig {
    /// Whether both TLS files are configured (STARTTLS is only advertised then).
    pub fn tls_enabled(&self) -> bool {
        self.tls_cert.is_some() && self.tls_key.is_some()
    }
}

/// `[filter]` — optional spam/virus scanning hooks.
///
/// Both filters are off by default so a bare deployment has no external
/// dependency. `*_fail_open = true` accepts mail when the scanner is down;
/// virus scanning defaults to fail-closed (tempfail) to avoid delivering
/// unscanned content.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct FilterConfig {
    /// Rspamd `checkv2` endpoint, e.g. `http://127.0.0.1:11333/checkv2`.
    pub rspamd_url: Option<String>,
    /// Accept mail when Rspamd is unreachable (default true).
    pub rspamd_fail_open: bool,
    /// clamd TCP address, e.g. `127.0.0.1:3310`.
    pub clamav_addr: Option<String>,
    /// Accept mail when clamd is unreachable or errors (default false).
    pub clamav_fail_open: bool,
    /// Per-filter connect/read timeout.
    pub timeout_secs: u64,
}

impl Default for FilterConfig {
    fn default() -> Self {
        Self {
            rspamd_url: None,
            rspamd_fail_open: true,
            clamav_addr: None,
            clamav_fail_open: false,
            timeout_secs: 10,
        }
    }
}

impl FilterConfig {
    /// Whether at least one scanner is configured.
    pub fn enabled(&self) -> bool {
        self.rspamd_url.is_some() || self.clamav_addr.is_some()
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

/// `[api]` — authenticated HTTP API for sending and status queries.
///
/// The API is only started when at least one token is configured; `listen`
/// defaults to loopback so an operator must opt in to network exposure.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ApiConfig {
    /// Address the HTTP API binds, e.g. `127.0.0.1:8080`.
    pub listen: String,
    /// Maximum accepted request body in bytes (multipart included).
    pub max_body_bytes: usize,
    /// How long an `Idempotency-Key` response is remembered.
    pub idempotency_ttl_secs: u64,
    /// Maximum concurrent `/api/v1/events` streams.
    pub max_event_connections: usize,
    /// SSE keep-alive interval; also bounds how long a dead peer is detected.
    pub event_heartbeat_secs: u64,
    /// Browser session lifetime.
    pub session_ttl_secs: u64,
    /// Scopes granted to an authenticated browser session.
    pub session_scopes: Vec<String>,
    /// Exact origins allowed to call the API from a browser. Empty disables
    /// CORS; wildcards are rejected.
    pub cors_origins: Vec<String>,
    /// Mark session cookies `Secure` (keep true behind an HTTPS proxy).
    pub secure_cookies: bool,
    /// Bearer tokens. With an empty list the API is disabled.
    pub tokens: Vec<ApiTokenConfig>,
    /// Bearer token required by `/_ops/*`. When unset, `/_ops` only accepts
    /// loopback peers.
    pub admin_token: Option<String>,
    /// Anonymous `/status/*` requests allowed per minute and source IP.
    pub status_rate_limit_per_min: u32,
    /// Read-only service accounts for the business API. Each token is bound
    /// to one mailbox account so it can never read another account's mail.
    pub service_tokens: Vec<ServiceTokenConfig>,
}

/// One read-only service account for the business API.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceTokenConfig {
    /// Bearer token presented by scripts / desktop clients.
    pub token: String,
    /// Mailbox account this token acts as.
    pub account: String,
    /// Granted scopes, e.g. `["mail:read"]`.
    #[serde(default)]
    pub scopes: Vec<String>,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:8080".into(),
            max_body_bytes: 25 * 1024 * 1024,
            idempotency_ttl_secs: 24 * 3600,
            max_event_connections: 128,
            event_heartbeat_secs: 15,
            session_ttl_secs: 3600,
            session_scopes: API_SCOPES.iter().map(|s| s.to_string()).collect(),
            cors_origins: Vec::new(),
            secure_cookies: true,
            tokens: Vec::new(),
            admin_token: None,
            status_rate_limit_per_min: 10,
            service_tokens: Vec::new(),
        }
    }
}

impl ApiConfig {
    /// Whether the HTTP API should be started.
    pub fn enabled(&self) -> bool {
        !self.tokens.is_empty() || !self.service_tokens.is_empty() || self.admin_token.is_some()
    }
}

/// A bearer token and the scopes it may exercise.
#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ApiTokenConfig {
    /// Secret bearer token. Compared in constant time.
    pub token: String,
    /// Granted scopes (see [`API_SCOPES`]).
    pub scopes: Vec<String>,
    /// Requests allowed per rolling minute for this token.
    pub rate_limit_per_minute: u32,
}

impl Default for ApiTokenConfig {
    fn default() -> Self {
        Self {
            token: String::new(),
            scopes: vec!["mail:send".into(), "outbound:read".into()],
            rate_limit_per_minute: 60,
        }
    }
}

impl std::fmt::Debug for ApiTokenConfig {
    /// Never print the secret in logs or `check-config` output.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiTokenConfig")
            .field("token", &"<redacted>")
            .field("scopes", &self.scopes)
            .field("rate_limit_per_minute", &self.rate_limit_per_minute)
            .finish()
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
    fn parses_multi_domain_dkim_and_arc() {
        let raw = sample().replace(
            "[send.direct]",
            "[send.direct]\n[[send.direct.dkim]]\ndomain = \"yourdomain.com\"\nselector = \"20241201\"\nkey_path = \"/etc/anymail/dkim-20241201.key\"\n\n[[send.direct.dkim]]\ndomain = \"*\"\nselector = \"wildcard\"\nkey_path = \"/etc/anymail/dkim-wildcard.key\"\n\n[send.direct.arc]\ndomain = \"mail.yourdomain.com\"\nselector = \"arc\"\nkey_path = \"/etc/anymail/arc.key\"",
        );
        let cfg = AnyMailConfig::from_toml_str(&raw).expect("valid");
        assert_eq!(cfg.send.direct.dkim.len(), 2);
        assert_eq!(cfg.send.direct.dkim[0].selector, "20241201");
        assert_eq!(cfg.send.direct.dkim[1].domain, "*");
        let arc = cfg.send.direct.arc.as_ref().expect("arc");
        assert_eq!(arc.selector, "arc");
        assert!(cfg.send.direct.mta_sts_probe);
        assert!(cfg.send.direct.dane_probe);
    }

    #[test]
    fn rejects_duplicate_dkim_selectors() {
        let raw = sample().replace(
            "[send.direct]",
            "[send.direct]\n[[send.direct.dkim]]\ndomain = \"Example.com\"\nselector = \"default\"\nkey_path = \"/a.key\"\n\n[[send.direct.dkim]]\ndomain = \"example.com.\"\nselector = \"DEFAULT\"\nkey_path = \"/b.key\"",
        );
        let err = AnyMailConfig::from_toml_str(&raw).expect_err("duplicate must fail");
        assert!(err.to_string().contains("duplicates"), "{err}");
    }

    #[test]
    fn rejects_half_configured_legacy_dkim() {
        // `dkim_selector` defaults to Some("default"), so TOML alone cannot
        // express a key without a selector; exercise `validate` directly.
        let mut cfg = AnyMailConfig::from_toml_str(&sample()).expect("valid");
        cfg.send.direct.dkim_selector = None;
        cfg.send.direct.dkim_key_path = Some(PathBuf::from("/etc/anymail/dkim.key"));
        let err = cfg.validate().expect_err("key without selector");
        assert!(err.to_string().contains("dkim_selector"), "{err}");
    }

    #[test]
    fn rejects_incomplete_arc_section() {
        let raw = sample().replace(
            "[send.direct]",
            "[send.direct]\n[send.direct.arc]\ndomain = \"mail.yourdomain.com\"",
        );
        let err = AnyMailConfig::from_toml_str(&raw).expect_err("incomplete arc");
        assert!(err.to_string().contains("arc"), "{err}");
    }

    #[test]
    fn filter_and_loop_guard_defaults_are_safe() {
        let cfg = AnyMailConfig::from_toml_str(&sample()).expect("valid");
        assert!(cfg.filter.rspamd_url.is_none());
        assert!(cfg.filter.clamav_addr.is_none());
        assert!(cfg.filter.rspamd_fail_open);
        assert!(!cfg.filter.clamav_fail_open);
        assert_eq!(cfg.filter.timeout_secs, 10);
        assert_eq!(cfg.smtp.max_received_hops, 50);
        assert!(cfg.smtp.reject_loops);
        assert!(!cfg.filter.enabled());
    }

    #[test]
    fn rejects_invalid_filter_configuration() {
        let bad_url = format!("{}\n[filter]\nrspamd_url = \"ftp://x\"\n", sample());
        assert!(AnyMailConfig::from_toml_str(&bad_url).is_err());

        let bad_addr = format!("{}\n[filter]\nclamav_addr = \"no-port\"\n", sample());
        assert!(AnyMailConfig::from_toml_str(&bad_addr).is_err());

        let zero_timeout = format!("{}\n[filter]\ntimeout_secs = 0\n", sample());
        assert!(AnyMailConfig::from_toml_str(&zero_timeout).is_err());
    }

    #[test]
    fn parses_filter_section() {
        let raw = format!(
            "{}\n[filter]\nrspamd_url = \"http://127.0.0.1:11333/checkv2\"\nclamav_addr = \"127.0.0.1:3310\"\n",
            sample()
        );
        let cfg = AnyMailConfig::from_toml_str(&raw).expect("valid");
        assert!(cfg.filter.enabled());
        assert_eq!(
            cfg.filter.rspamd_url.as_deref(),
            Some("http://127.0.0.1:11333/checkv2")
        );
    }

    #[test]
    fn rejects_zero_received_hop_limit() {
        let raw = sample().replace("[smtp]", "[smtp]\nmax_received_hops = 0");
        let err = AnyMailConfig::from_toml_str(&raw).expect_err("zero hops");
        assert!(err.to_string().contains("max_received_hops"), "{err}");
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

    #[test]
    fn api_defaults_to_loopback_and_disabled() {
        let cfg = AnyMailConfig::from_toml_str(&sample()).expect("valid");
        assert_eq!(cfg.api.listen, "127.0.0.1:8080");
        assert!(!cfg.api.enabled());
        assert_eq!(cfg.api.idempotency_ttl_secs, 24 * 3600);
        assert_eq!(cfg.api.max_body_bytes, cfg.smtp.max_message_size as usize);
        assert_eq!(cfg.api.max_event_connections, 128);
        assert_eq!(cfg.api.event_heartbeat_secs, 15);
        assert_eq!(cfg.api.session_ttl_secs, 3600);
        assert_eq!(cfg.api.session_scopes.len(), API_SCOPES.len());
        assert!(cfg.api.cors_origins.is_empty());
        assert!(cfg.api.secure_cookies);
    }

    const API_SECTION: &str = r#"
[api]
listen = "127.0.0.1:8080"

[[api.tokens]]
token = "0123456789abcdef"
scopes = ["mail:send", "outbound:read"]
rate_limit_per_minute = 30
"#;

    #[test]
    fn parses_api_tokens() {
        let raw = format!("{}\n{API_SECTION}", sample());
        let cfg = AnyMailConfig::from_toml_str(&raw).expect("valid");
        assert!(cfg.api.enabled());
        assert_eq!(cfg.api.tokens[0].rate_limit_per_minute, 30);
        assert_eq!(cfg.api.tokens[0].scopes.len(), 2);
    }

    #[test]
    fn rejects_short_api_token() {
        let raw = format!(
            "{}\n{}",
            sample(),
            API_SECTION.replace("0123456789abcdef", "short")
        );
        let err = AnyMailConfig::from_toml_str(&raw).expect_err("short token must fail");
        assert!(err.to_string().contains("too short"), "{err}");
    }

    #[test]
    fn rejects_unknown_api_scope() {
        let raw = format!(
            "{}\n{}",
            sample(),
            API_SECTION.replace("\"outbound:read\"", "\"admin:everything\"")
        );
        let err = AnyMailConfig::from_toml_str(&raw).expect_err("unknown scope must fail");
        assert!(err.to_string().contains("unknown scope"), "{err}");
    }

    #[test]
    fn rejects_duplicate_api_tokens() {
        let raw = format!("{}{}", sample(), API_SECTION.replacen("[api]", "", 1));
        let raw = format!("{raw}\n[[api.tokens]]\ntoken = \"0123456789abcdef\"\n");
        let err = AnyMailConfig::from_toml_str(&raw).expect_err("duplicate token must fail");
        assert!(err.to_string().contains("duplicate"), "{err}");
    }

    #[test]
    fn rejects_wildcard_cors_origin() {
        let raw = format!("{}\n[api]\ncors_origins = [\"*\"]\n", sample());
        let err = AnyMailConfig::from_toml_str(&raw).expect_err("wildcard must fail");
        assert!(err.to_string().contains("cors_origins"), "{err}");
    }

    #[test]
    fn accepts_exact_cors_origin() {
        let raw = format!(
            "{}\n[api]\ncors_origins = [\"https://app.example.com\"]\n",
            sample()
        );
        let cfg = AnyMailConfig::from_toml_str(&raw).expect("valid");
        assert_eq!(cfg.api.cors_origins, vec!["https://app.example.com"]);
    }

    #[test]
    fn api_token_debug_redacts_secret() {
        let token = ApiTokenConfig {
            token: "super-secret-token".into(),
            ..ApiTokenConfig::default()
        };
        let rendered = format!("{token:?}");
        assert!(!rendered.contains("super-secret-token"), "{rendered}");
        assert!(rendered.contains("redacted"), "{rendered}");
    }
}
