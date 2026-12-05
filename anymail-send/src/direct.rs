//! Direct MX delivery backend: resolve the recipient MX, connect over SMTP
//! on port 25, opportunistically upgrade to STARTTLS, and sign the message
//! with DKIM before transmission.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hickory_resolver::TokioAsyncResolver;
use lettre::address::Envelope;
use lettre::message::{Mailbox, Message, MultiPart};
use lettre::transport::smtp::client::{AsyncSmtpConnection, TlsParameters};
use lettre::transport::smtp::extension::ClientId;
use mail_auth::common::headers::HeaderWriter;

use crate::arc::{ArcSigner, ArcSignerConfig};
use crate::dkim::{DkimKeyRing, DkimSignerConfig, LegacyDkim};
use crate::tls_policy::TlsPolicyProbe;
use crate::{Mail, Receipt, SendError, SendMeta};

/// Configuration for the direct backend.
#[derive(Debug, Clone)]
pub struct DirectConfig {
    /// HELO/EHLO identity. Must match the PTR record of the egress IP
    /// (see PRD §10).
    pub helo_domain: String,
    /// DKIM signing domain (`d=` tag). Defaults to the From domain.
    pub dkim_domain: Option<String>,
    /// DKIM selector (`s=` tag), e.g. `default`.
    pub dkim_selector: Option<String>,
    /// Path to the PKCS#1 PEM private key (`RSA PRIVATE KEY`).
    pub dkim_key_path: Option<PathBuf>,
    /// Additional per-domain keys (`[[send.direct.dkim]]`).
    pub dkim_signers: Vec<DkimSignerConfig>,
    /// Probe MTA-STS before delivering to an MX.
    pub mta_sts_probe: bool,
    /// Probe DANE/TLSA before delivering to an MX.
    pub dane_probe: bool,
    /// Optional ARC sealing key for forwarded messages.
    pub arc: Option<ArcSignerConfig>,
    /// Connect/read timeout per MX attempt.
    pub connect_timeout: Duration,
    /// Require a successful STARTTLS upgrade before sending. When true
    /// (the default), a missing or failing STARTTLS aborts the attempt
    /// instead of falling back to plaintext.
    pub require_tls: bool,
    /// Opportunistically upgrade to STARTTLS when the MX offers it. Only
    /// consulted when `require_tls` is false.
    pub opportunistic_tls: bool,
    /// Outbound rate limit, messages per minute. Lower this during IP
    /// warm-up (PRD §10).
    pub rate_limit_per_minute: u32,
}

impl Default for DirectConfig {
    fn default() -> Self {
        Self {
            helo_domain: "mail.example.com".into(),
            dkim_domain: None,
            dkim_selector: Some("default".into()),
            dkim_key_path: None,
            dkim_signers: Vec::new(),
            mta_sts_probe: true,
            dane_probe: true,
            arc: None,
            connect_timeout: Duration::from_secs(30),
            require_tls: true,
            opportunistic_tls: true,
            rate_limit_per_minute: 30,
        }
    }
}

/// Sender for the direct backend.
#[derive(Clone)]
pub struct Sender {
    inner: Arc<Inner>,
}

struct Inner {
    config: DirectConfig,
    resolver: TokioAsyncResolver,
    dkim: DkimKeyRing,
    tls_probe: TlsPolicyProbe,
    arc_signer: Option<ArcSigner>,
    rate: Mutex<(Instant, u32)>,
}

impl Sender {
    /// Builds a sender from [`DirectConfig`]. Loads and parses the DKIM key
    /// eagerly so misconfiguration fails at startup, not mid-send.
    pub fn from_config(config: DirectConfig) -> Result<Self, SendError> {
        let resolver = TokioAsyncResolver::tokio_from_system_conf()
            .map_err(|e| SendError::Config(format!("DNS resolver init: {e}")))?;

        let legacy = match (&config.dkim_selector, &config.dkim_key_path) {
            (Some(selector), Some(path)) => Some(LegacyDkim {
                domain: config.dkim_domain.clone(),
                selector: selector.clone(),
                key_path: path.clone(),
            }),
            // A selector without a key (the built-in default) simply means
            // "send unsigned"; only a key without a selector is ambiguous.
            (None, None) | (Some(_), None) => None,
            (None, Some(_)) => {
                return Err(SendError::Config(
                    "dkim_key_path requires dkim_selector".into(),
                ));
            }
        };
        let dkim = DkimKeyRing::load(legacy, &config.dkim_signers)?;

        if config.rate_limit_per_minute == 0 {
            return Err(SendError::Config(
                "rate_limit_per_minute must be > 0".into(),
            ));
        }

        let arc_signer = match &config.arc {
            Some(arc) => Some(ArcSigner::from_config(arc)?),
            None => None,
        };
        let tls_probe =
            TlsPolicyProbe::new(resolver.clone(), config.mta_sts_probe, config.dane_probe);

        Ok(Self {
            inner: Arc::new(Inner {
                config,
                resolver,
                dkim,
                tls_probe,
                arc_signer,
                rate: Mutex::new((Instant::now(), 0)),
            }),
        })
    }

    /// ARC signer configured through `[send.direct.arc]`, if any.
    pub fn arc_signer(&self) -> Option<&ArcSigner> {
        self.inner.arc_signer.as_ref()
    }

    /// Unified send entry point (same signature as the DirectMail backend).
    pub async fn send(&self, mail: &Mail) -> Result<Receipt, SendError> {
        self.send_with_meta(mail, &SendMeta::default()).await
    }

    /// Sends a structured mail; the direct backend has no sidecar metadata.
    pub async fn send_with_meta(
        &self,
        mail: &Mail,
        _meta: &SendMeta,
    ) -> Result<Receipt, SendError> {
        mail.validate()?;

        // 1. Build and DKIM-sign the RFC 5322 message once.
        let (message, message_id) = self.build_message(mail)?;

        // 2. Group recipients by domain and deliver group by group.
        let mut by_domain: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for to in &mail.to {
            by_domain.entry(domain_of(to)).or_default().push(to.clone());
        }

        for (domain, rcpts) in &by_domain {
            self.deliver_to_domain(domain, rcpts, message.envelope(), &message.formatted())
                .await?;
        }

        Ok(Receipt {
            backend: crate::BACKEND_NAME,
            message_id: Some(message_id),
            ..Default::default()
        })
    }

    /// Delivers an already composed RFC 5322 message, preserving its bytes
    /// (MIME parts, client signatures) instead of rebuilding it.
    ///
    /// Used by the submission port: the authenticated client owns the
    /// message content, we only add a DKIM signature when configured.
    pub async fn send_raw(
        &self,
        from: &str,
        to: &[String],
        raw: &[u8],
        _meta: &SendMeta,
    ) -> Result<Receipt, SendError> {
        if from.is_empty() || !from.contains('@') {
            return Err(SendError::InvalidMail(format!(
                "bad envelope sender {from:?}"
            )));
        }
        if to.is_empty() {
            return Err(SendError::InvalidMail("no recipients".into()));
        }
        for recipient in to {
            if !recipient.contains('@') {
                return Err(SendError::InvalidMail(format!(
                    "bad recipient {recipient:?}"
                )));
            }
        }

        let prepared = self.prepare_raw(raw, from)?;
        let mut by_domain: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for recipient in to {
            by_domain
                .entry(domain_of(recipient))
                .or_default()
                .push(recipient.clone());
        }

        for (domain, rcpts) in &by_domain {
            let envelope = Envelope::new(
                Some(
                    from.parse()
                        .map_err(|e| SendError::InvalidMail(format!("from: {e}")))?,
                ),
                rcpts
                    .iter()
                    .map(|rcpt| {
                        rcpt.parse()
                            .map_err(|e| SendError::InvalidMail(format!("to {rcpt:?}: {e}")))
                    })
                    .collect::<Result<Vec<_>, _>>()?,
            )
            .map_err(|e| SendError::InvalidMail(e.to_string()))?;
            self.deliver_to_domain(domain, rcpts, &envelope, &prepared)
                .await?;
        }

        Ok(Receipt {
            backend: crate::BACKEND_NAME,
            message_id: header_value(&prepared, "message-id"),
            ..Default::default()
        })
    }

    /// Normalizes line endings, adds the headers required by RFC 5322 when
    /// the client omitted them, and applies DKIM signing.
    fn prepare_raw(&self, raw: &[u8], envelope_from: &str) -> Result<Vec<u8>, SendError> {
        let normalized = normalize_crlf(raw);
        let (header_block, body) = split_headers(&normalized);

        let mut prefix = String::new();
        if !has_header(header_block, "date") {
            prefix.push_str(&format!("Date: {}\r\n", chrono::Utc::now().to_rfc2822()));
        }
        if !has_header(header_block, "message-id") {
            prefix.push_str(&format!(
                "Message-ID: <{}@{}>\r\n",
                uuid::Uuid::new_v4(),
                domain_of(&self.inner.config.helo_domain)
            ));
        }

        let mut message = Vec::with_capacity(prefix.len() + normalized.len() + 2);
        message.extend_from_slice(prefix.as_bytes());
        message.extend_from_slice(header_block);
        message.extend_from_slice(b"\r\n");
        message.extend_from_slice(body);

        // The authenticated identity owns the message: the visible From must
        // not point at a different domain or a signed message would let one
        // user spoof another domain. Submission enforces this at DATA time;
        // this check also covers queue rows from other entry points.
        let authenticated_domain = domain_of(envelope_from);
        if let Some(from_domain) = header_from_domain(&normalized) {
            if !from_domain.eq_ignore_ascii_case(&authenticated_domain) {
                return Err(SendError::InvalidMail(format!(
                    "From domain {from_domain:?} does not match the authenticated domain {authenticated_domain:?}"
                )));
            }
        }

        match self.inner.dkim.select(&authenticated_domain) {
            Some(key) => {
                // Sign with the authenticated domain, never with an arbitrary
                // visible From domain (P0-2). An explicit `dkim_domain` still
                // pins the key's domain for operators with a dedicated signer.
                let domain = key.signing_domain(&authenticated_domain);
                let signer = key.raw(&domain)?;
                let signature = signer
                    .sign(&message)
                    .map_err(|e| SendError::Dkim(e.to_string()))?;
                let mut signed = signature.to_header().into_bytes();
                signed.extend_from_slice(&message);
                Ok(signed)
            }
            None => Ok(message),
        }
    }

    async fn deliver_to_domain(
        &self,
        domain: &str,
        _rcpts: &[String],
        envelope: &Envelope,
        raw: &[u8],
    ) -> Result<(), SendError> {
        self.rate_limit().await;
        let mxs = self.resolve_mx(domain).await?;
        let mut last_err = None;
        for mx in mxs {
            let policy = self.inner.tls_probe.assess(domain, &mx).await;
            let require_tls = self.inner.config.require_tls || policy.require_tls;
            if let Some(reason) = &policy.reason {
                tracing::info!(domain, mx = %mx, reason, "outbound TLS required by policy");
            }
            match self.try_deliver(&mx, envelope, raw, require_tls).await {
                Ok(()) => return Ok(()),
                Err(e) => {
                    tracing::warn!(mx = %mx, domain, error = %e, "MX attempt failed");
                    last_err = Some(e);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| SendError::Dns {
            domain: domain.to_owned(),
            message: "no usable mail exchanger".into(),
        }))
    }

    /// MX lookup ordered by preference; falls back to the A record target
    /// (the domain itself) when no MX records exist (FR-S5).
    async fn resolve_mx(&self, domain: &str) -> Result<Vec<String>, SendError> {
        let mut mxs: Vec<(u16, String)> = Vec::new();
        let mut null_mx = false;
        match self.inner.resolver.mx_lookup(domain).await {
            Ok(lookup) => {
                for record in lookup.iter() {
                    let exchange = record.exchange().to_utf8();
                    if is_null_mx_exchange(&exchange) {
                        null_mx = true;
                    } else {
                        mxs.push((record.preference(), exchange));
                    }
                }
            }
            Err(e) => {
                tracing::warn!(domain, error = %e, "MX lookup failed, trying A fallback");
            }
        }
        // RFC 7505: a null MX ("0 .") declares that the domain accepts no
        // mail. Bounce immediately instead of retrying forever.
        if null_mx {
            return Err(SendError::Permanent {
                host: domain.to_owned(),
                message: "domain publishes a null MX (RFC 7505) and accepts no mail".into(),
            });
        }
        mxs.sort_by_key(|(p, _)| *p);
        if mxs.is_empty() {
            // RFC 5321 §5.1: implicit MX = A/AAAA of the domain itself.
            self.inner
                .resolver
                .ipv4_lookup(domain)
                .await
                .map_err(|e| SendError::Dns {
                    domain: domain.to_owned(),
                    message: e.to_string(),
                })?;
            return Ok(vec![domain.to_owned()]);
        }
        Ok(mxs.into_iter().map(|(_, h)| h).collect())
    }

    async fn try_deliver(
        &self,
        mx: &str,
        envelope: &Envelope,
        raw: &[u8],
        require_tls: bool,
    ) -> Result<(), SendError> {
        let client_id = ClientId::Domain(self.inner.config.helo_domain.clone());

        let mut conn = AsyncSmtpConnection::connect_tokio1(
            (mx, 25u16),
            Some(self.inner.config.connect_timeout),
            &client_id,
            None,
            None,
        )
        .await
        .map_err(|e| SendError::Delivery {
            host: mx.to_owned(),
            message: e.to_string(),
        })?;

        let starttls_offered = conn
            .server_info()
            .supports_feature(lettre::transport::smtp::extension::Extension::StartTls);
        if require_tls {
            // Never leak message content to a passive attacker: a missing or
            // failed upgrade aborts this MX attempt (the queue retries /
            // bounces) instead of continuing in plaintext.
            if !starttls_offered {
                return Err(SendError::Delivery {
                    host: mx.to_owned(),
                    message: "MX does not offer STARTTLS but TLS is required".into(),
                });
            }
            let params =
                TlsParameters::builder(mx.to_owned())
                    .build()
                    .map_err(|e| SendError::Delivery {
                        host: mx.to_owned(),
                        message: format!("TLS setup: {e}"),
                    })?;
            conn.starttls(params, &client_id)
                .await
                .map_err(|e| SendError::Delivery {
                    host: mx.to_owned(),
                    message: format!("required STARTTLS failed: {e}"),
                })?;
        } else if self.inner.config.opportunistic_tls && starttls_offered {
            let params =
                TlsParameters::builder(mx.to_owned())
                    .build()
                    .map_err(|e| SendError::Delivery {
                        host: mx.to_owned(),
                        message: format!("TLS setup: {e}"),
                    })?;
            if let Err(e) = conn.starttls(params, &client_id).await {
                tracing::warn!(mx, error = %e, "opportunistic STARTTLS failed, continuing plaintext");
            }
        }

        conn.send(envelope, raw)
            .await
            .map_err(|e| SendError::Delivery {
                host: mx.to_owned(),
                message: e.to_string(),
            })?;
        let _ = conn.quit().await;
        Ok(())
    }

    /// Synchronous half of the rate limiter: `None` means a slot was taken,
    /// `Some(delay)` means the caller must wait before trying again.
    ///
    /// Keeping the lock strictly inside this non-async function guarantees
    /// no `MutexGuard` is ever held across an await point (the send future
    /// stays `Send`).
    fn take_rate_slot(&self) -> Option<Duration> {
        let now = Instant::now();
        let mut st = self.inner.rate.lock().expect("rate limiter poisoned");
        let (start, count) = *st;
        if now.duration_since(start) >= Duration::from_secs(60) {
            *st = (now, 1);
            return None;
        }
        if count < self.inner.config.rate_limit_per_minute {
            *st = (start, count + 1);
            return None;
        }
        Some(Duration::from_secs(60) - now.duration_since(start))
    }

    async fn rate_limit(&self) {
        while let Some(wait) = self.take_rate_slot() {
            tokio::time::sleep(wait).await;
        }
    }

    fn build_message(&self, mail: &Mail) -> Result<(Message, String), SendError> {
        let from_mailbox: Mailbox = format_mailbox(&mail.from, &mail.from_alias)
            .parse()
            .map_err(|e| SendError::InvalidMail(format!("from: {e}")))?;

        let message_id = self.new_message_id(&mail.from);
        let mut builder = Message::builder()
            .from(from_mailbox)
            .date_now()
            .message_id(Some(message_id.clone()));

        for to in &mail.to {
            let mbox: Mailbox = to
                .parse()
                .map_err(|e| SendError::InvalidMail(format!("to {to:?}: {e}")))?;
            builder = builder.to(mbox);
        }
        builder = builder.subject(mail.subject.clone());

        let mut message = match (&mail.text, &mail.html) {
            (Some(text), Some(html)) => builder
                .multipart(MultiPart::alternative_plain_html(
                    text.clone(),
                    html.clone(),
                ))
                .map_err(|e| SendError::InvalidMail(e.to_string()))?,
            (Some(text), None) => {
                use lettre::message::header::ContentType;
                builder
                    .header(ContentType::TEXT_PLAIN)
                    .body(text.clone())
                    .map_err(|e| SendError::InvalidMail(e.to_string()))?
            }
            (None, Some(html)) => {
                use lettre::message::header::ContentType;
                builder
                    .header(ContentType::TEXT_HTML)
                    .body(html.clone())
                    .map_err(|e| SendError::InvalidMail(e.to_string()))?
            }
            (None, None) => return Err(SendError::InvalidMail("empty body".into())),
        };

        if let Some(key) = self.inner.dkim.select(&mail.from) {
            // `d=` follows the From domain by default so DMARC alignment is
            // preserved across multi-domain deployments; a selector rotation
            // entry can pin it explicitly instead.
            message.sign(&key.structured(&key.signing_domain(&mail.from))?);
        }
        Ok((message, message_id))
    }

    fn new_message_id(&self, from: &str) -> String {
        format!("{}.anymail@{}", uuid::Uuid::new_v4(), domain_of(from))
    }
}

fn domain_of(addr: &str) -> String {
    addr.rsplit_once('@')
        .map(|(_, d)| d.to_owned())
        .unwrap_or_else(|| addr.to_owned())
}

/// RFC 7505 null MX: the single record is `0 .` (the DNS root).
fn is_null_mx_exchange(exchange: &str) -> bool {
    let exchange = exchange.trim();
    exchange == "." || exchange.trim_end_matches('.').is_empty()
}

/// Domain of the first `From:` address in a raw message.
fn header_from_domain(raw: &[u8]) -> Option<String> {
    let value = header_value(raw, "from")?;
    let address = match (value.find('<'), value.rfind('>')) {
        (Some(start), Some(end)) if end > start => &value[start + 1..end],
        _ => value.split_whitespace().last().unwrap_or(value.as_str()),
    };
    let (_, domain) = address.rsplit_once('@')?;
    let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    (!domain.is_empty()).then_some(domain)
}

/// Converts bare-LF line endings to CRLF and guarantees a trailing CRLF.
fn normalize_crlf(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + 2);
    for (index, byte) in raw.iter().enumerate() {
        if *byte == b'\n' && (index == 0 || raw[index - 1] != b'\r') {
            out.push(b'\r');
        }
        out.push(*byte);
    }
    if !out.ends_with(b"\r\n") {
        out.extend_from_slice(b"\r\n");
    }
    out
}

/// Splits a message into (header block including its final CRLF, body).
fn split_headers(raw: &[u8]) -> (&[u8], &[u8]) {
    match raw.windows(4).position(|window| window == b"\r\n\r\n") {
        Some(index) => (&raw[..index + 2], &raw[index + 4..]),
        None => (raw, &[]),
    }
}

/// Case-insensitive header presence check on a header block.
fn has_header(header_block: &[u8], name: &str) -> bool {
    header_block.split(|byte| *byte == b'\n').any(|line| {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        line.len() > name.len()
            && line[..name.len()].eq_ignore_ascii_case(name.as_bytes())
            && line[name.len()] == b':'
    })
}

/// Unfolded value of the first header with `name` (lowercase comparison).
fn header_value(raw: &[u8], name: &str) -> Option<String> {
    let (header_block, _) = split_headers(raw);
    let text = String::from_utf8_lossy(header_block);
    let lines: Vec<&str> = text.split("\r\n").collect();
    let mut index = 0;
    while index < lines.len() {
        if let Some((field, value)) = lines[index].split_once(':') {
            if field.eq_ignore_ascii_case(name) {
                let mut value = value.trim().to_string();
                // Unfold continuation lines (leading WSP).
                while index + 1 < lines.len()
                    && (lines[index + 1].starts_with(' ') || lines[index + 1].starts_with('\t'))
                {
                    index += 1;
                    value.push(' ');
                    value.push_str(lines[index].trim());
                }
                return Some(value);
            }
        }
        index += 1;
    }
    None
}

fn format_mailbox(addr: &str, alias: &Option<String>) -> String {
    match alias {
        Some(a) if !a.is_empty() => format!("{a} <{addr}>"),
        _ => addr.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Mail;

    #[tokio::test]
    async fn send_fails_without_dns_or_mx() {
        // A reserved TLD with no MX; resolution fails or yields no MX and
        // delivery fails — either way it must be a clean, retryable error.
        let cfg = DirectConfig {
            helo_domain: "mail.example.com".into(),
            dkim_selector: None,
            dkim_key_path: None,
            ..Default::default()
        };
        let sender = Sender::from_config(cfg).expect("sender");
        let mail = Mail {
            from: "you@example.com".into(),
            from_alias: None,
            to: vec!["someone@invalid.invalid".into()],
            subject: "t".into(),
            text: Some("x".into()),
            html: None,
        };
        let err = sender.send(&mail).await.expect_err("must fail");
        assert!(err.is_retryable(), "expected retryable, got {err:?}");
    }

    #[tokio::test]
    async fn invalid_mail_rejected_before_network() {
        let sender = Sender::from_config(DirectConfig {
            dkim_selector: None,
            dkim_key_path: None,
            ..Default::default()
        })
        .expect("sender");
        let mail = Mail {
            from: "not-an-address".into(),
            from_alias: None,
            to: vec!["someone@invalid.invalid".into()],
            subject: "t".into(),
            text: Some("x".into()),
            html: None,
        };
        let err = sender.send(&mail).await.expect_err("must fail");
        assert!(!err.is_retryable());
        assert!(matches!(err, SendError::InvalidMail(_)));
    }

    /// End-to-end DKIM correctness check: sign with lettre, then verify the
    /// signature with an independent implementation (sha2 + rsa crates).
    /// Recomputes relaxed/relaxed canonicalization per RFC 6376.
    #[test]
    fn dkim_signature_verifies_independently() {
        use base64::Engine as _;
        use rsa::pkcs1::EncodeRsaPrivateKey;
        use rsa::pkcs1v15::VerifyingKey;
        use rsa::signature::Verifier as _;
        use rsa::RsaPrivateKey;
        use sha2::{Digest, Sha256};

        let key = RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048).expect("keygen");
        let pem = key.to_pkcs1_pem(rsa::pkcs1::LineEnding::LF).expect("pem");
        let dir = std::env::temp_dir().join(format!("anymail-dkim-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("tmpdir");
        let key_path = dir.join("dkim.key");
        std::fs::write(&key_path, pem.as_bytes()).expect("write key");

        let sender = Sender::from_config(DirectConfig {
            helo_domain: "mail.example.com".into(),
            dkim_domain: Some("example.com".into()),
            dkim_selector: Some("default".into()),
            dkim_key_path: Some(key_path),
            ..Default::default()
        })
        .expect("sender");

        let mail = Mail {
            from: "you@example.com".into(),
            from_alias: Some("You".into()),
            to: vec!["dest@example.net".into()],
            subject: "DKIM test \u{1F44D}".into(),
            text: Some("hello\r\nworld\r\n\r\n".into()),
            html: None,
        };
        let (message, _) = sender.build_message(&mail).expect("message");
        let raw = message.formatted();

        // Locate the DKIM-Signature header and its extent.
        let raw_str = String::from_utf8(raw.clone()).expect("ascii");
        let idx = raw_str
            .find("\r\nDKIM-Signature:")
            .map(|i| i + 2)
            .or_else(|| raw_str.starts_with("DKIM-Signature:").then_some(0))
            .expect("dkim header present");
        let hdr_end = raw_str[idx..]
            .find("\r\n\r\n")
            .map(|i| idx + i)
            .expect("header/body separator");
        let dkim_header_raw = &raw_str[idx..hdr_end]; // includes trailing \r\n

        // Unfold and parse tag=value pairs.
        let unfolded = dkim_header_raw.replace("\r\n\t", " ").replace("\r\n ", " ");
        let value_part = unfolded.trim_start_matches("DKIM-Signature:").trim();
        let mut tags = std::collections::HashMap::new();
        for pair in value_part.split(';') {
            let pair = pair.trim();
            if pair.is_empty() {
                continue;
            }
            if let Some((k, v)) = pair.split_once('=') {
                tags.insert(k.trim().to_string(), v.trim().to_string());
            }
        }
        assert_eq!(tags.get("v").map(String::as_str), Some("1"));
        assert_eq!(tags.get("d").map(String::as_str), Some("example.com"));
        assert_eq!(tags.get("s").map(String::as_str), Some("default"));
        assert_eq!(tags.get("c").map(String::as_str), Some("relaxed/relaxed"));

        // Split the DKIM-Signature into (before-b=, signature, after-b=).
        let full_hdr_value = value_part.to_string();
        let (before, after) = full_hdr_value.split_once("b=").expect("b tag");
        let sig_b64 = after.split(';').next().unwrap_or_default();
        let sig = base64::engine::general_purpose::STANDARD
            .decode(sig_b64.trim())
            .expect("b= base64");

        // Relaxed-canonicalize the DKIM-Signature header with an empty b=.
        let signed_dkim = format!("{}b=", before);
        let canon_dkim = relaxed_header("dkim-signature", &signed_dkim);

        // Relaxed-canonicalize signed headers listed in h=.
        let h_list = tags.get("h").expect("h tag").clone();
        let mut canon_data = String::new();
        for name in h_list.split(':') {
            let name = name.trim();
            // RFC 6376: signed headers that do not exist are simply skipped.
            if let Some(found) = find_header(&raw_str, name) {
                canon_data.push_str(&relaxed_header(name, &found));
            }
        }

        // Verify body hash (bh=).
        let body = &raw_str[(hdr_end + 4)..];
        let canon_body = relaxed_body(body);
        let bh =
            base64::engine::general_purpose::STANDARD.encode(Sha256::digest(canon_body.as_bytes()));
        assert_eq!(
            tags.get("bh").map(String::as_str),
            Some(bh.as_str()),
            "bh mismatch"
        );

        // The signature data stream (RFC 6376 §3.7, step 2) is the
        // canonicalized h= headers (each CRLF-terminated) followed by the
        // canonicalized DKIM-Signature header with b= emptied and NO
        // trailing CRLF. The body is covered transitively via bh=.
        canon_data.push_str(canon_dkim.trim_end());
        let verifying = VerifyingKey::<Sha256>::new(key.to_public_key());
        let sig = rsa::pkcs1v15::Signature::try_from(sig.as_slice()).expect("signature bytes");
        verifying
            .verify(canon_data.as_bytes(), &sig)
            .expect("DKIM RSA signature must verify");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Returns the raw *value* of the first header with `name` (unfolded).
    fn find_header(raw: &str, name: &str) -> Option<String> {
        let lower = raw.to_ascii_lowercase();
        let start = if lower.starts_with(&format!("{}:", name.to_ascii_lowercase())) {
            0
        } else {
            let needle = format!("\r\n{}:", name.to_ascii_lowercase());
            lower.find(&needle)? + 2
        };
        let mut end = start;
        let bytes = raw.as_bytes();
        while end + 2 <= bytes.len() {
            let next = &raw[end..end + 2];
            if next == "\r\n" {
                // Continuation if followed by WSP.
                if bytes
                    .get(end + 2)
                    .map(|c| c.is_ascii_whitespace())
                    .unwrap_or(false)
                {
                    end += 2;
                    continue;
                }
                break;
            }
            end += 1;
        }
        // Skip past "Name:" and leading whitespace to yield the value.
        let segment = &raw[start..end];
        let colon = segment.find(':')?;
        Some(segment[colon + 1..].trim_start().to_string())
    }

    /// RFC 6376 §3.4.2 relaxed header canonicalization for one field.
    fn relaxed_header(name: &str, value: &str) -> String {
        let value = value
            .replace("\r\n", "")
            .replace('\t', " ")
            .split(' ')
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        format!("{}:{}\r\n", name.to_ascii_lowercase(), value)
    }

    /// RFC 6376 §3.4.3 relaxed body canonicalization (without final CRLF).
    fn relaxed_body(body: &str) -> String {
        let mut out = String::new();
        for line in body.split("\r\n") {
            let line = line
                .trim_end_matches([' ', '\t'])
                .replace('\t', " ")
                .split(' ')
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" ");
            out.push_str(&line);
            out.push_str("\r\n");
        }
        while out.ends_with("\r\n\r\n") {
            out.truncate(out.len() - 2);
        }
        out
    }

    #[test]
    fn null_mx_is_detected_and_bounces_permanently() {
        assert!(is_null_mx_exchange("."));
        assert!(is_null_mx_exchange(""));
        assert!(!is_null_mx_exchange("mx.example.com"));
        let err = SendError::Permanent {
            host: "example.com".into(),
            message: "null MX".into(),
        };
        assert!(!err.is_retryable());
    }

    #[test]
    fn prepare_raw_normalizes_line_endings_and_adds_headers() {
        let sender = Sender::from_config(DirectConfig {
            dkim_selector: None,
            dkim_key_path: None,
            ..Default::default()
        })
        .expect("sender");
        let prepared = sender
            .prepare_raw(
                b"From: alice@example.com\nTo: bob@example.com\nSubject: raw\n\nbody\n",
                "alice@example.com",
            )
            .expect("prepare");
        let text = String::from_utf8(prepared).expect("utf8");
        assert!(text.contains("Date: "), "{text}");
        assert!(text.contains("Message-ID: <"), "{text}");
        assert!(text.contains("\r\n\r\nbody\r\n"), "{text}");
        // Every LF must be part of a CRLF pair.
        let bytes = text.as_bytes();
        for (index, byte) in bytes.iter().enumerate() {
            if *byte == b'\n' {
                assert!(index > 0 && bytes[index - 1] == b'\r', "bare LF at {index}");
            }
        }
    }

    #[test]
    fn prepare_raw_applies_dkim_signature() {
        use rsa::pkcs1::EncodeRsaPrivateKey;
        use rsa::RsaPrivateKey;

        let key = RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048).expect("keygen");
        let pem = key.to_pkcs1_pem(rsa::pkcs1::LineEnding::LF).expect("pem");
        let dir = std::env::temp_dir().join(format!("anymail-raw-dkim-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("tmpdir");
        let key_path = dir.join("dkim.key");
        std::fs::write(&key_path, pem.as_bytes()).expect("write key");

        let sender = Sender::from_config(DirectConfig {
            helo_domain: "mail.example.com".into(),
            dkim_domain: Some("example.com".into()),
            dkim_selector: Some("default".into()),
            dkim_key_path: Some(key_path),
            ..Default::default()
        })
        .expect("sender");

        let prepared = sender
            .prepare_raw(
                b"From: alice@example.com\r\nTo: bob@example.com\r\nSubject: raw\r\n\r\nbody\r\n",
                "alice@example.com",
            )
            .expect("prepare");
        let text = String::from_utf8(prepared).expect("utf8");
        assert!(text.starts_with("DKIM-Signature:"), "{text}");
        assert!(text.contains("d=example.com"), "{text}");
        assert!(text.contains("s=default"), "{text}");
        assert!(text.contains("a=rsa-sha256"), "{text}");
        assert!(text.contains("bh="), "{text}");
        assert!(text.contains("b="), "{text}");
        // The message itself is still present after the signature.
        assert!(text.contains("Subject: raw"), "{text}");
        assert!(text.ends_with("\r\nbody\r\n"), "{text}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dkim_domain_defaults_to_the_authenticated_domain() {
        use rsa::pkcs1::EncodeRsaPrivateKey;
        use rsa::RsaPrivateKey;

        let key = RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048).expect("keygen");
        let pem = key.to_pkcs1_pem(rsa::pkcs1::LineEnding::LF).expect("pem");
        let dir = std::env::temp_dir().join(format!("anymail-from-dkim-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("tmpdir");
        let key_path = dir.join("dkim.key");
        std::fs::write(&key_path, pem.as_bytes()).expect("write key");

        let sender = Sender::from_config(DirectConfig {
            helo_domain: "mail.example.com".into(),
            dkim_domain: None,
            dkim_selector: Some("default".into()),
            dkim_key_path: Some(key_path),
            ..Default::default()
        })
        .expect("sender");

        let prepared = sender
            .prepare_raw(
                b"From: Alice <alice@example.com>\r\nTo: bob@remote.test\r\nSubject: raw\r\n\r\nbody\r\n",
                "alice@example.com",
            )
            .expect("prepare");
        let text = String::from_utf8(prepared).expect("utf8");
        assert!(text.contains("d=example.com"), "{text}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prepare_raw_rejects_a_forged_from_domain() {
        let sender = Sender::from_config(DirectConfig {
            dkim_selector: None,
            dkim_key_path: None,
            ..Default::default()
        })
        .expect("sender");

        // The envelope is the authenticated identity; a different visible
        // From domain must never make it into a signed message.
        let err = sender
            .prepare_raw(
                b"From: ceo@other.example.org\r\nTo: bob@remote.test\r\nSubject: raw\r\n\r\nbody\r\n",
                "alice@example.com",
            )
            .expect_err("mismatched From must fail");
        assert!(matches!(err, SendError::InvalidMail(_)), "{err}");
    }

    #[tokio::test]
    async fn send_raw_rejects_bad_envelope_before_network() {
        let sender = Sender::from_config(DirectConfig {
            dkim_selector: None,
            dkim_key_path: None,
            ..Default::default()
        })
        .expect("sender");
        assert!(matches!(
            sender
                .send_raw(
                    "not-an-address",
                    &["bob@example.com".into()],
                    b"x",
                    &SendMeta::default()
                )
                .await,
            Err(SendError::InvalidMail(_))
        ));
        assert!(matches!(
            sender
                .send_raw("alice@example.com", &[], b"x", &SendMeta::default())
                .await,
            Err(SendError::InvalidMail(_))
        ));
        assert!(matches!(
            sender
                .send_raw(
                    "alice@example.com",
                    &["not-an-address".into()],
                    b"x",
                    &SendMeta::default()
                )
                .await,
            Err(SendError::InvalidMail(_))
        ));
    }
}
