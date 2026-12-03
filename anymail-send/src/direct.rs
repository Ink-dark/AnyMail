//! Direct MX delivery backend: resolve the recipient MX, connect over SMTP
//! on port 25, opportunistically upgrade to STARTTLS, and sign the message
//! with DKIM before transmission.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hickory_resolver::TokioAsyncResolver;
use lettre::address::Envelope;
use lettre::message::dkim::{
    DkimCanonicalization, DkimCanonicalizationType, DkimConfig, DkimSigningAlgorithm,
    DkimSigningKey,
};
use lettre::message::{Mailbox, Message, MultiPart};
use lettre::transport::smtp::client::{AsyncSmtpConnection, TlsParameters};
use lettre::transport::smtp::extension::ClientId;

use crate::{Mail, Receipt, SendError};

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
    /// Connect/read timeout per MX attempt.
    pub connect_timeout: Duration,
    /// Opportunistically upgrade to STARTTLS when the MX offers it
    /// (recommended; matches RFC 3207 MTA-to-MTA behaviour).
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
            connect_timeout: Duration::from_secs(30),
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
    dkim: Option<DkimConfig>,
    rate: Mutex<(Instant, u32)>,
}

impl Sender {
    /// Builds a sender from [`DirectConfig`]. Loads and parses the DKIM key
    /// eagerly so misconfiguration fails at startup, not mid-send.
    pub fn from_config(config: DirectConfig) -> Result<Self, SendError> {
        let resolver = TokioAsyncResolver::tokio_from_system_conf()
            .map_err(|e| SendError::Config(format!("DNS resolver init: {e}")))?;

        let dkim = match (&config.dkim_selector, &config.dkim_key_path) {
            (Some(selector), Some(path)) => {
                let pem = std::fs::read_to_string(path)
                    .map_err(|e| SendError::Config(format!("read dkim key {path:?}: {e}")))?;
                let key = DkimSigningKey::new(&pem, DkimSigningAlgorithm::Rsa)
                    .map_err(|e| SendError::Dkim(format!("parse dkim key: {e}")))?;
                let domain = config
                    .dkim_domain
                    .clone()
                    .unwrap_or_else(|| domain_of(&config.helo_domain));
                let headers = [
                    "From",
                    "To",
                    "Subject",
                    "Date",
                    "Message-ID",
                    "MIME-Version",
                ]
                .iter()
                .map(|h| lettre::message::header::HeaderName::new_from_ascii_str(h))
                .collect();
                Some(DkimConfig::new(
                    selector.clone(),
                    domain,
                    key,
                    headers,
                    DkimCanonicalization {
                        header: DkimCanonicalizationType::Relaxed,
                        body: DkimCanonicalizationType::Relaxed,
                    },
                ))
            }
            (None, None) => None,
            _ => {
                return Err(SendError::Config(
                    "dkim_selector and dkim_key_path must be set together".into(),
                ));
            }
        };

        if config.rate_limit_per_minute == 0 {
            return Err(SendError::Config(
                "rate_limit_per_minute must be > 0".into(),
            ));
        }

        Ok(Self {
            inner: Arc::new(Inner {
                config,
                resolver,
                dkim,
                rate: Mutex::new((Instant::now(), 0)),
            }),
        })
    }

    /// Unified send entry point (same signature as the DirectMail backend).
    pub async fn send(&self, mail: &Mail) -> Result<Receipt, SendError> {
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
            match self.try_deliver(&mx, envelope, raw).await {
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
        let mut mxs: Vec<(u16, String)> = match self.inner.resolver.mx_lookup(domain).await {
            Ok(lookup) => lookup
                .iter()
                .map(|m| (m.preference(), m.exchange().to_string()))
                .collect(),
            Err(e) => {
                tracing::warn!(domain, error = %e, "MX lookup failed, trying A fallback");
                Vec::new()
            }
        };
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

        // Opportunistic STARTTLS: upgrade when offered, deliver plaintext
        // otherwise (standard MTA-to-MTA behaviour on port 25).
        if self.inner.config.opportunistic_tls
            && conn
                .server_info()
                .supports_feature(lettre::transport::smtp::extension::Extension::StartTls)
        {
            let params = TlsParameters::builder(mx.to_owned())
                .dangerous_accept_invalid_hostnames(true)
                .build()
                .map_err(|e| SendError::Delivery {
                    host: mx.to_owned(),
                    message: format!("TLS setup: {e}"),
                })?;
            if let Err(e) = conn.starttls(params, &client_id).await {
                tracing::warn!(mx, error = %e, "STARTTLS upgrade failed, continuing plaintext");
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

        if let Some(dkim) = &self.inner.dkim {
            message.sign(dkim);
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
}
