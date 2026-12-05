//! DirectMail backend: relays through the specialized Python service in
//! `services/directmail`.
//!
//! Aliyun's C/C++ SDK still lacks advanced-attachment support, so this backend
//! speaks HTTP to a small FastAPI sidecar that wraps the official Python SDK.
//! The service owns the DirectMail credentials, which means the Rust process
//! never handles AccessKeys.
//!
//! The contract follows `docs/AnyMail_架构演进与生产上线.md` §3: the complete
//! RFC 5322 message is forwarded as `raw_mime_b64`, every request carries a
//! stable `idempotency_key`, and the sidecar answers with a three-state result
//! (`ok` / `retryable` / `permanent`).
//!
//! The former native FFI implementation is kept in `directmail_native.rs` for
//! a future port; it is intentionally not part of the module tree.

use std::time::Duration;

use base64::Engine as _;
use lettre::message::header::ContentType;
use lettre::message::{Mailbox, Message, MultiPart};
use serde_json::{json, Value};

use crate::{Mail, Receipt, SendError, SendMeta};

/// Configuration for the DirectMail backend (PRD §8 `[send.directmail]`).
#[derive(Debug, Clone)]
pub struct DirectMailConfig {
    /// Endpoint of the Python relay, e.g. `http://127.0.0.1:8081/v1/send`.
    pub service_url: String,
    /// Bearer token; must match `RELAY_TOKEN` in the service. Required.
    pub token: Option<String>,
    /// Sender display alias used when the mail does not carry one.
    pub from_alias: Option<String>,
    /// Default DirectMail region, forwarded with every request.
    pub region: Option<String>,
    /// Per-request timeout.
    pub timeout: Duration,
}

impl Default for DirectMailConfig {
    fn default() -> Self {
        Self {
            service_url: "http://127.0.0.1:8081/v1/send".into(),
            token: None,
            from_alias: Some("noreply".into()),
            region: None,
            timeout: Duration::from_secs(30),
        }
    }
}

/// Sender for the DirectMail backend.
#[derive(Clone, Debug)]
pub struct Sender {
    client: reqwest::Client,
    config: DirectMailConfig,
}

impl Sender {
    /// Builds a sender. No DirectMail credentials are read here: they belong
    /// to the Python service, which keeps the Rust binary free of secrets.
    ///
    /// P0-3/P0-5 hardening: the relay token is mandatory, and plain HTTP is
    /// only accepted for a loopback endpoint (cross-host deployments must use
    /// HTTPS/mTLS or a TLS-terminating proxy).
    pub fn from_config(config: DirectMailConfig) -> Result<Self, SendError> {
        let token = config
            .token
            .as_deref()
            .map(str::trim)
            .filter(|token| !token.is_empty())
            .ok_or_else(|| {
                SendError::Config(
                    "[send.directmail].token is required (must equal RELAY_TOKEN)".into(),
                )
            })?;
        let _ = token;

        let url = reqwest::Url::parse(config.service_url.trim()).map_err(|e| {
            SendError::Config(format!(
                "[send.directmail].service_url is not a valid URL: {e}"
            ))
        })?;
        match url.scheme() {
            "https" => {}
            "http" => {
                let host = url.host_str().unwrap_or_default();
                let loopback = matches!(host, "localhost" | "127.0.0.1" | "[::1]" | "::1");
                if !loopback {
                    return Err(SendError::Config(format!(
                        "[send.directmail].service_url uses plain HTTP to {host}; \
                         use HTTPS/mTLS or a loopback address"
                    )));
                }
            }
            other => {
                return Err(SendError::Config(format!(
                    "[send.directmail].service_url must be http(s), got {other:?}"
                )))
            }
        }

        let client = reqwest::Client::builder()
            .timeout(config.timeout)
            .build()
            .map_err(|e| SendError::Config(format!("building HTTP client: {e}")))?;
        Ok(Self { client, config })
    }

    /// Unified send entry point (same signature as the direct backend).
    pub async fn send(&self, mail: &Mail) -> Result<Receipt, SendError> {
        self.send_with_meta(mail, &SendMeta::default()).await
    }

    /// Sends a structured mail by rendering it to raw MIME for the sidecar.
    pub async fn send_with_meta(&self, mail: &Mail, meta: &SendMeta) -> Result<Receipt, SendError> {
        mail.validate()?;
        let raw = build_raw_mime(mail)?;
        self.post_raw(&mail.from, &mail.to, &raw, mail.from_alias.as_deref(), meta)
            .await
    }

    /// Relays a raw submitted message through the Python service.
    pub async fn send_raw(
        &self,
        from: &str,
        to: &[String],
        raw: &[u8],
        meta: &SendMeta,
    ) -> Result<Receipt, SendError> {
        if from.is_empty() || !from.contains('@') {
            return Err(SendError::InvalidMail(format!("bad from address {from:?}")));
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
        self.post_raw(from, to, raw, None, meta).await
    }

    async fn post_raw(
        &self,
        from: &str,
        to: &[String],
        raw: &[u8],
        from_alias: Option<&str>,
        meta: &SendMeta,
    ) -> Result<Receipt, SendError> {
        let trace_id = meta
            .trace_id
            .clone()
            .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
        let idempotency_key = meta
            .idempotency_key
            .clone()
            .unwrap_or_else(|| format!("cli-{}", uuid::Uuid::new_v4()));
        let payload = json!({
            "trace_id": trace_id,
            "idempotency_key": idempotency_key,
            "envelope_from": from,
            "recipients": to,
            "raw_mime_b64": base64::engine::general_purpose::STANDARD.encode(raw),
            "from_alias": from_alias.or(self.config.from_alias.as_deref()),
            "region": self.config.region,
        });

        let mut request = self.client.post(&self.config.service_url).json(&payload);
        if let Some(token) = self
            .config
            .token
            .as_deref()
            .filter(|token| !token.is_empty())
        {
            request = request.bearer_auth(token);
        }
        let response = request.send().await.map_err(|e| SendError::Dm {
            status: None,
            message: e.to_string(),
        })?;
        let status = response.status();
        let body = response.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(SendError::Dm {
                status: Some(status.as_u16()),
                message: body,
            });
        }

        let parsed: Value = serde_json::from_str(&body).map_err(|e| SendError::Dm {
            status: Some(status.as_u16()),
            message: format!("invalid sidecar response: {e}"),
        })?;
        match parsed.get("status").and_then(Value::as_str) {
            Some("ok") => Ok(Receipt {
                backend: crate::BACKEND_NAME,
                message_id: None,
                request_id: parsed
                    .get("request_id")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                env_id: parsed
                    .get("provider_message_id")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            }),
            Some("retryable") => Err(SendError::Dm {
                // `status: None` is the retryable path in `SendError`.
                status: None,
                message: format!(
                    "retryable: {} (retry_after_ms={})",
                    parsed
                        .get("code")
                        .and_then(Value::as_str)
                        .unwrap_or("UNKNOWN"),
                    parsed
                        .get("retry_after_ms")
                        .and_then(Value::as_i64)
                        .unwrap_or_default()
                ),
            }),
            Some("permanent") => Err(SendError::InvalidMail(format!(
                "permanent: {}",
                parsed
                    .get("code")
                    .and_then(Value::as_str)
                    .unwrap_or("UNKNOWN")
            ))),
            other => Err(SendError::Dm {
                status: None,
                message: format!("unknown sidecar status {other:?}"),
            }),
        }
    }
}

/// Renders a structured [`Mail`] into a complete RFC 5322 message.
fn build_raw_mime(mail: &Mail) -> Result<Vec<u8>, SendError> {
    let from: Mailbox = mail
        .from
        .parse()
        .map_err(|e| SendError::InvalidMail(format!("from address: {e}")))?;
    let mut builder = Message::builder().from(from).subject(mail.subject.clone());
    for recipient in &mail.to {
        let mailbox: Mailbox = recipient
            .parse()
            .map_err(|e| SendError::InvalidMail(format!("recipient {recipient:?}: {e}")))?;
        builder = builder.to(mailbox);
    }
    let message = match (&mail.text, &mail.html) {
        (Some(text), Some(html)) => builder.multipart(MultiPart::alternative_plain_html(
            text.clone(),
            html.clone(),
        )),
        (Some(text), None) => builder.body(text.clone()),
        (None, Some(html)) => builder.header(ContentType::TEXT_HTML).body(html.clone()),
        (None, None) => return Err(SendError::InvalidMail("empty body".into())),
    }
    .map_err(|e| SendError::InvalidMail(e.to_string()))?;
    Ok(message.formatted())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const RAW: &[u8] =
        b"From: alice@example.com\r\nTo: bob@remote.org\r\nSubject: hi\r\n\r\nbody\r\n";

    fn meta() -> SendMeta {
        SendMeta {
            trace_id: Some("trace-1".into()),
            idempotency_key: Some("batch-1:bob@remote.org".into()),
        }
    }

    /// Spawns a one-shot HTTP server and returns its URL plus the parsed
    /// request body it received.
    async fn sidecar(
        response_body: &str,
        status_line: &'static str,
    ) -> (String, tokio::task::JoinHandle<Value>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let body = response_body.to_string();
        let handle = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buffer = Vec::new();
            loop {
                let mut chunk = [0u8; 2048];
                let read = socket.read(&mut chunk).await.unwrap();
                if read == 0 {
                    break;
                }
                buffer.extend_from_slice(&chunk[..read]);
                if request_complete(&buffer) {
                    break;
                }
            }
            let split = position(&buffer, b"\r\n\r\n").expect("headers");
            let headers = String::from_utf8_lossy(&buffer[..split]).to_ascii_lowercase();
            let length: usize = headers
                .lines()
                .find_map(|line| {
                    line.strip_prefix("content-length:")
                        .map(|value| value.trim().parse().unwrap_or(0))
                })
                .unwrap_or(0);
            let received: Value =
                serde_json::from_slice(&buffer[split + 4..split + 4 + length]).expect("json");
            let response = format!(
                "{status_line}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            socket.write_all(response.as_bytes()).await.unwrap();
            socket.flush().await.unwrap();
            received
        });
        (format!("http://{address}/v1/send"), handle)
    }

    fn position(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        haystack
            .windows(needle.len())
            .position(|window| window == needle)
    }

    fn request_complete(buffer: &[u8]) -> bool {
        let Some(split) = position(buffer, b"\r\n\r\n") else {
            return false;
        };
        let headers = String::from_utf8_lossy(&buffer[..split]).to_ascii_lowercase();
        let length: usize = headers
            .lines()
            .find_map(|line| {
                line.strip_prefix("content-length:")
                    .map(|value| value.trim().parse().unwrap_or(0))
            })
            .unwrap_or(0);
        buffer.len() >= split + 4 + length
    }

    fn sender(url: &str) -> Sender {
        Sender::from_config(DirectMailConfig {
            service_url: url.into(),
            token: Some("secret".into()),
            ..DirectMailConfig::default()
        })
        .expect("sender")
    }

    #[test]
    fn token_is_required() {
        let err = Sender::from_config(DirectMailConfig {
            token: None,
            ..DirectMailConfig::default()
        })
        .expect_err("missing token must fail");
        assert!(matches!(err, SendError::Config(_)), "{err}");
    }

    #[test]
    fn plaintext_remote_endpoint_is_rejected() {
        let err = Sender::from_config(DirectMailConfig {
            service_url: "http://relay.example.com/v1/send".into(),
            token: Some("secret".into()),
            ..DirectMailConfig::default()
        })
        .expect_err("plaintext remote relay must fail");
        assert!(matches!(err, SendError::Config(_)), "{err}");
    }

    #[test]
    fn https_remote_and_loopback_http_are_accepted() {
        Sender::from_config(DirectMailConfig {
            service_url: "https://relay.example.com/v1/send".into(),
            token: Some("secret".into()),
            ..DirectMailConfig::default()
        })
        .expect("https remote");
        Sender::from_config(DirectMailConfig {
            service_url: "http://127.0.0.1:8081/v1/send".into(),
            token: Some("secret".into()),
            ..DirectMailConfig::default()
        })
        .expect("loopback http");
    }

    #[tokio::test]
    async fn sends_the_contract_and_maps_ok() {
        let (url, request) = sidecar(
            r#"{"status":"ok","code":"OK","provider_message_id":"env-9","request_id":"req-9"}"#,
            "HTTP/1.1 200 OK",
        )
        .await;
        let sender = sender(&url);
        let receipt = sender
            .send_raw(
                "alice@example.com",
                &["bob@remote.org".into()],
                RAW,
                &meta(),
            )
            .await
            .expect("send");
        assert_eq!(receipt.env_id.as_deref(), Some("env-9"));
        assert_eq!(receipt.request_id.as_deref(), Some("req-9"));

        let body = request.await.unwrap();
        assert_eq!(body["envelope_from"], "alice@example.com");
        assert_eq!(body["recipients"][0], "bob@remote.org");
        assert_eq!(body["idempotency_key"], "batch-1:bob@remote.org");
        assert_eq!(body["trace_id"], "trace-1");
        let raw = base64::engine::general_purpose::STANDARD
            .decode(body["raw_mime_b64"].as_str().unwrap())
            .unwrap();
        assert_eq!(raw, RAW);
    }

    #[tokio::test]
    async fn retryable_status_maps_to_a_retryable_error() {
        let (url, _request) = sidecar(
            r#"{"status":"retryable","code":"Throttling.User","retry_after_ms":1500}"#,
            "HTTP/1.1 200 OK",
        )
        .await;
        let sender = sender(&url);
        let err = sender
            .send_raw(
                "alice@example.com",
                &["bob@remote.org".into()],
                RAW,
                &SendMeta::default(),
            )
            .await
            .expect_err("retryable status");
        assert!(err.is_retryable(), "{err}");
    }

    #[tokio::test]
    async fn permanent_status_maps_to_a_non_retryable_error() {
        let (url, _request) = sidecar(
            r#"{"status":"permanent","code":"InvalidMailAddress"}"#,
            "HTTP/1.1 200 OK",
        )
        .await;
        let sender = sender(&url);
        let err = sender
            .send_raw(
                "alice@example.com",
                &["bob@remote.org".into()],
                RAW,
                &SendMeta::default(),
            )
            .await
            .expect_err("permanent status");
        assert!(!err.is_retryable(), "{err}");
    }

    #[tokio::test]
    async fn http_429_maps_to_a_retryable_error() {
        let (url, _request) = sidecar(
            r#"{"error":{"code":"RATE_LIMITED"}}"#,
            "HTTP/1.1 429 Too Many Requests",
        )
        .await;
        let sender = sender(&url);
        let err = sender
            .send_raw(
                "alice@example.com",
                &["bob@remote.org".into()],
                RAW,
                &SendMeta::default(),
            )
            .await
            .expect_err("429");
        assert!(err.is_retryable(), "{err}");
    }

    #[tokio::test]
    async fn structured_mail_is_rendered_to_raw_mime() {
        let (url, request) = sidecar(r#"{"status":"ok"}"#, "HTTP/1.1 200 OK").await;
        let sender = sender(&url);
        let mail = Mail {
            from: "alice@example.com".into(),
            from_alias: None,
            to: vec!["bob@remote.org".into()],
            subject: "structured".into(),
            text: Some("plain body".into()),
            html: None,
        };
        sender.send(&mail).await.expect("send");
        let body = request.await.unwrap();
        let raw = base64::engine::general_purpose::STANDARD
            .decode(body["raw_mime_b64"].as_str().unwrap())
            .unwrap();
        let text = String::from_utf8(raw).unwrap();
        assert!(text.contains("Subject: structured"), "{text}");
        assert!(text.contains("From: alice@example.com"), "{text}");
        assert!(text.contains("plain body"), "{text}");
        // Without a queue-supplied key, one is still generated.
        assert!(body["idempotency_key"]
            .as_str()
            .unwrap()
            .starts_with("cli-"));
    }
}
