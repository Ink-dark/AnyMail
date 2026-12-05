//! DirectMail backend: relays through the specialized Python service in
//! `services/directmail`.
//!
//! Aliyun's C/C++ SDK still lacks advanced-attachment support, so this backend
//! speaks HTTP to a small FastAPI service that wraps the official Python SDK.
//! The service owns the DirectMail credentials and the MIME parsing, which
//! means attachments survive the relay and the Rust process never handles
//! AccessKeys.
//!
//! The former native FFI implementation is kept in `directmail_native.rs` for
//! a future port; it is intentionally not part of the module tree.

use std::time::Duration;

use base64::Engine as _;
use serde_json::{json, Value};

use crate::{Mail, Receipt, SendError};

/// Configuration for the DirectMail backend (PRD §8 `[send.directmail]`).
#[derive(Debug, Clone)]
pub struct DirectMailConfig {
    /// Endpoint of the Python relay, e.g. `http://127.0.0.1:8081/send`.
    pub service_url: String,
    /// Optional bearer token; must match `RELAY_TOKEN` in the service.
    pub token: Option<String>,
    /// Sender display alias used when the mail does not carry one.
    pub from_alias: Option<String>,
    /// Per-request timeout.
    pub timeout: Duration,
}

impl Default for DirectMailConfig {
    fn default() -> Self {
        Self {
            service_url: "http://127.0.0.1:8081/send".into(),
            token: None,
            from_alias: Some("noreply".into()),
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
    /// Builds a sender. No credentials are read here: they belong to the
    /// Python service, which keeps the Rust binary free of DirectMail secrets.
    pub fn from_config(config: DirectMailConfig) -> Result<Self, SendError> {
        if config.service_url.trim().is_empty() {
            return Err(SendError::Config(
                "[send.directmail].service_url must be set".into(),
            ));
        }
        let client = reqwest::Client::builder()
            .timeout(config.timeout)
            .build()
            .map_err(|e| SendError::Config(format!("building HTTP client: {e}")))?;
        Ok(Self { client, config })
    }

    /// Unified send entry point (same signature as the direct backend).
    pub async fn send(&self, mail: &Mail) -> Result<Receipt, SendError> {
        mail.validate()?;
        let alias = mail
            .from_alias
            .clone()
            .or_else(|| self.config.from_alias.clone());
        self.post(&mail_payload(mail, alias.as_deref())).await
    }

    /// Relays a raw submitted message through the Python service.
    ///
    /// The service parses the MIME message, so attachments and multipart
    /// bodies are preserved instead of being dropped.
    pub async fn send_raw(
        &self,
        from: &str,
        to: &[String],
        raw: &[u8],
    ) -> Result<Receipt, SendError> {
        if from.is_empty() || !from.contains('@') {
            return Err(SendError::InvalidMail(format!("bad from address {from:?}")));
        }
        if to.is_empty() {
            return Err(SendError::InvalidMail("no recipients".into()));
        }
        self.post(&raw_payload(from, to, raw)).await
    }

    async fn post(&self, payload: &Value) -> Result<Receipt, SendError> {
        let mut request = self.client.post(&self.config.service_url).json(payload);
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
        let parsed: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
        Ok(Receipt {
            backend: crate::BACKEND_NAME,
            message_id: None,
            request_id: parsed
                .get("request_id")
                .and_then(Value::as_str)
                .map(str::to_owned),
            env_id: parsed
                .get("message_id")
                .and_then(Value::as_str)
                .map(str::to_owned),
        })
    }
}

fn mail_payload(mail: &Mail, from_alias: Option<&str>) -> Value {
    json!({
        "from": mail.from,
        "to": mail.to,
        "subject": mail.subject,
        "text": mail.text,
        "html": mail.html,
        "from_alias": from_alias,
    })
}

fn raw_payload(from: &str, to: &[String], raw: &[u8]) -> Value {
    json!({
        "from": from,
        "to": to,
        "raw_b64": base64::engine::general_purpose::STANDARD.encode(raw),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_service_url_is_rejected() {
        let err = Sender::from_config(DirectMailConfig {
            service_url: "  ".into(),
            ..DirectMailConfig::default()
        })
        .expect_err("empty URL must fail");
        assert!(matches!(err, SendError::Config(_)), "{err}");
    }

    #[tokio::test]
    async fn invalid_mail_rejected_before_network() {
        let sender = Sender::from_config(DirectMailConfig {
            // A port nobody listens on: the test must fail on validation,
            // not on connect.
            service_url: "http://127.0.0.1:1/send".into(),
            ..DirectMailConfig::default()
        })
        .expect("sender");
        let mail = Mail {
            from: "bad".into(),
            from_alias: None,
            to: vec!["a@b.com".into()],
            subject: "s".into(),
            text: Some("t".into()),
            html: None,
        };
        let err = sender.send(&mail).await.expect_err("must fail");
        assert!(matches!(err, SendError::InvalidMail(_)), "{err}");
    }

    #[test]
    fn raw_payload_carries_attachments_verbatim() {
        let raw = b"From: a@b.c\r\nSubject: s\r\n\r\nbody";
        let payload = raw_payload("a@b.c", &["d@e.f".into()], raw);
        assert_eq!(payload["from"], "a@b.c");
        assert_eq!(payload["to"][0], "d@e.f");
        assert_eq!(
            payload["raw_b64"],
            base64::engine::general_purpose::STANDARD.encode(raw)
        );
    }

    #[test]
    fn structured_payload_uses_configured_alias() {
        let mail = Mail {
            from: "a@b.c".into(),
            from_alias: None,
            to: vec!["d@e.f".into()],
            subject: "hi".into(),
            text: Some("body".into()),
            html: None,
        };
        let payload = mail_payload(&mail, Some("noreply"));
        assert_eq!(payload["from_alias"], "noreply");
        assert_eq!(payload["subject"], "hi");
    }
}
