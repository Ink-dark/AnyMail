//! DirectMail backend: relay mail through Aliyun DirectMail via the
//! `aliyun-dm` SDK crate. AccessKeys are read from the environment
//! (FR-S6), never from configuration files.

use std::env;
use std::time::Duration;

use aliyun_dm::{DmClient, DmConfig, SingleSendMailRequest};

use crate::{Mail, Receipt, SendError};

/// Configuration for the DirectMail backend (PRD §8 `[send.directmail]`).
#[derive(Debug, Clone)]
pub struct DirectMailConfig {
    /// Region, e.g. `cn-hangzhou`.
    pub region: String,
    /// Endpoint override (defaults to `dm.<region>.aliyuncs.com`).
    pub endpoint: Option<String>,
    /// Sender display alias used when the mail does not carry one.
    pub from_alias: Option<String>,
    /// Request timeout.
    pub timeout: Duration,
}

impl Default for DirectMailConfig {
    fn default() -> Self {
        Self {
            region: "cn-hangzhou".into(),
            endpoint: None,
            from_alias: Some("noreply".into()),
            timeout: Duration::from_secs(10),
        }
    }
}

/// Sender for the DirectMail backend.
#[derive(Clone)]
pub struct Sender {
    client: DmClient,
    config: DirectMailConfig,
}

impl Sender {
    /// Builds a sender. Reads credentials from the environment in order:
    /// `ALIBABA_CLOUD_ACCESS_KEY_ID` / `ALIBABA_CLOUD_ACCESS_KEY_SECRET`
    /// (Alibaba Cloud SDK convention), then `ALIYUN_ACCESS_KEY_ID` /
    /// `ALIYUN_ACCESS_KEY_SECRET`.
    pub fn from_config(config: DirectMailConfig) -> Result<Self, SendError> {
        let ak = env::var("ALIBABA_CLOUD_ACCESS_KEY_ID")
            .or_else(|_| env::var("ALIYUN_ACCESS_KEY_ID"))
            .map_err(|_| {
                SendError::Config(
                    "missing AccessKey: set ALIBABA_CLOUD_ACCESS_KEY_ID (+ _SECRET) \
                     or ALIYUN_ACCESS_KEY_ID (+ _SECRET)"
                        .into(),
                )
            })?;
        let sk = env::var("ALIBABA_CLOUD_ACCESS_KEY_SECRET")
            .or_else(|_| env::var("ALIYUN_ACCESS_KEY_SECRET"))
            .map_err(|_| {
                SendError::Config(
                    "missing AccessKey secret: set ALIBABA_CLOUD_ACCESS_KEY_SECRET \
                     or ALIYUN_ACCESS_KEY_SECRET"
                        .into(),
                )
            })?;

        let client = DmClient::new(DmConfig {
            access_key_id: ak,
            access_key_secret: sk,
            region: config.region.clone(),
            endpoint: config.endpoint.clone(),
            timeout: config.timeout,
            use_tls: true,
        })?;
        Ok(Self { client, config })
    }

    /// Unified send entry point (same signature as the direct backend).
    pub async fn send(&self, mail: &Mail) -> Result<Receipt, SendError> {
        mail.validate()?;

        let req = SingleSendMailRequest {
            account_name: mail.from.clone(),
            from_alias: mail
                .from_alias
                .clone()
                .or_else(|| self.config.from_alias.clone()),
            address_type: 1,
            reply_to_addr: false,
            to_address: mail.to.clone(),
            subject: mail.subject.clone(),
            text_body: mail.text.clone(),
            html_body: mail.html.clone(),
            click_trace: false,
        };

        let receipt = self.client.single_send_mail_async(&req).await?;
        tracing::info!(receipt = %receipt, "directmail accepted message");
        Ok(Receipt {
            backend: crate::BACKEND_NAME,
            message_id: None,
            request_id: Some(receipt.request_id),
            env_id: Some(receipt.env_id),
        })
    }

    /// Relays a raw submitted message through DirectMail.
    ///
    /// The DirectMail API accepts subject plus plain/html bodies, so the raw
    /// message is parsed; attachments cannot be relayed through this backend
    /// and are dropped. Use the direct backend when attachments matter.
    pub async fn send_raw(
        &self,
        from: &str,
        to: &[String],
        raw: &[u8],
    ) -> Result<Receipt, SendError> {
        let message = mail_parser::MessageParser::default()
            .parse(raw)
            .ok_or_else(|| SendError::InvalidMail("unparseable submitted message".into()))?;
        let mail = Mail {
            from: from.to_owned(),
            from_alias: None,
            to: to.to_vec(),
            subject: message.subject().unwrap_or_default().to_owned(),
            text: message
                .body_text(0)
                .map(|body| body.into_owned())
                .or_else(|| Some(String::new())),
            html: message.body_html(0).map(|body| body.into_owned()),
        };
        self.send(&mail).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Mail;

    /// Serialises the two tests that mutate process environment variables.
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn clear_credentials() {
        unsafe {
            env::remove_var("ALIBABA_CLOUD_ACCESS_KEY_ID");
            env::remove_var("ALIBABA_CLOUD_ACCESS_KEY_SECRET");
            env::remove_var("ALIYUN_ACCESS_KEY_ID");
            env::remove_var("ALIYUN_ACCESS_KEY_SECRET");
        }
    }

    #[test]
    fn missing_credentials_fail_fast() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        clear_credentials();
        match Sender::from_config(DirectMailConfig::default()) {
            Ok(_) => panic!("sender construction must fail without credentials"),
            Err(err) => assert!(matches!(err, SendError::Config(_))),
        }
    }

    #[tokio::test]
    async fn invalid_mail_rejected_before_network() {
        // Credentials are only read while the sender is built, so the lock is
        // released before the await to keep the future Send-friendly.
        let sender = {
            let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            unsafe {
                env::set_var("ALIBABA_CLOUD_ACCESS_KEY_ID", "test");
                env::set_var("ALIBABA_CLOUD_ACCESS_KEY_SECRET", "test");
            }
            Sender::from_config(DirectMailConfig::default()).expect("sender")
        };
        let mail = Mail {
            from: "bad".into(),
            from_alias: None,
            to: vec!["a@b.com".into()],
            subject: "s".into(),
            text: Some("t".into()),
            html: None,
        };
        let err = sender.send(&mail).await.expect_err("must fail");
        assert!(matches!(err, SendError::InvalidMail(_)));
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        clear_credentials();
    }
}
