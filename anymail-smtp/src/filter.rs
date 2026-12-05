//! Content-filter hooks for inbound mail: Rspamd (HTTP `checkv2`) and
//! ClamAV (clamd `INSTREAM`).
//!
//! Filters run after DATA is complete and before the message is stored. A
//! reject is permanent (550), a temp-fail asks the client to retry (451).
//! Each filter carries its own `fail_open` policy: spam scanners usually
//! fail open, virus scanners fail closed.

use std::sync::Arc;
use std::time::Duration;

use anymail_core::config::FilterConfig;
use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// What a filter thinks about one message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Accept,
    /// Permanent rejection (550).
    Reject(String),
    /// Temporary failure, client should retry (451).
    TempFail(String),
}

/// Everything a filter may need about the SMTP transaction.
pub struct ScanRequest<'a> {
    pub peer_ip: &'a str,
    pub helo: &'a str,
    pub sender: &'a str,
    pub recipients: &'a [String],
    pub data: &'a [u8],
}

/// One scanner.
#[async_trait]
pub trait MessageFilter: Send + Sync {
    async fn check(&self, request: &ScanRequest<'_>) -> Verdict;
}

/// Runs filters in order and stops at the first non-accept verdict.
pub struct FilterChain {
    filters: Vec<Arc<dyn MessageFilter>>,
    timeout: Duration,
}

impl FilterChain {
    pub fn new(filters: Vec<Arc<dyn MessageFilter>>, timeout: Duration) -> Self {
        Self { filters, timeout }
    }

    pub fn from_config(config: &FilterConfig) -> Result<Option<Arc<Self>>, String> {
        let timeout = Duration::from_secs(config.timeout_secs.max(1));
        let mut filters: Vec<Arc<dyn MessageFilter>> = Vec::new();
        if let Some(url) = &config.rspamd_url {
            filters.push(Arc::new(RspamdFilter::new(
                url.clone(),
                config.rspamd_fail_open,
                timeout,
            )?));
        }
        if let Some(addr) = &config.clamav_addr {
            filters.push(Arc::new(ClamAvFilter::new(
                addr.clone(),
                config.clamav_fail_open,
                timeout,
            )));
        }
        Ok((!filters.is_empty()).then(|| Arc::new(Self::new(filters, timeout))))
    }

    pub fn is_empty(&self) -> bool {
        self.filters.is_empty()
    }

    pub async fn check(&self, request: &ScanRequest<'_>) -> Verdict {
        for filter in &self.filters {
            match tokio::time::timeout(self.timeout, filter.check(request)).await {
                Ok(Verdict::Accept) => {}
                Ok(verdict) => return verdict,
                Err(_) => return Verdict::TempFail("content filter timed out".into()),
            }
        }
        Verdict::Accept
    }
}

/// Rspamd `POST /checkv2`.
pub struct RspamdFilter {
    client: reqwest::Client,
    url: String,
    fail_open: bool,
    timeout: Duration,
}

impl RspamdFilter {
    pub fn new(url: String, fail_open: bool, timeout: Duration) -> Result<Self, String> {
        if !(url.starts_with("http://") || url.starts_with("https://")) {
            return Err(format!(
                "rspamd_url {url:?} must start with http:// or https://"
            ));
        }
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .map_err(|e| format!("building Rspamd client: {e}"))?;
        Ok(Self {
            client,
            url,
            fail_open,
            timeout,
        })
    }

    fn failure(&self, reason: impl Into<String>) -> Verdict {
        if self.fail_open {
            Verdict::Accept
        } else {
            Verdict::TempFail(sanitize(&reason.into()))
        }
    }
}

#[async_trait]
impl MessageFilter for RspamdFilter {
    async fn check(&self, request: &ScanRequest<'_>) -> Verdict {
        let mut builder = self
            .client
            .post(&self.url)
            .timeout(self.timeout)
            .header("Content-Type", "application/octet-stream")
            .header("IP", header_safe(request.peer_ip))
            .header("Helo", header_safe(request.helo))
            .header("From", header_safe(request.sender))
            .body(request.data.to_vec());
        if let Some(recipient) = request.recipients.first() {
            builder = builder.header("Rcpt", header_safe(recipient));
        }

        match builder.send().await {
            Ok(response) => {
                let status = response.status().as_u16();
                let body = response.text().await.unwrap_or_default();
                rspamd_verdict(status, &body, self.fail_open)
            }
            Err(error) => self.failure(format!("Rspamd unreachable: {error}")),
        }
    }
}

/// Maps a Rspamd response to a verdict.
fn rspamd_verdict(status: u16, body: &str, fail_open: bool) -> Verdict {
    let fail = |reason: String| {
        if fail_open {
            Verdict::Accept
        } else {
            Verdict::TempFail(sanitize(&reason))
        }
    };

    if !(200..300).contains(&status) {
        return fail(format!("Rspamd returned HTTP {status}"));
    }
    let Ok(parsed) = serde_json::from_str::<serde_json::Value>(body) else {
        return fail("Rspamd returned an unparseable response".into());
    };
    let action = parsed
        .get("action")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    match action {
        "reject" => {
            let score = parsed
                .get("score")
                .map(serde_json::Value::to_string)
                .unwrap_or_default();
            Verdict::Reject(format!("rspamd rejected the message (score {score})"))
        }
        "soft reject" | "greylist" => {
            Verdict::TempFail(format!("rspamd requested a retry ({action})"))
        }
        _ => Verdict::Accept,
    }
}

/// clamd `INSTREAM` scanner over TCP.
pub struct ClamAvFilter {
    addr: String,
    fail_open: bool,
    timeout: Duration,
}

impl ClamAvFilter {
    pub fn new(addr: String, fail_open: bool, timeout: Duration) -> Self {
        Self {
            addr,
            fail_open,
            timeout,
        }
    }

    fn failure(&self, reason: impl Into<String>) -> Verdict {
        if self.fail_open {
            Verdict::Accept
        } else {
            Verdict::TempFail(sanitize(&reason.into()))
        }
    }
}

#[async_trait]
impl MessageFilter for ClamAvFilter {
    async fn check(&self, request: &ScanRequest<'_>) -> Verdict {
        let scan = async {
            let mut stream = TcpStream::connect(&self.addr)
                .await
                .map_err(|e| format!("clamd unreachable: {e}"))?;
            stream
                .write_all(b"zINSTREAM\0")
                .await
                .map_err(|e| format!("clamd write: {e}"))?;
            for chunk in request.data.chunks(8192) {
                stream
                    .write_all(&(chunk.len() as u32).to_be_bytes())
                    .await
                    .map_err(|e| format!("clamd write: {e}"))?;
                stream
                    .write_all(chunk)
                    .await
                    .map_err(|e| format!("clamd write: {e}"))?;
            }
            stream
                .write_all(&0u32.to_be_bytes())
                .await
                .map_err(|e| format!("clamd write: {e}"))?;
            stream
                .flush()
                .await
                .map_err(|e| format!("clamd write: {e}"))?;

            let mut response = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let read = stream
                    .read(&mut buf)
                    .await
                    .map_err(|e| format!("clamd read: {e}"))?;
                if read == 0 {
                    break;
                }
                response.extend_from_slice(&buf[..read]);
                if response.contains(&0) {
                    break;
                }
            }
            Ok::<_, String>(response)
        };

        match tokio::time::timeout(self.timeout, scan).await {
            Ok(Ok(response)) => clamd_verdict(&response, self.fail_open),
            Ok(Err(error)) => self.failure(error),
            Err(_) => self.failure("clamd scan timed out"),
        }
    }
}

/// Maps a clamd `INSTREAM` response to a verdict.
fn clamd_verdict(response: &[u8], fail_open: bool) -> Verdict {
    let text = String::from_utf8_lossy(response);
    let text = text.trim_end_matches(['\0', '\r', '\n']).trim();
    if let Some(signature) = text.strip_suffix(" FOUND") {
        let signature = signature.strip_prefix("stream: ").unwrap_or(signature);
        return Verdict::Reject(format!("malware detected: {}", sanitize(signature)));
    }
    if text.ends_with("OK") {
        return Verdict::Accept;
    }
    if fail_open {
        Verdict::Accept
    } else {
        Verdict::TempFail(format!("clamd error: {}", sanitize(text)))
    }
}

/// Keeps a value safe for an SMTP reply / HTTP header: printable ASCII only.
fn sanitize(reason: &str) -> String {
    reason
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(120)
        .collect()
}

fn header_safe(value: &str) -> String {
    value
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(200)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rspamd_actions_map_to_verdicts() {
        assert_eq!(
            rspamd_verdict(200, r#"{"action":"reject","score":18.2}"#, true),
            Verdict::Reject("rspamd rejected the message (score 18.2)".into())
        );
        assert!(matches!(
            rspamd_verdict(200, r#"{"action":"soft reject"}"#, false),
            Verdict::TempFail(_)
        ));
        assert!(matches!(
            rspamd_verdict(200, r#"{"action":"greylist"}"#, false),
            Verdict::TempFail(_)
        ));
        assert_eq!(
            rspamd_verdict(200, r#"{"action":"no action"}"#, false),
            Verdict::Accept
        );
        assert_eq!(
            rspamd_verdict(200, r#"{"action":"add header"}"#, false),
            Verdict::Accept
        );
    }

    #[test]
    fn rspamd_errors_follow_fail_open() {
        assert_eq!(rspamd_verdict(500, "boom", true), Verdict::Accept);
        assert!(matches!(
            rspamd_verdict(500, "boom", false),
            Verdict::TempFail(_)
        ));
        assert_eq!(rspamd_verdict(200, "not json", true), Verdict::Accept);
        assert!(matches!(
            rspamd_verdict(200, "not json", false),
            Verdict::TempFail(_)
        ));
    }

    #[test]
    fn clamd_responses_map_to_verdicts() {
        assert_eq!(clamd_verdict(b"stream: OK\0", false), Verdict::Accept);
        assert_eq!(
            clamd_verdict(b"stream: Win.Test.EICAR_HDB-1 FOUND\0", true),
            Verdict::Reject("malware detected: Win.Test.EICAR_HDB-1".into())
        );
        assert!(matches!(
            clamd_verdict(b"INSTREAM size limit exceeded. ERROR\0", false),
            Verdict::TempFail(_)
        ));
        assert_eq!(
            clamd_verdict(b"INSTREAM size limit exceeded. ERROR\0", true),
            Verdict::Accept
        );
        assert!(matches!(clamd_verdict(b"", false), Verdict::TempFail(_)));
    }

    #[test]
    fn config_builds_only_configured_filters() {
        let disabled = FilterConfig::default();
        assert!(FilterChain::from_config(&disabled).unwrap().is_none());

        let clamav = FilterConfig {
            clamav_addr: Some("127.0.0.1:3310".into()),
            ..FilterConfig::default()
        };
        let chain = FilterChain::from_config(&clamav).unwrap().expect("chain");
        assert!(!chain.is_empty());

        let invalid = FilterConfig {
            rspamd_url: Some("not-a-url".into()),
            ..FilterConfig::default()
        };
        assert!(FilterChain::from_config(&invalid).is_err());
    }
}
