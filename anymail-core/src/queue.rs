//! Outbound delivery queue.
//!
//! The queue storage lives behind the [`OutboundQueue`] trait so the worker
//! (and its retry policy) is independent of SQLite. [`Database`] in
//! `anymail-store` provides the production implementation.
//!
//! A message is claimed when its `next_attempt_at` is due, handed to the
//! compiled send backend, then either marked sent or rescheduled with
//! exponential backoff. Non-retryable errors and exhausted attempt budgets
//! mark the message dead immediately.

use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anymail_send::{Mail, Receipt, SendError, Sender};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{json, Value};

use crate::backoff::backoff_delay;
use crate::config::QueueConfig;

/// Errors surfaced by queue storage or decoding.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum QueueError {
    #[error("queue storage error: {0}")]
    Storage(String),
    #[error("queue serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

/// Lifecycle state of a queued message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueStatus {
    /// Waiting for its next attempt.
    Pending,
    /// Delivered successfully.
    Sent,
    /// Permanently failed (bounced); kept for bounce reporting.
    Dead,
}

impl QueueStatus {
    /// Stable database/JSON representation.
    pub fn as_str(self) -> &'static str {
        match self {
            QueueStatus::Pending => "pending",
            QueueStatus::Sent => "sent",
            QueueStatus::Dead => "dead",
        }
    }

    /// Parses the database representation.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "pending" => Some(QueueStatus::Pending),
            "sent" => Some(QueueStatus::Sent),
            "dead" => Some(QueueStatus::Dead),
            _ => None,
        }
    }
}

/// The logical content of a queued message.
#[derive(Debug, Clone)]
pub enum QueuePayload {
    /// A structured message composed locally through [`Mail`].
    Mail(Mail),
    /// A raw RFC 5322 message submitted by an authenticated client.
    ///
    /// The bytes are preserved verbatim so MIME structure and signatures
    /// created by the client survive relaying.
    Raw {
        /// Envelope sender.
        from: String,
        /// Envelope recipients.
        to: Vec<String>,
        /// Full RFC 5322 message (CRLF line endings).
        data: Vec<u8>,
    },
}

impl QueuePayload {
    /// Envelope sender used for delivery.
    pub fn envelope_from(&self) -> &str {
        match self {
            QueuePayload::Mail(mail) => &mail.from,
            QueuePayload::Raw { from, .. } => from,
        }
    }

    /// Envelope recipients used for delivery.
    pub fn recipients(&self) -> &[String] {
        match self {
            QueuePayload::Mail(mail) => &mail.to,
            QueuePayload::Raw { to, .. } => to,
        }
    }
}

/// A message claimed for delivery.
#[derive(Debug, Clone)]
pub struct QueueItem {
    /// Storage row id.
    pub id: i64,
    /// The payload to deliver.
    pub payload: QueuePayload,
    /// Attempts already made (0 on first try).
    pub attempts: u32,
    /// Stable batch id shared by every recipient of one submission. Used as
    /// the sidecar idempotency key so a retry cannot double-send.
    pub batch_id: Option<String>,
}

/// Aggregate queue counters for `/metrics`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QueueStats {
    pub pending: u64,
    pub sent: u64,
    pub dead: u64,
}

/// Storage contract for the delivery queue.
///
/// Implementations must be safe to call from concurrent tasks.
pub trait OutboundQueue: Send + Sync {
    /// Persists `mail` and returns its row id.
    fn enqueue(&self, mail: Mail) -> impl Future<Output = Result<i64, QueueError>> + Send;

    /// Persists a raw RFC 5322 message submitted by an authenticated client.
    fn enqueue_raw(
        &self,
        from: &str,
        to: &[String],
        data: &[u8],
    ) -> impl Future<Output = Result<i64, QueueError>> + Send;

    /// Atomically claims up to `limit` messages whose next attempt is due,
    /// increasing their attempt counter.
    fn claim_due(
        &self,
        limit: usize,
        lease: Duration,
    ) -> impl Future<Output = Result<Vec<QueueItem>, QueueError>> + Send;

    /// Marks a message as delivered.
    ///
    /// Returns a [`DeadBatch`] when this is the last outstanding recipient of
    /// a submission that had other permanent failures, so exactly one DSN is
    /// emitted per original message.
    fn mark_sent(
        &self,
        id: i64,
        receipt: &Receipt,
    ) -> impl Future<Output = Result<Option<DeadBatch>, QueueError>> + Send;

    /// Reschedules a message for a later attempt.
    fn mark_retry(
        &self,
        id: i64,
        delay: Duration,
        error: &str,
    ) -> impl Future<Output = Result<(), QueueError>> + Send;

    /// Marks a message as permanently failed.
    ///
    /// When this is the last outstanding recipient of a multi-recipient
    /// submission, returns the envelope sender and every failed recipient so
    /// the worker can emit exactly one aggregated DSN.
    fn mark_dead(
        &self,
        id: i64,
        error: &str,
    ) -> impl Future<Output = Result<Option<DeadBatch>, QueueError>> + Send;

    /// Current queue counters.
    fn stats(&self) -> impl Future<Output = Result<QueueStats, QueueError>> + Send;
}

/// Serializes a [`QueuePayload`] into the JSON blob stored in the queue table.
pub fn encode_payload(payload: &QueuePayload) -> Value {
    match payload {
        QueuePayload::Mail(mail) => {
            let mut value = encode_mail(mail);
            value["kind"] = json!("mail");
            value
        }
        QueuePayload::Raw { from, to, data } => json!({
            "kind": "raw",
            "from": from,
            "to": to,
            "data": STANDARD.encode(data),
        }),
    }
}

/// Inverse of [`encode_payload`].
///
/// Rows written before the payload enum existed have no `kind` field and are
/// decoded as structured mail.
pub fn decode_payload(value: &Value) -> Result<QueuePayload, QueueError> {
    match value.get("kind").and_then(Value::as_str) {
        None | Some("mail") => Ok(QueuePayload::Mail(decode_mail(value)?)),
        Some("raw") => {
            let obj = value.as_object().ok_or_else(|| {
                QueueError::Storage("queued raw mail is not a JSON object".into())
            })?;
            let field = |name: &str| -> Result<String, QueueError> {
                obj.get(name)
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .ok_or_else(|| {
                        QueueError::Storage(format!(
                            "queued raw mail missing string field {name:?}"
                        ))
                    })
            };
            let to = obj
                .get("to")
                .and_then(Value::as_array)
                .ok_or_else(|| QueueError::Storage("queued raw mail missing recipients".into()))?
                .iter()
                .map(|v| {
                    v.as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| QueueError::Storage("recipient must be a string".into()))
                })
                .collect::<Result<Vec<_>, _>>()?;
            let data = STANDARD
                .decode(field("data")?)
                .map_err(|e| QueueError::Storage(format!("queued raw mail data: {e}")))?;
            Ok(QueuePayload::Raw {
                from: field("from")?,
                to,
                data,
            })
        }
        Some(other) => Err(QueueError::Storage(format!(
            "unknown queued payload kind {other:?}"
        ))),
    }
}

/// Serializes a [`Mail`] into the JSON blob stored in the queue table.
pub fn encode_mail(mail: &Mail) -> Value {
    json!({
        "from": mail.from,
        "from_alias": mail.from_alias,
        "to": mail.to,
        "subject": mail.subject,
        "text": mail.text,
        "html": mail.html,
    })
}

/// Inverse of [`encode_mail`].
pub fn decode_mail(value: &Value) -> Result<Mail, QueueError> {
    let obj = value
        .as_object()
        .ok_or_else(|| QueueError::Storage("queued mail is not a JSON object".into()))?;
    let field = |name: &str| -> Result<String, QueueError> {
        obj.get(name)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| {
                QueueError::Storage(format!("queued mail missing string field {name:?}"))
            })
    };
    let opt_field = |name: &str| -> Result<Option<String>, QueueError> {
        match obj.get(name) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.clone())),
            Some(_) => Err(QueueError::Storage(format!(
                "queued mail field {name:?} must be a string or null"
            ))),
        }
    };
    let to = obj
        .get("to")
        .and_then(Value::as_array)
        .ok_or_else(|| QueueError::Storage("queued mail missing recipients".into()))?
        .iter()
        .map(|v| {
            v.as_str()
                .map(str::to_owned)
                .ok_or_else(|| QueueError::Storage("recipient must be a string".into()))
        })
        .collect::<Result<Vec<_>, _>>()?;

    Ok(Mail {
        from: field("from")?,
        from_alias: opt_field("from_alias")?,
        to,
        subject: field("subject")?,
        text: opt_field("text")?,
        html: opt_field("html")?,
    })
}

/// What to do with a message after a failed delivery attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FailureAction {
    /// Retry after the given delay.
    Retry(Duration),
    /// Give up and mark the message dead.
    Dead,
}

/// Pure retry decision used by the worker (and unit-tested directly).
pub fn failure_action(attempts_made: u32, retryable: bool, cfg: &QueueConfig) -> FailureAction {
    if !retryable || attempts_made >= cfg.max_attempts {
        return FailureAction::Dead;
    }
    FailureAction::Retry(backoff_delay(
        attempts_made,
        Duration::from_secs(cfg.backoff_base_secs),
        Duration::from_secs(cfg.backoff_max_secs),
    ))
}

/// Failed recipients of an original submission, used for a single DSN.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeadBatch {
    /// Original envelope sender.
    pub from: String,
    /// Recipients that permanently failed.
    pub recipients: Vec<String>,
    /// Aggregated per-recipient failure diagnostics.
    pub diagnostic: String,
}

/// A delivery status notification ready to enqueue.
#[derive(Debug, Clone)]
pub struct Bounce {
    /// Envelope sender (always `MAILER-DAEMON` or configured).
    pub from: String,
    /// Envelope recipients (the original sender).
    pub to: Vec<String>,
    /// RFC 5322 message bytes.
    pub data: Vec<u8>,
}

/// Builds a multipart/report DSN for a message that failed permanently.
///
/// Returns `None` for null senders, bounce senders and auto-generated
/// addresses so a failing bounce can never loop.
pub fn build_dsn(
    from: &str,
    recipients: &[String],
    diagnostic: &str,
    bounce_from: Option<&str>,
) -> Option<Bounce> {
    let sender = from;
    if recipients.is_empty() {
        return None;
    }
    let (local, domain) = sender.rsplit_once('@')?;
    if local.is_empty() || domain.is_empty() {
        return None;
    }
    let from = bounce_from
        .filter(|address| address.contains('@'))
        .map(str::to_owned)
        .unwrap_or_else(|| format!("MAILER-DAEMON@{domain}"));
    if sender.eq_ignore_ascii_case(&from) {
        return None;
    }
    if local.eq_ignore_ascii_case("mailer-daemon") || local.eq_ignore_ascii_case("postmaster") {
        return None;
    }

    let now = chrono::Utc::now();
    let stamp = now.timestamp_nanos_opt().unwrap_or_default();
    let boundary = format!("anymail-dsn-{stamp:x}-{}", std::process::id());
    let diagnostic = sanitize_header_value(diagnostic);
    let date = now.to_rfc2822();

    let mut status = String::new();
    status.push_str(&format!("Reporting-MTA: dns; {domain}\r\n"));
    status.push_str(&format!("Arrival-Date: {date}\r\n"));
    for recipient in recipients {
        status.push_str("\r\n");
        status.push_str(&format!("Final-Recipient: rfc822; {recipient}\r\n"));
        status.push_str("Action: failed\r\n");
        status.push_str("Status: 5.0.0\r\n");
        status.push_str(&format!("Diagnostic-Code: X-AnyMail; {diagnostic}\r\n"));
    }

    let text = format!(
        "This is the mail system at host {domain}.\r\n\r\n\
         Your message could not be delivered to one or more recipients.\r\n\
         The following error was reported:\r\n\r\n{diagnostic}\r\n"
    );

    let message = format!(
        "From: {from}\r\n\
         To: {sender}\r\n\
         Subject: Delivery Status Notification (Failure)\r\n\
         Date: {date}\r\n\
         Message-ID: <dsn-{stamp:x}-{}@{domain}>\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: multipart/report; report-type=delivery-status; boundary=\"{boundary}\"\r\n\
         \r\n\
         --{boundary}\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         \r\n\
         {text}\r\n\
         --{boundary}\r\n\
         Content-Type: message/delivery-status\r\n\
         \r\n\
         {status}\r\n\
         --{boundary}--\r\n",
        std::process::id()
    );

    Some(Bounce {
        from,
        to: vec![sender.to_owned()],
        data: message.into_bytes(),
    })
}

/// Removes CR/LF so a diagnostic string cannot inject headers.
fn sanitize_header_value(value: &str) -> String {
    value
        .chars()
        .map(|c| if c == '\r' || c == '\n' { ' ' } else { c })
        .take(500)
        .collect()
}

/// Counters published as Prometheus metrics.
#[derive(Debug, Default)]
pub struct QueueCounters {
    pub claimed: AtomicU64,
    pub delivered: AtomicU64,
    pub retried: AtomicU64,
    pub dead: AtomicU64,
}

/// Result of one queue scan.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BatchOutcome {
    pub claimed: usize,
    pub delivered: usize,
    pub retried: usize,
    pub dead: usize,
}

/// Outbound transport used by the queue worker.
///
/// Implemented for the compiled [`Sender`]; the trait exists so the retry
/// state machine can be exercised end-to-end with a controllable transport.
pub trait MailTransport: Send + Sync {
    /// Attempts delivery of one claimed queue item.
    fn deliver(&self, item: &QueueItem) -> impl Future<Output = Result<Receipt, SendError>> + Send;
}

impl MailTransport for Sender {
    async fn deliver(&self, item: &QueueItem) -> Result<Receipt, SendError> {
        let meta = anymail_send::SendMeta {
            trace_id: item.batch_id.clone(),
            idempotency_key: item.batch_id.clone(),
        };
        match &item.payload {
            QueuePayload::Mail(mail) => self.send_with_meta(mail, &meta).await,
            QueuePayload::Raw { from, to, data } => self.send_raw(from, to, data, &meta).await,
        }
    }
}

/// Delivers queued mail through the compiled backend.
pub struct QueueWorker<Q: OutboundQueue, T: MailTransport = Sender> {
    queue: Arc<Q>,
    sender: Arc<T>,
    cfg: QueueConfig,
    counters: QueueCounters,
}

impl<Q: OutboundQueue, T: MailTransport> QueueWorker<Q, T> {
    /// Builds a worker. `sender` is the backend handle built once at startup
    /// (its DKIM key and DNS resolver are reused for every message).
    pub fn new(queue: Arc<Q>, sender: Arc<T>, cfg: QueueConfig) -> Self {
        Self {
            queue,
            sender,
            cfg,
            counters: QueueCounters::default(),
        }
    }

    /// Access to the worker counters (for `/metrics`).
    pub fn counters(&self) -> &QueueCounters {
        &self.counters
    }

    /// Enqueues the single aggregated DSN for a finished batch.
    async fn queue_bounce(&self, queue_id: i64, dead: DeadBatch) {
        let Some(bounce) = build_dsn(
            &dead.from,
            &dead.recipients,
            &dead.diagnostic,
            self.cfg.bounce_from.as_deref(),
        ) else {
            return;
        };
        match self
            .queue
            .enqueue_raw(&bounce.from, &bounce.to, &bounce.data)
            .await
        {
            Ok(bounce_id) => tracing::info!(
                queue_id,
                recipients = dead.recipients.len(),
                bounce_id,
                "queued delivery status notification"
            ),
            Err(err) => tracing::error!(
                queue_id,
                error = %err,
                "failed to queue bounce"
            ),
        }
    }

    /// Applies the retry/dead decision for one failed attempt.
    async fn handle_failure(
        &self,
        id: i64,
        attempts: u32,
        retryable: bool,
        diagnostic: String,
        outcome: &mut BatchOutcome,
    ) -> Result<(), QueueError> {
        let attempts = attempts.max(1);
        match failure_action(attempts, retryable, &self.cfg) {
            FailureAction::Retry(delay) => {
                tracing::warn!(
                    queue_id = id,
                    attempt = attempts,
                    delay_secs = delay.as_secs(),
                    error = %diagnostic,
                    "delivery failed, will retry"
                );
                self.queue.mark_retry(id, delay, &diagnostic).await?;
                self.counters.retried.fetch_add(1, Ordering::Relaxed);
                outcome.retried += 1;
            }
            FailureAction::Dead => {
                tracing::error!(
                    queue_id = id,
                    attempt = attempts,
                    error = %diagnostic,
                    "delivery failed permanently"
                );
                // Storage returns a batch only for the last terminal
                // recipient, so a multi-recipient submission yields exactly
                // one DSN.
                if let Some(dead) = self.queue.mark_dead(id, &diagnostic).await? {
                    self.queue_bounce(id, dead).await;
                }
                self.counters.dead.fetch_add(1, Ordering::Relaxed);
                outcome.dead += 1;
            }
        }
        Ok(())
    }

    /// Claims and processes one batch of due messages.
    pub async fn run_once(&self) -> Result<BatchOutcome, QueueError> {
        let lease = Duration::from_secs(self.cfg.lease_secs);
        let timeout = Duration::from_secs(self.cfg.delivery_timeout_secs);
        let items = self.queue.claim_due(self.cfg.batch_size, lease).await?;
        let mut outcome = BatchOutcome {
            claimed: items.len(),
            ..BatchOutcome::default()
        };
        self.counters
            .claimed
            .fetch_add(items.len() as u64, Ordering::Relaxed);

        for item in items {
            let id = item.id;
            match tokio::time::timeout(timeout, self.sender.deliver(&item)).await {
                Ok(Ok(receipt)) => {
                    tracing::info!(
                        queue_id = id,
                        backend = receipt.backend,
                        message_id = receipt.message_id.as_deref().unwrap_or(""),
                        "delivered"
                    );
                    if let Some(dead) = self.queue.mark_sent(id, &receipt).await? {
                        self.queue_bounce(id, dead).await;
                    }
                    self.counters.delivered.fetch_add(1, Ordering::Relaxed);
                    outcome.delivered += 1;
                }
                Ok(Err(err)) => {
                    self.handle_failure(
                        id,
                        item.attempts,
                        err.is_retryable(),
                        err.to_string(),
                        &mut outcome,
                    )
                    .await?;
                }
                Err(_) => {
                    self.handle_failure(
                        id,
                        item.attempts,
                        true,
                        format!("delivery attempt timed out after {}s", timeout.as_secs()),
                        &mut outcome,
                    )
                    .await?;
                }
            }
        }
        Ok(outcome)
    }

    /// Runs scans every `poll_interval_secs` until `shutdown` resolves.
    pub async fn run_until<S>(&self, shutdown: S)
    where
        S: Future<Output = ()>,
    {
        let period = Duration::from_secs(self.cfg.poll_interval_secs.max(1));
        let mut ticker = tokio::time::interval(period);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut shutdown = std::pin::pin!(shutdown);

        loop {
            tokio::select! {
                _ = &mut shutdown => break,
                _ = ticker.tick() => {
                    if let Err(err) = self.run_once().await {
                        tracing::error!(error = %err, "queue scan failed");
                    }
                }
            }
        }
        tracing::info!("queue worker stopped");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anymail_send::SendError;

    fn cfg() -> QueueConfig {
        QueueConfig {
            max_attempts: 3,
            backoff_base_secs: 60,
            backoff_max_secs: 600,
            poll_interval_secs: 1,
            batch_size: 4,
            bounce_from: None,
            delivery_timeout_secs: 120,
            lease_secs: 600,
            dead_retention_secs: 7 * 24 * 3600,
        }
    }

    /// Transport that never finishes within the test timeout.
    struct SlowTransport;

    impl MailTransport for SlowTransport {
        async fn deliver(&self, _item: &QueueItem) -> Result<Receipt, SendError> {
            tokio::time::sleep(Duration::from_secs(30)).await;
            Ok(Receipt::default())
        }
    }

    #[tokio::test]
    async fn worker_times_out_a_hung_delivery_and_retries() {
        let queue = Arc::new(FakeQueue::with(vec![item(9, 1)]));
        let mut config = cfg();
        config.delivery_timeout_secs = 1;
        config.lease_secs = 2;
        let worker = QueueWorker::new(queue.clone(), Arc::new(SlowTransport), config);

        let outcome = worker.run_once().await.expect("scan");
        assert_eq!(outcome.retried, 1);
        assert_eq!(outcome.delivered, 0);
        assert_eq!(queue.retried.lock().unwrap().len(), 1);
        assert!(queue.sent.lock().unwrap().is_empty());
    }

    #[test]
    fn retry_uses_exponential_backoff() {
        assert_eq!(
            failure_action(1, true, &cfg()),
            FailureAction::Retry(Duration::from_secs(60))
        );
        assert_eq!(
            failure_action(2, true, &cfg()),
            FailureAction::Retry(Duration::from_secs(120))
        );
    }

    #[test]
    fn exhausts_attempt_budget() {
        assert_eq!(failure_action(3, true, &cfg()), FailureAction::Dead);
        assert_eq!(failure_action(4, true, &cfg()), FailureAction::Dead);
    }

    #[test]
    fn hard_errors_are_dead_immediately() {
        // A non-retryable error must not consume the attempt budget.
        assert_eq!(failure_action(1, false, &cfg()), FailureAction::Dead);
    }

    #[test]
    fn retryable_classification_matches_backend() {
        let err = SendError::InvalidMail("bad".into());
        assert!(!err.is_retryable());
    }

    #[test]
    fn mail_json_roundtrip() {
        let mail = Mail {
            from: "you@example.com".into(),
            from_alias: Some("You".into()),
            to: vec!["a@b.org".into(), "c@d.org".into()],
            subject: "hi".into(),
            text: Some("plain".into()),
            html: None,
        };
        let decoded = decode_mail(&encode_mail(&mail)).expect("decodes");
        assert_eq!(decoded.from, mail.from);
        assert_eq!(decoded.to, mail.to);
        assert_eq!(decoded.text, mail.text);
        assert!(decoded.html.is_none());
    }

    #[test]
    fn raw_payload_json_roundtrip() {
        let payload = QueuePayload::Raw {
            from: "you@example.com".into(),
            to: vec!["a@b.org".into()],
            data: b"From: you@example.com\r\n\r\nhello\r\n".to_vec(),
        };
        let decoded = decode_payload(&encode_payload(&payload)).expect("decodes");
        match decoded {
            QueuePayload::Raw { from, to, data } => {
                assert_eq!(from, "you@example.com");
                assert_eq!(to, vec!["a@b.org".to_string()]);
                assert_eq!(data, b"From: you@example.com\r\n\r\nhello\r\n");
            }
            other => panic!("expected raw payload, got {other:?}"),
        }
        assert_eq!(payload.envelope_from(), "you@example.com");
        assert_eq!(payload.recipients(), ["a@b.org"]);
    }

    #[test]
    fn legacy_rows_without_kind_decode_as_mail() {
        let mail = Mail {
            from: "you@example.com".into(),
            from_alias: None,
            to: vec!["a@b.org".into()],
            subject: "legacy".into(),
            text: Some("body".into()),
            html: None,
        };
        match decode_payload(&encode_mail(&mail)).expect("decodes") {
            QueuePayload::Mail(decoded) => assert_eq!(decoded.subject, "legacy"),
            other => panic!("expected mail payload, got {other:?}"),
        }
    }

    #[test]
    fn decode_rejects_malformed_json() {
        assert!(decode_mail(&serde_json::json!({ "from": "x@y" })).is_err());
        assert!(decode_mail(&serde_json::json!("nope")).is_err());
    }

    #[test]
    fn status_roundtrip() {
        for status in [QueueStatus::Pending, QueueStatus::Sent, QueueStatus::Dead] {
            assert_eq!(QueueStatus::parse(status.as_str()), Some(status));
        }
        assert_eq!(QueueStatus::parse("bogus"), None);
    }

    // -- Queue worker state machine (with fake storage + transport) --------

    use std::collections::VecDeque;
    use std::sync::Mutex;

    /// In-memory queue recording the transitions the worker performs.
    #[derive(Default)]
    struct FakeQueue {
        pending: Mutex<Vec<QueueItem>>,
        sent: Mutex<Vec<i64>>,
        retried: Mutex<Vec<(i64, Duration)>>,
        dead: Mutex<Vec<i64>>,
    }

    impl FakeQueue {
        fn with(items: Vec<QueueItem>) -> Self {
            Self {
                pending: Mutex::new(items),
                ..Self::default()
            }
        }
    }

    impl OutboundQueue for FakeQueue {
        async fn enqueue(&self, _mail: Mail) -> Result<i64, QueueError> {
            Ok(0)
        }

        async fn enqueue_raw(
            &self,
            _from: &str,
            _to: &[String],
            _data: &[u8],
        ) -> Result<i64, QueueError> {
            Ok(0)
        }

        async fn claim_due(
            &self,
            limit: usize,
            _lease: Duration,
        ) -> Result<Vec<QueueItem>, QueueError> {
            let mut pending = self.pending.lock().unwrap();
            let n = limit.min(pending.len());
            Ok(pending.drain(..n).collect())
        }

        async fn mark_sent(
            &self,
            id: i64,
            _receipt: &Receipt,
        ) -> Result<Option<DeadBatch>, QueueError> {
            self.sent.lock().unwrap().push(id);
            Ok(None)
        }

        async fn mark_retry(
            &self,
            id: i64,
            delay: Duration,
            _error: &str,
        ) -> Result<(), QueueError> {
            self.retried.lock().unwrap().push((id, delay));
            Ok(())
        }

        async fn mark_dead(&self, id: i64, _error: &str) -> Result<Option<DeadBatch>, QueueError> {
            self.dead.lock().unwrap().push(id);
            Ok(None)
        }

        async fn stats(&self) -> Result<QueueStats, QueueError> {
            Ok(QueueStats {
                pending: self.pending.lock().unwrap().len() as u64,
                sent: self.sent.lock().unwrap().len() as u64,
                dead: self.dead.lock().unwrap().len() as u64,
            })
        }
    }

    /// Scripted transport: pops one outcome per delivery.
    struct FakeTransport {
        steps: Mutex<VecDeque<Step>>,
    }

    enum Step {
        Ok,
        Retryable,
        Fatal,
    }

    impl FakeTransport {
        fn new(steps: impl IntoIterator<Item = Step>) -> Self {
            Self {
                steps: Mutex::new(steps.into_iter().collect()),
            }
        }
    }

    /// A transient error that the retry policy must reschedule.
    fn retryable_error() -> SendError {
        #[cfg(feature = "backend-direct")]
        {
            SendError::Delivery {
                host: "mx.test".into(),
                message: "451 temporary failure".into(),
            }
        }
        #[cfg(feature = "backend-directmail")]
        {
            SendError::Dm {
                status: Some(500),
                message: "slow down".into(),
            }
        }
    }

    impl MailTransport for FakeTransport {
        async fn deliver(&self, _item: &QueueItem) -> Result<Receipt, SendError> {
            match self.steps.lock().unwrap().pop_front() {
                Some(Step::Ok) | None => Ok(Receipt::default()),
                Some(Step::Retryable) => Err(retryable_error()),
                Some(Step::Fatal) => Err(SendError::InvalidMail("bad recipient".into())),
            }
        }
    }

    fn item(id: i64, attempts: u32) -> QueueItem {
        QueueItem {
            id,
            payload: QueuePayload::Mail(Mail {
                from: "you@example.com".into(),
                from_alias: None,
                to: vec!["a@b.org".into()],
                subject: "queued".into(),
                text: Some("body".into()),
                html: None,
            }),
            attempts,
            batch_id: Some("batch-test".into()),
        }
    }

    #[tokio::test]
    async fn worker_marks_delivered_messages_sent() {
        let queue = Arc::new(FakeQueue::with(vec![item(1, 1)]));
        let transport = Arc::new(FakeTransport::new([Step::Ok]));
        let worker = QueueWorker::new(queue.clone(), transport, cfg());

        let outcome = worker.run_once().await.expect("scan");
        assert_eq!(
            outcome,
            BatchOutcome {
                claimed: 1,
                delivered: 1,
                retried: 0,
                dead: 0,
            }
        );
        assert_eq!(*queue.sent.lock().unwrap(), vec![1]);
        assert_eq!(worker.counters().delivered.load(Ordering::Relaxed), 1);
        assert_eq!(queue.stats().await.unwrap().sent, 1);
    }

    #[tokio::test]
    async fn worker_reschedules_retryable_failures() {
        let queue = Arc::new(FakeQueue::with(vec![item(7, 1)]));
        let transport = Arc::new(FakeTransport::new([Step::Retryable]));
        let worker = QueueWorker::new(queue.clone(), transport, cfg());

        let outcome = worker.run_once().await.expect("scan");
        assert_eq!(outcome.retried, 1);
        assert_eq!(outcome.dead, 0);
        // First retry waits the base backoff (60s in `cfg`).
        assert_eq!(
            *queue.retried.lock().unwrap(),
            vec![(7, Duration::from_secs(60))]
        );
        assert!(queue.sent.lock().unwrap().is_empty());
        assert_eq!(worker.counters().retried.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn worker_kills_non_retryable_failures() {
        let queue = Arc::new(FakeQueue::with(vec![item(3, 1)]));
        let transport = Arc::new(FakeTransport::new([Step::Fatal]));
        let worker = QueueWorker::new(queue.clone(), transport, cfg());

        let outcome = worker.run_once().await.expect("scan");
        assert_eq!(outcome.dead, 1);
        assert!(queue.retried.lock().unwrap().is_empty());
        assert_eq!(*queue.dead.lock().unwrap(), vec![3]);
        assert_eq!(worker.counters().dead.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn dsn_is_built_for_failed_mail() {
        let bounce = build_dsn(
            "alice@example.com",
            &["bob@remote.org".into()],
            "550 5.1.1 user unknown",
            None,
        )
        .expect("dsn");
        assert_eq!(bounce.from, "MAILER-DAEMON@example.com");
        assert_eq!(bounce.to, vec!["alice@example.com".to_string()]);
        let text = String::from_utf8(bounce.data).unwrap();
        assert!(text.contains("multipart/report"));
        assert!(text.contains("Final-Recipient: rfc822; bob@remote.org"));
        assert!(text.contains("Diagnostic-Code: X-AnyMail; 550 5.1.1 user unknown"));
        assert!(text.contains("To: alice@example.com"));
    }

    #[test]
    fn dsn_uses_configured_sender_and_blocks_loops() {
        let bounce = build_dsn(
            "alice@example.com",
            &["bob@remote.org".into()],
            "boom",
            Some("bounces@example.com"),
        )
        .expect("dsn");
        assert_eq!(bounce.from, "bounces@example.com");

        assert!(build_dsn("", &["bob@remote.org".into()], "boom", None).is_none());
        assert!(build_dsn(
            "MAILER-DAEMON@example.com",
            &["bob@remote.org".into()],
            "boom",
            None
        )
        .is_none());
    }

    #[test]
    fn dsn_lists_every_failed_recipient() {
        let bounce = build_dsn(
            "alice@example.com",
            &["a@remote.org".into(), "b@remote.org".into()],
            "550",
            None,
        )
        .expect("dsn");
        let text = String::from_utf8(bounce.data).unwrap();
        assert!(text.contains("Final-Recipient: rfc822; a@remote.org"));
        assert!(text.contains("Final-Recipient: rfc822; b@remote.org"));
    }

    #[test]
    fn dsn_diagnostic_cannot_inject_headers() {
        let bounce = build_dsn(
            "alice@example.com",
            &["bob@remote.org".into()],
            "bad\r\nX-Evil: yes",
            None,
        )
        .expect("dsn");
        let text = String::from_utf8(bounce.data).unwrap();
        // The line break was flattened, so no injected header appears.
        assert!(!text.contains("\r\nX-Evil: yes"));
    }

    #[tokio::test]
    async fn worker_gives_up_once_attempts_are_exhausted() {
        // `cfg().max_attempts == 3`: a failure on the third attempt is final.
        let queue = Arc::new(FakeQueue::with(vec![item(9, 3)]));
        let transport = Arc::new(FakeTransport::new([Step::Retryable]));
        let worker = QueueWorker::new(queue.clone(), transport, cfg());

        let outcome = worker.run_once().await.expect("scan");
        assert_eq!(outcome.dead, 1);
        assert_eq!(*queue.dead.lock().unwrap(), vec![9]);
    }
}
