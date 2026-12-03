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

use anymail_send::{Mail, Receipt, Sender};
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

/// A message claimed for delivery.
#[derive(Debug, Clone)]
pub struct QueueItem {
    /// Storage row id.
    pub id: i64,
    /// The logical message to deliver.
    pub mail: Mail,
    /// Attempts already made (0 on first try).
    pub attempts: u32,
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

    /// Atomically claims up to `limit` messages whose next attempt is due,
    /// increasing their attempt counter.
    fn claim_due(
        &self,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<QueueItem>, QueueError>> + Send;

    /// Marks a message as delivered.
    fn mark_sent(
        &self,
        id: i64,
        receipt: &Receipt,
    ) -> impl Future<Output = Result<(), QueueError>> + Send;

    /// Reschedules a message for a later attempt.
    fn mark_retry(
        &self,
        id: i64,
        delay: Duration,
        error: &str,
    ) -> impl Future<Output = Result<(), QueueError>> + Send;

    /// Marks a message as permanently failed.
    fn mark_dead(
        &self,
        id: i64,
        error: &str,
    ) -> impl Future<Output = Result<(), QueueError>> + Send;

    /// Current queue counters.
    fn stats(&self) -> impl Future<Output = Result<QueueStats, QueueError>> + Send;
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

/// Delivers queued mail through the compiled backend.
pub struct QueueWorker<Q: OutboundQueue> {
    queue: Arc<Q>,
    sender: Arc<Sender>,
    cfg: QueueConfig,
    counters: QueueCounters,
}

impl<Q: OutboundQueue> QueueWorker<Q> {
    /// Builds a worker. `sender` is the backend handle built once at startup
    /// (its DKIM key and DNS resolver are reused for every message).
    pub fn new(queue: Arc<Q>, sender: Arc<Sender>, cfg: QueueConfig) -> Self {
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

    /// Claims and processes one batch of due messages.
    pub async fn run_once(&self) -> Result<BatchOutcome, QueueError> {
        let items = self.queue.claim_due(self.cfg.batch_size).await?;
        let mut outcome = BatchOutcome {
            claimed: items.len(),
            ..BatchOutcome::default()
        };
        self.counters
            .claimed
            .fetch_add(items.len() as u64, Ordering::Relaxed);

        for item in items {
            let id = item.id;
            match self.sender.send(&item.mail).await {
                Ok(receipt) => {
                    tracing::info!(
                        queue_id = id,
                        backend = receipt.backend,
                        message_id = receipt.message_id.as_deref().unwrap_or(""),
                        "delivered"
                    );
                    self.queue.mark_sent(id, &receipt).await?;
                    self.counters.delivered.fetch_add(1, Ordering::Relaxed);
                    outcome.delivered += 1;
                }
                Err(err) => {
                    let attempts = item.attempts.max(1);
                    match failure_action(attempts, err.is_retryable(), &self.cfg) {
                        FailureAction::Retry(delay) => {
                            tracing::warn!(
                                queue_id = id,
                                attempt = attempts,
                                delay_secs = delay.as_secs(),
                                error = %err,
                                "delivery failed, will retry"
                            );
                            self.queue.mark_retry(id, delay, &err.to_string()).await?;
                            self.counters.retried.fetch_add(1, Ordering::Relaxed);
                            outcome.retried += 1;
                        }
                        FailureAction::Dead => {
                            tracing::error!(
                                queue_id = id,
                                attempt = attempts,
                                error = %err,
                                "delivery failed permanently"
                            );
                            self.queue.mark_dead(id, &err.to_string()).await?;
                            self.counters.dead.fetch_add(1, Ordering::Relaxed);
                            outcome.dead += 1;
                        }
                    }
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
        }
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
}
