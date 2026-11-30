//! Outbound delivery queue: a storage-backed queue with exponential backoff
//! retry (FR-R6). The [`QueueWorker`] is generic over an [`OutboundQueue`]
//! implementation (provided by anymail-store) and drives the compiled
//! anymail-send backend.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use anymail_send::{Mail, Sender};

use crate::backoff::backoff_delay;

/// A queued outbound message.
#[derive(Debug, Clone)]
pub struct QueueItem {
    pub id: i64,
    pub mail: Mail,
    /// Number of delivery attempts already made (1-based on completion).
    pub attempts: u32,
}

/// Queue lifecycle states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueStatus {
    Pending,
    Sent,
    Dead,
}

/// Storage-backed view of the outbound queue.
pub trait OutboundQueue: Send + Sync {
    /// Returns up to `limit` messages whose next attempt is due.
    fn due(&self, limit: u32) -> impl Future<Output = Vec<QueueItem>> + Send;

    /// Marks a message as successfully sent.
    fn mark_sent(&self, id: i64) -> impl Future<Output = ()> + Send;

    /// Schedules attempt `next_attempt` of a failed message at `retry_at`.
    fn mark_retry(&self, id: i64, attempts: u32, retry_at: i64)
        -> impl Future<Output = ()> + Send;

    /// Marks a message as permanently failed.
    fn mark_dead(&self, id: i64) -> impl Future<Output = ()> + Send;
}

/// Drives outbound delivery with exponential backoff.
pub struct QueueWorker<Q: OutboundQueue> {
    queue: Arc<Q>,
    sender: Arc<Sender>,
    max_attempts: u32,
    backoff_base: Duration,
    backoff_max: Duration,
}

impl<Q: OutboundQueue> QueueWorker<Q> {
    pub fn new(
        queue: Arc<Q>,
        sender: Arc<Sender>,
        max_attempts: u32,
        backoff_base: Duration,
        backoff_max: Duration,
    ) -> Self {
        Self {
            queue,
            sender,
            max_attempts,
            backoff_base,
            backoff_max,
        }
    }

    /// Processes one batch of due messages. Returns the number of items
    /// processed. Errors are handled per item (marked retry/dead), so the
    /// loop never aborts on a single bad message.
    pub async fn process_batch(&self, limit: u32) -> u32 {
        let items = self.queue.due(limit).await;
        let n = items.len() as u32;
        for item in items {
            self.process_item(item).await;
        }
        n
    }

    async fn process_item(&self, item: QueueItem) {
        let result = self.sender.send(&item.mail).await;
        match result {
            Ok(receipt) => {
                tracing::info!(id = item.id, receipt = ?receipt, "queued message delivered");
                self.queue.mark_sent(item.id).await;
            }
            Err(e) if e.is_retryable() && item.attempts < self.max_attempts => {
                let delay = backoff_delay(item.attempts, self.backoff_base, self.backoff_max);
                let retry_at = unix_now() + delay.as_secs() as i64;
                tracing::warn!(
                    id = item.id,
                    attempt = item.attempts,
                    error = %e,
                    retry_in_secs = delay.as_secs(),
                    "queued message failed, scheduling retry"
                );
                self.queue.mark_retry(item.id, item.attempts + 1, retry_at).await;
            }
            Err(e) => {
                tracing::error!(id = item.id, attempts = item.attempts, error = %e, "queued message dead");
                self.queue.mark_dead(item.id).await;
            }
        }
    }
}

pub fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
