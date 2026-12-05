//! Prometheus metrics for the queue and the receiver.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use anymail_core::queue::{QueueCounters, QueueStats};
use anymail_core::RejectionCounter;
use prometheus::{Encoder, IntCounter, IntGauge, Registry, TextEncoder};

/// Registry plus the instruments AnyMail exports.
pub struct Metrics {
    registry: Registry,
    queue_pending: IntGauge,
    queue_sent: IntGauge,
    queue_dead: IntGauge,
    delivered: IntCounter,
    retried: IntCounter,
    dropped: IntCounter,
    connection_rejections: IntGauge,
    rejections: RejectionCounter,
    // Last observed worker counter values, used to turn the monotonic
    // atomics into counter increments.
    last_delivered: AtomicU64,
    last_retried: AtomicU64,
    last_dropped: AtomicU64,
}

impl Metrics {
    /// Builds and registers all instruments.
    pub fn new() -> anyhow::Result<Arc<Self>> {
        let registry = Registry::new();
        let queue_pending = IntGauge::new("anymail_queue_pending", "Messages awaiting delivery")?;
        let queue_sent = IntGauge::new("anymail_queue_sent", "Messages delivered from the queue")?;
        let queue_dead = IntGauge::new("anymail_queue_dead", "Messages that bounced permanently")?;
        let delivered = IntCounter::new(
            "anymail_delivered_total",
            "Messages successfully handed to the remote MTA",
        )?;
        let retried = IntCounter::new(
            "anymail_delivery_retries_total",
            "Delivery attempts rescheduled with backoff",
        )?;
        let dropped = IntCounter::new(
            "anymail_delivery_failures_total",
            "Messages dropped after a permanent failure",
        )?;
        let connection_rejections = IntGauge::new(
            "anymail_connection_rejections",
            "Inbound connections rejected by per-IP concurrency limits",
        )?;

        for collector in [
            Box::new(queue_pending.clone()) as Box<dyn prometheus::core::Collector>,
            Box::new(queue_sent.clone()),
            Box::new(queue_dead.clone()),
            Box::new(delivered.clone()),
            Box::new(retried.clone()),
            Box::new(dropped.clone()),
            Box::new(connection_rejections.clone()),
        ] {
            registry.register(collector)?;
        }

        Ok(Arc::new(Self {
            registry,
            queue_pending,
            queue_sent,
            queue_dead,
            delivered,
            retried,
            dropped,
            connection_rejections,
            rejections: RejectionCounter::default(),
            last_delivered: AtomicU64::new(0),
            last_retried: AtomicU64::new(0),
            last_dropped: AtomicU64::new(0),
        }))
    }

    /// Handle shared with the protocol listeners so rejected connections show
    /// up on the next scrape.
    pub fn rejection_counter(&self) -> RejectionCounter {
        self.rejections.clone()
    }

    /// Refreshes every instrument from a queue snapshot and the worker
    /// counters. Called on scrape (pull model).
    pub fn refresh(&self, stats: QueueStats, counters: &QueueCounters) {
        self.queue_pending.set(stats.pending as i64);
        self.queue_sent.set(stats.sent as i64);
        self.queue_dead.set(stats.dead as i64);

        self.delivered
            .inc_by(advance(&self.last_delivered, &counters.delivered));
        self.retried
            .inc_by(advance(&self.last_retried, &counters.retried));
        self.dropped
            .inc_by(advance(&self.last_dropped, &counters.dead));
        self.connection_rejections.set(self.rejections.get() as i64);
    }

    /// Renders the registry in Prometheus text format.
    pub fn encode(&self) -> anyhow::Result<String> {
        let families = self.registry.gather();
        let mut buffer = Vec::with_capacity(4096);
        TextEncoder::new().encode(&families, &mut buffer)?;
        Ok(String::from_utf8(buffer)?)
    }
}

/// Returns how much `value` grew since `last`, and stores the new value.
fn advance(last: &AtomicU64, value: &AtomicU64) -> u64 {
    let current = value.load(Ordering::Relaxed);
    let previous = last.swap(current, Ordering::Relaxed);
    current.saturating_sub(previous)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_track_deltas_without_double_counting() {
        let metrics = Metrics::new().unwrap();
        let counters = QueueCounters::default();
        let stats = QueueStats {
            pending: 3,
            sent: 7,
            dead: 1,
        };

        counters.delivered.store(4, Ordering::Relaxed);
        metrics.refresh(stats, &counters);
        assert_eq!(metrics.delivered.get(), 4);
        assert_eq!(metrics.queue_pending.get(), 3);

        // A second scrape with no new deliveries must not change anything.
        metrics.refresh(stats, &counters);
        assert_eq!(metrics.delivered.get(), 4);

        counters.delivered.store(6, Ordering::Relaxed);
        counters.retried.store(2, Ordering::Relaxed);
        metrics.refresh(stats, &counters);
        assert_eq!(metrics.delivered.get(), 6);
        assert_eq!(metrics.retried.get(), 2);
    }

    #[test]
    fn encoding_contains_metric_names() {
        let metrics = Metrics::new().unwrap();
        metrics.refresh(QueueStats::default(), &QueueCounters::default());
        let body = metrics.encode().unwrap();
        assert!(body.contains("anymail_queue_pending"), "{body}");
        assert!(body.contains("anymail_delivered_total"), "{body}");
    }
}
