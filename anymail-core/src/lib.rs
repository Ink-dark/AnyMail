//! # anymail-core
//!
//! Orchestration layer for AnyMail: configuration ([`config`]), the outbound
//! retry policy ([`backoff`]) and the delivery queue worker ([`queue`]) that
//! ties storage to the compiled send backend.

pub mod backoff;
pub mod config;
pub mod queue;
pub mod sender;

pub use config::{
    AnyMailConfig, ConfigError, DirectMailSection, DirectSection, MetricsConfig, QueueConfig,
    SendBackend, SendConfig, ServerConfig, SmtpConfig, StoreConfig,
};
pub use queue::{OutboundQueue, QueueError, QueueItem, QueueStats, QueueStatus, QueueWorker};
pub use sender::build_sender;

// Re-exported so storage/orchestration crates do not need to name the send
// backend crate directly (keeping the backend choice encapsulated here).
pub use anymail_send::{Mail, Receipt};
