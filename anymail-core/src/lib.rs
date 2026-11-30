//! # anymail-core
//!
//! Orchestration layer for AnyMail: configuration ([`config`]), outbound
//! retry policy ([`backoff`]) and the queue worker ([`queue`]) that ties the
//! storage layer to the compiled send backend.

pub mod backoff;
pub mod config;
pub mod queue;

pub use config::{AnyMailConfig, MetricsConfig, SendBackend, SendConfig, SmtpConfig, StoreConfig, ServerConfig, QueueConfig};
pub use queue::{OutboundQueue, QueueItem, QueueStatus, QueueWorker};
