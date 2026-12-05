//! # anymail-core
//!
//! Orchestration layer for AnyMail: configuration ([`config`]), the outbound
//! retry policy ([`backoff`]) and the delivery queue worker ([`queue`]) that
//! ties storage to the compiled send backend.

pub mod backoff;
pub mod config;
pub mod netlimit;
pub mod queue;
pub mod sender;
pub mod throttle;

pub use config::{
    AnyMailConfig, ApiConfig, ApiTokenConfig, ConfigError, DirectMailSection, DirectSection,
    ImapConfig, MetricsConfig, QueueConfig, SecurityConfig, SendBackend, SendConfig, ServerConfig,
    ServiceTokenConfig, SmtpConfig, StoreConfig, SubmissionConfig, API_SCOPES,
};
pub use netlimit::{IpConcurrency, IpSlot, RejectionCounter};
pub use queue::{
    OutboundQueue, QueueError, QueueItem, QueuePayload, QueueStats, QueueStatus, QueueWorker,
};
pub use sender::build_sender;
pub use throttle::LoginThrottle;

// Re-exported so storage/orchestration crates do not need to name the send
// backend crate directly (keeping the backend choice encapsulated here).
pub use anymail_send::{Mail, Receipt};
