//! AnyMail service library surface.
//!
//! Exposes the HTTP routers (`/status/*`, `/_ops/*`) and the service
//! orchestrator so integration tests can drive them without a subprocess.

pub mod api;
pub mod audit;
pub mod http;
pub mod metrics;
pub mod read_api;
pub mod serve;
pub mod status_surface;
