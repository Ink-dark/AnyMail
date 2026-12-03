//! Error types for the `aliyun-dm` crate.

use std::fmt;

/// All error variants produced by [`DmClient`](crate::DmClient).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DmError {
    /// Configuration rejected before any FFI call.
    #[error("invalid client configuration: {0}")]
    InvalidConfig(String),

    /// Request rejected before any network I/O (missing body, NUL bytes...).
    #[error("invalid request: {0}")]
    InvalidRequest(String),

    /// The C shim returned a non-OK code.
    #[error("ffi call failed with code {code}: {message}")]
    Ffi { code: i32, message: String },

    /// The DirectMail API returned an HTTP status >= 400.
    #[error("DirectMail API error (http {http_status}, code {code:?}): {message}")]
    Api {
        http_status: i64,
        code: Option<String>,
        message: String,
        request_id: Option<String>,
    },

    /// The response body could not be parsed.
    #[error("response parse failed: {0}")]
    ResponseParse(String),

    /// The internal mutex was poisoned (a previous call panicked).
    #[error("client state poisoned: {0}")]
    Poisoned(String),

    /// A spawned blocking task panicked (async feature only).
    #[cfg(feature = "async")]
    #[error("blocking task failed: {0}")]
    TaskJoin(String),
}

impl DmError {
    /// Whether the error indicates a transient condition that may succeed on
    /// retry (rate limits, throttling, network issues).
    pub fn is_retryable(&self) -> bool {
        match self {
            DmError::Ffi { code, .. } => {
                use aliyun_dm_sys::{DM_E_CONNECT, DM_E_IO, DM_E_TIMEOUT};
                matches!(*code, DM_E_CONNECT | DM_E_IO | DM_E_TIMEOUT)
            }
            DmError::Api { code, .. } => {
                matches!(
                    code.as_deref(),
                    Some("Throttling")
                        | Some("ThrottlingUser")
                        | Some("ThrottlingIP")
                        | Some("InternalError")
                        | Some("ServiceUnavailable")
                )
            }
            DmError::InvalidConfig(_)
            | DmError::InvalidRequest(_)
            | DmError::ResponseParse(_)
            | DmError::Poisoned(_) => false,
            #[cfg(feature = "async")]
            DmError::TaskJoin(_) => false,
        }
    }

    /// The API error code, if this is an [`DmError::Api`] error.
    pub fn api_code(&self) -> Option<&str> {
        match self {
            DmError::Api { code, .. } => code.as_deref(),
            _ => None,
        }
    }
}

impl From<serde_json::Error> for DmError {
    fn from(e: serde_json::Error) -> Self {
        DmError::ResponseParse(e.to_string())
    }
}

/// Formats the API error fields for structured logging.
impl fmt::Display for ApiErrorSummary<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "code={} message={} request_id={}",
            self.code.unwrap_or("-"),
            self.message,
            self.request_id.unwrap_or("-")
        )
    }
}

/// Borrowed summary of an API error, for logging.
pub struct ApiErrorSummary<'a> {
    pub code: Option<&'a str>,
    pub message: &'a str,
    pub request_id: Option<&'a str>,
}
