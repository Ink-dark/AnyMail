//! # aliyun-dm
//!
//! Safe Rust wrapper around the [Aliyun DirectMail](https://help.aliyun.com/document_detail/29459.html)
//! RPC-style API, providing `SingleSendMail` and `BatchSendMail`.
//!
//! Built on top of the vendored C shim exposed by [`aliyun-dm-sys`]; all
//! `unsafe` handling is encapsulated here, and the public API is 100% safe.
//!
//! ## Example
//!
//! ```no_run
//! use aliyun_dm::{DmClient, DmConfig, SingleSendMailRequest};
//!
//! # fn example() -> Result<(), aliyun_dm::DmError> {
//! let client = DmClient::new(DmConfig {
//!     access_key_id: "AKID".into(),
//!     access_key_secret: std::env::var("ALIBABA_CLOUD_ACCESS_KEY_SECRET").unwrap_or_default(),
//!     region: "cn-hangzhou".into(),
//!     endpoint: None,
//!     timeout: std::time::Duration::from_secs(10),
//!     use_tls: true,
//! })?;
//!
//! let req = SingleSendMailRequest {
//!     account_name: "noreply@mail.yourdomain.com".into(),
//!     from_alias: Some("AnyMail".into()),
//!     address_type: 1,
//!     reply_to_addr: false,
//!     to_address: vec!["you@example.com".into()],
//!     subject: "Hello from AnyMail".into(),
//!     text_body: Some("Plain text".into()),
//!     html_body: Some("<p>Hello <b>HTML</b></p>".into()),
//!     click_trace: false,
//! };
//! let receipt = client.single_send_mail(&req)?;
//! println!("env id: {}", receipt.env_id);
//! # Ok(())
//! # }
//! ```
//!
//! [`aliyun-dm-sys`]: https://crates.io/crates/aliyun-dm-sys

#![cfg_attr(docsrs, feature(doc_cfg))]

pub mod error;

pub use error::DmError;

use std::ffi::{CStr, CString};
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aliyun_dm_sys as sys;

/// Configuration for creating a [`DmClient`].
#[derive(Debug, Clone)]
pub struct DmConfig {
    /// Aliyun AccessKey ID (used for signing; never sent in secret form).
    pub access_key_id: String,
    /// Aliyun AccessKey secret used for HMAC-SHA1 signing. Handle with care.
    pub access_key_secret: String,
    /// Region, e.g. `cn-hangzhou`.
    pub region: String,
    /// Endpoint override (e.g. `dm.aliyuncs.com`). Defaults to
    /// `dm.<region>.aliyuncs.com`.
    pub endpoint: Option<String>,
    /// Request timeout. Defaults to 10 seconds.
    pub timeout: Duration,
    /// Use TLS transport (default true; disable only for local mock servers).
    pub use_tls: bool,
}

impl Default for DmConfig {
    fn default() -> Self {
        Self {
            access_key_id: String::new(),
            access_key_secret: String::new(),
            region: "cn-hangzhou".into(),
            endpoint: None,
            timeout: Duration::from_secs(10),
            use_tls: true,
        }
    }
}

/// Request for the `SingleSendMail` action.
#[derive(Debug, Clone, Default)]
pub struct SingleSendMailRequest {
    /// Sender account name, e.g. `noreply@mail.yourdomain.com`.
    pub account_name: String,
    /// Sender display alias.
    pub from_alias: Option<String>,
    /// Address type: `1` (real account with alias) is the common choice.
    pub address_type: u8,
    /// Whether replies go to the sender.
    pub reply_to_addr: bool,
    /// Recipients (comma-joined into the `ToAddress` parameter).
    pub to_address: Vec<String>,
    /// Subject.
    pub subject: String,
    /// Plain-text body.
    pub text_body: Option<String>,
    /// HTML body.
    pub html_body: Option<String>,
    /// Enable click tracing.
    pub click_trace: bool,
}

/// Request for the `BatchSendMail` action. Requires a receiver list and a
/// template created in the DirectMail console.
#[derive(Debug, Clone, Default)]
pub struct BatchSendMailRequest {
    /// Sender account name.
    pub account_name: String,
    /// Name of the receiver list (created in the DirectMail console).
    pub receivers_name: String,
    /// Name of the mail template (created in the DirectMail console).
    pub template_name: String,
    /// Sender display alias.
    pub from_alias: Option<String>,
    /// Address type: `1` is the common choice.
    pub address_type: u8,
    /// Whether replies go to the sender.
    pub reply_to_addr: bool,
    /// Enable click tracing.
    pub click_trace: bool,
}

/// Successful send receipt parsed from the DirectMail response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    /// Request ID assigned by the DirectMail API.
    pub request_id: String,
    /// Environment ID of the delivered message (UniqueEnvId for batch).
    pub env_id: String,
}

impl fmt::Display for Receipt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "receipt(request_id={}, env_id={})",
            self.request_id, self.env_id
        )
    }
}

/// Raw pointer holder: the C handle is a shared resource behind a mutex.
struct RawClient {
    ptr: *mut sys::dm_client,
}

impl Drop for RawClient {
    fn drop(&mut self) {
        // SAFETY: `ptr` was returned by `dm_client_new` and is freed exactly
        // once, here, in Drop. No other code retains a copy of the pointer.
        unsafe { sys::dm_client_free(self.ptr) };
    }
}

// SAFETY: `dm_client` is a self-contained C struct whose fields are accessed
// only through the mutex-guarded handle; the C shim performs no global state
// mutation, so moving it between threads is safe.
unsafe impl Send for RawClient {}
// SAFETY: all access is serialized through the `Mutex` in `DmClient`; no two
// calls can run concurrently against the same handle.
unsafe impl Sync for RawClient {}

/// Safe handle to the DirectMail C shim.
///
/// Cheap to clone; all calls are serialized through an internal mutex, so a
/// single client may be shared freely across tasks and threads.
#[derive(Clone)]
pub struct DmClient {
    inner: Arc<Mutex<RawClient>>,
}

impl fmt::Debug for DmClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DmClient").finish_non_exhaustive()
    }
}

impl DmClient {
    /// Creates a new client from [`DmConfig`].
    ///
    /// # Errors
    /// Returns [`DmError::InvalidConfig`] on empty credentials.
    pub fn new(config: DmConfig) -> Result<Self, DmError> {
        if config.access_key_id.is_empty() || config.access_key_secret.is_empty() {
            return Err(DmError::InvalidConfig(
                "access key id/secret must not be empty".into(),
            ));
        }
        if config.region.is_empty() {
            return Err(DmError::InvalidConfig("region must not be empty".into()));
        }

        let ak = CString::new(config.access_key_id)
            .map_err(|_| DmError::InvalidConfig("access key id contains NUL".into()))?;
        let sk = CString::new(config.access_key_secret)
            .map_err(|_| DmError::InvalidConfig("access key secret contains NUL".into()))?;
        let region = CString::new(config.region)
            .map_err(|_| DmError::InvalidConfig("region contains NUL".into()))?;
        let endpoint = match &config.endpoint {
            Some(ep) if !ep.is_empty() => Some(
                CString::new(ep.clone())
                    .map_err(|_| DmError::InvalidConfig("endpoint contains NUL".into()))?,
            ),
            _ => None,
        };

        // SAFETY: all CString arguments are NUL-terminated and valid for the
        // duration of the call; `dm_client_new` copies the strings into its
        // own struct. The returned handle (or NULL) is checked before use.
        let ptr = unsafe {
            sys::dm_client_new(
                ak.as_ptr(),
                sk.as_ptr(),
                region.as_ptr(),
                endpoint.as_ref().map_or(std::ptr::null(), |c| c.as_ptr()),
            )
        };
        if ptr.is_null() {
            return Err(DmError::Ffi {
                code: sys::DM_E_ALLOC,
                message: "dm_client_new returned NULL".into(),
            });
        }

        let raw = RawClient { ptr };
        // SAFETY: `raw.ptr` is a valid client handle; the setters only write
        // scalar fields on it.
        unsafe {
            sys::dm_client_set_timeout_ms(raw.ptr, config.timeout.as_millis() as _);
            sys::dm_client_set_use_tls(raw.ptr, config.use_tls.into());
        }
        Ok(Self {
            inner: Arc::new(Mutex::new(raw)),
        })
    }

    /// Sends mail via the `SingleSendMail` action.
    pub fn single_send_mail(&self, req: &SingleSendMailRequest) -> Result<Receipt, DmError> {
        let params = single_send_params(req)?;
        self.call_action(Action::SingleSendMail, params.as_slice())
    }

    /// Sends mail via the `BatchSendMail` action.
    pub fn batch_send_mail(&self, req: &BatchSendMailRequest) -> Result<Receipt, DmError> {
        let params = batch_send_params(req)?;
        self.call_action(Action::BatchSendMail, params.as_slice())
    }

    /// Tokio-based asynchronous variant of [`DmClient::single_send_mail`].
    #[cfg(feature = "async")]
    pub async fn single_send_mail_async(
        &self,
        req: &SingleSendMailRequest,
    ) -> Result<Receipt, DmError> {
        let this = self.clone();
        let req = req.clone();
        tokio::task::spawn_blocking(move || this.single_send_mail(&req))
            .await
            .map_err(|e| DmError::TaskJoin(e.to_string()))?
    }

    /// Tokio-based asynchronous variant of [`DmClient::batch_send_mail`].
    #[cfg(feature = "async")]
    pub async fn batch_send_mail_async(
        &self,
        req: &BatchSendMailRequest,
    ) -> Result<Receipt, DmError> {
        let this = self.clone();
        let req = req.clone();
        tokio::task::spawn_blocking(move || this.batch_send_mail(&req))
            .await
            .map_err(|e| DmError::TaskJoin(e.to_string()))?
    }

    fn call_action(&self, action: Action, params: &[sys::dm_param]) -> Result<Receipt, DmError> {
        let guard = self
            .inner
            .lock()
            .map_err(|e| DmError::Poisoned(e.to_string()))?;

        let mut body: *mut std::os::raw::c_char = std::ptr::null_mut();
        let mut body_len: usize = 0;

        // SAFETY: `guard.ptr` is a valid client handle; `params` is a valid
        // array of C-string pairs whose owners stay alive until the call
        // returns; the out-pointers are valid for the duration of the call.
        // The C shim does not unwind.
        let rc = unsafe {
            (match action {
                Action::SingleSendMail => sys::dm_single_send_mail,
                Action::BatchSendMail => sys::dm_batch_send_mail,
            })(
                guard.ptr,
                params.as_ptr(),
                params.len(),
                &mut body,
                &mut body_len,
            )
        };

        // Wrap the returned buffer so it is always released via dm_free_buffer.
        let raw_body = RawBody {
            ptr: body,
            len: body_len,
        };

        if rc != sys::DM_OK {
            let err = if rc == sys::DM_E_HTTP {
                let json = raw_body.as_json()?;
                DmError::Api {
                    http_status: self.last_http_status(&guard)?,
                    code: json.string_field("Code"),
                    message: json.string_field("Message").unwrap_or_default(),
                    request_id: json.string_field("RequestId"),
                }
            } else {
                DmError::Ffi {
                    code: rc,
                    message: self.last_error(&guard)?,
                }
            };
            tracing::debug!(?action, ?err, "directmail call failed");
            return Err(err);
        }

        let json = raw_body.as_json()?;
        Ok(Receipt {
            request_id: json
                .string_field("RequestId")
                .ok_or_else(|| DmError::ResponseParse("missing RequestId".into()))?,
            env_id: json
                .string_field("EnvId")
                .or_else(|| json.string_field("UniqueEnvId"))
                .ok_or_else(|| DmError::ResponseParse("missing EnvId".into()))?,
        })
    }

    fn last_error(&self, guard: &RawClient) -> Result<String, DmError> {
        // SAFETY: the pointer returned by dm_last_error points into the
        // client's internal buffer, copied to a Rust String before use.
        let msg = unsafe {
            CStr::from_ptr(sys::dm_last_error(guard.ptr))
                .to_string_lossy()
                .into_owned()
        };
        Ok(msg)
    }

    fn last_http_status(&self, guard: &RawClient) -> Result<i64, DmError> {
        // SAFETY: read-only accessor on a valid client handle.
        Ok(unsafe { sys::dm_last_http_status(guard.ptr) })
    }
}

#[derive(Copy, Clone, Debug)]
enum Action {
    SingleSendMail,
    BatchSendMail,
}

/// Owns the `char*` body returned by the shim; frees it on drop.
struct RawBody {
    ptr: *mut std::os::raw::c_char,
    len: usize,
}

impl RawBody {
    fn as_bytes(&self) -> &[u8] {
        if self.ptr.is_null() || self.len == 0 {
            &[]
        } else {
            // SAFETY: the shim returns a malloc'd buffer of exactly `len`
            // bytes; we only read from it before freeing in Drop.
            unsafe { std::slice::from_raw_parts(self.ptr.cast::<u8>(), self.len) }
        }
    }

    fn as_json(&self) -> Result<serde_json::Value, DmError> {
        let text = std::str::from_utf8(self.as_bytes())
            .map_err(|_| DmError::ResponseParse("response is not valid UTF-8".into()))?;
        serde_json::from_str(text).map_err(|e| DmError::ResponseParse(e.to_string()))
    }
}

impl Drop for RawBody {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: `ptr` came from the shim's body_out and is freed exactly
            // once with the matching deallocator.
            unsafe { sys::dm_free_buffer(self.ptr) };
        }
    }
}

/// Builds a `sys::dm_param` slice while keeping the backing CStrings alive
/// for as long as the slice is used.
struct Params {
    pairs: Vec<(CString, CString)>,
    params: Vec<sys::dm_param>,
}

impl Params {
    fn new() -> Self {
        Self {
            pairs: Vec::new(),
            params: Vec::new(),
        }
    }

    fn push(&mut self, key: &str, value: &str) -> Result<(), DmError> {
        let ck =
            CString::new(key).map_err(|_| DmError::InvalidRequest("param key has NUL".into()))?;
        let cv = CString::new(value.to_owned())
            .map_err(|_| DmError::InvalidRequest("param value contains NUL".into()))?;
        self.pairs.push((ck, cv));
        Ok(())
    }

    fn as_slice(&self) -> &[sys::dm_param] {
        &self.params
    }
}

impl Drop for Params {
    fn drop(&mut self) {
        // Clear params before the CStrings they point into are dropped.
        self.params.clear();
    }
}

fn single_send_params(req: &SingleSendMailRequest) -> Result<Params, DmError> {
    let mut p = Params::new();
    p.push("AccountName", &req.account_name)?;
    p.push("AddressType", &req.address_type.to_string())?;
    p.push(
        "ReplyToAddr",
        if req.reply_to_addr { "true" } else { "false" },
    )?;
    p.push(
        "ToAddress",
        &req.to_address.iter().cloned().collect::<Vec<_>>().join(","),
    )?;
    p.push("Subject", &req.subject)?;
    if req.text_body.is_none() && req.html_body.is_none() {
        return Err(DmError::InvalidRequest(
            "SingleSendMail requires a text_body and/or html_body".into(),
        ));
    }
    if let Some(t) = &req.text_body {
        p.push("TextBody", t)?;
    }
    if let Some(h) = &req.html_body {
        p.push("HtmlBody", h)?;
    }
    if let Some(a) = &req.from_alias {
        p.push("FromAlias", a)?;
    }
    p.push("ClickTrace", if req.click_trace { "1" } else { "0" })?;

    // Freeze the borrowed view now that all pairs are inserted.
    p.params = p
        .pairs
        .iter()
        .map(|(k, v)| sys::dm_param {
            key: k.as_ptr(),
            value: v.as_ptr(),
        })
        .collect();
    Ok(p)
}

fn batch_send_params(req: &BatchSendMailRequest) -> Result<Params, DmError> {
    let mut p = Params::new();
    p.push("AccountName", &req.account_name)?;
    p.push("ReceiversName", &req.receivers_name)?;
    p.push("TemplateName", &req.template_name)?;
    if let Some(a) = &req.from_alias {
        p.push("FromAlias", a)?;
    }
    p.push("AddressType", &req.address_type.to_string())?;
    p.push(
        "ReplyToAddr",
        if req.reply_to_addr { "true" } else { "false" },
    )?;
    p.push("ClickTrace", if req.click_trace { "1" } else { "0" })?;

    p.params = p
        .pairs
        .iter()
        .map(|(k, v)| sys::dm_param {
            key: k.as_ptr(),
            value: v.as_ptr(),
        })
        .collect();
    Ok(p)
}

/// Helper used by tests and the docs: extracts a string field from a JSON
/// response object.
trait JsonExt {
    fn string_field(&self, key: &str) -> Option<String>;
}

impl JsonExt for serde_json::Value {
    fn string_field(&self, key: &str) -> Option<String> {
        self.get(key).and_then(|v| v.as_str()).map(str::to_owned)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_missing_body() {
        let req = SingleSendMailRequest {
            account_name: "noreply@mail.example.com".into(),
            to_address: vec!["a@b.com".into()],
            subject: "x".into(),
            ..Default::default()
        };
        assert!(matches!(
            single_send_params(&req),
            Err(DmError::InvalidRequest(_))
        ));
    }

    #[test]
    fn params_stay_alive() {
        let req = SingleSendMailRequest {
            account_name: "noreply@mail.example.com".into(),
            to_address: vec!["a@b.com".into()],
            subject: "hello".into(),
            text_body: Some("body".into()),
            ..Default::default()
        };
        let params = single_send_params(&req).expect("params");
        let slice = params.as_slice();
        assert_eq!(slice.len(), 7);
        // SAFETY: test verifies the pointers handed to FFI stay valid while
        // `params` is alive.
        unsafe {
            for p in slice {
                let k = CStr::from_ptr(p.key).to_string_lossy();
                assert!(!k.is_empty());
            }
        }
    }
}
