//! Raw FFI bindings to the vendored C shim for Aliyun DirectMail.
//!
//! This is a `-sys` crate in the usual Rust sense: it exposes the bare C API
//! from the vendored shim in [`vendor/`] (see `vendor/include/aliyun_dm.h`).
//! Almost all users should depend on the safe [`aliyun-dm`] wrapper instead.
//!
//! The bindings are **pre-generated and committed** so downstream builds do
//! not require libclang (bindgen output style, hand-verified against the
//! header).
//!
//! # Safety contract
//!
//! * All pointers passed across the FFI boundary must be valid for the
//!   duration of the call; buffers returned by `dm_*_send_mail` are owned by
//!   the caller and must be released with [`dm_free_buffer`].
//! * C strings are NUL-terminated UTF-8.
//! * The [`dm_client`] handle is **not** thread-safe; serialize access
//!   externally (the safe wrapper does this with a mutex).
//!
//! [`aliyun-dm`]: https://crates.io/crates/aliyun-dm
//! [`vendor/`]: https://github.com/Ink-dark/AnyMail/tree/main/aliyun-dm-sys/vendor

#![allow(non_camel_case_types)]
#![allow(clippy::missing_safety_doc)]

use std::os::raw::{c_char, c_int, c_long};

/// Opaque client handle owned by the C shim.
#[repr(C)]
pub struct dm_client {
    _private: [u8; 0],
}

/// A single request parameter (UTF-8 C strings, borrowed for the call).
#[repr(C)]
#[derive(Copy, Clone)]
pub struct dm_param {
    pub key: *const c_char,
    pub value: *const c_char,
}

/// Success code returned by the C API.
pub const DM_OK: c_int = 0;
pub const DM_E_ALLOC: c_int = -1;
pub const DM_E_INVALID: c_int = -2;
pub const DM_E_TLS: c_int = -3;
pub const DM_E_CONNECT: c_int = -4;
pub const DM_E_IO: c_int = -5;
pub const DM_E_TIMEOUT: c_int = -6;
pub const DM_E_HTTP: c_int = -7;

extern "C" {
    pub fn dm_client_new(
        access_key_id: *const c_char,
        access_key_secret: *const c_char,
        region: *const c_char,
        endpoint: *const c_char,
    ) -> *mut dm_client;

    pub fn dm_client_free(client: *mut dm_client);

    pub fn dm_client_set_timeout_ms(client: *mut dm_client, timeout_ms: c_long);

    pub fn dm_client_set_use_tls(client: *mut dm_client, use_tls: c_int);

    pub fn dm_client_set_fixed_nonce(
        client: *mut dm_client,
        nonce: *const c_char,
        timestamp: *const c_char,
    );

    pub fn dm_last_error(client: *const dm_client) -> *const c_char;

    pub fn dm_last_http_status(client: *const dm_client) -> c_long;

    pub fn dm_single_send_mail(
        client: *mut dm_client,
        params: *const dm_param,
        nparams: usize,
        body_out: *mut *mut c_char,
        body_len: *mut usize,
    ) -> c_int;

    pub fn dm_batch_send_mail(
        client: *mut dm_client,
        params: *const dm_param,
        nparams: usize,
        body_out: *mut *mut c_char,
        body_len: *mut usize,
    ) -> c_int;

    pub fn dm_build_rpc_request(
        client: *mut dm_client,
        action: *const c_char,
        params: *const dm_param,
        nparams: usize,
        query_buf: *mut c_char,
        query_cap: usize,
        signature_buf: *mut c_char,
        signature_cap: usize,
    ) -> c_int;

    pub fn dm_free_buffer(buf: *mut c_char);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bindings sanity check: constants and struct layout must match the
    /// vendored C API (kept in lockstep with aliyun_dm.h).
    #[test]
    fn constants_match_header() {
        assert_eq!(DM_OK, 0);
        assert_eq!(DM_E_HTTP, -7);
        assert_eq!(
            std::mem::size_of::<dm_param>(),
            2 * std::mem::size_of::<*const c_char>()
        );
    }
}
