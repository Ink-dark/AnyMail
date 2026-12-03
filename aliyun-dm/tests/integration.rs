//! Integration tests for `aliyun-dm`.
//!
//! These exercise the vendored C shim end-to-end against a local mock HTTP
//! server (TLS disabled) and validate the RPC signature algorithm against an
//! independent Rust implementation.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::Duration;

use aliyun_dm::{DmClient, DmConfig, DmError, SingleSendMailRequest};

fn mock_config(endpoint: String) -> DmConfig {
    DmConfig {
        access_key_id: "test-ak".into(),
        access_key_secret: "test-sk".into(),
        region: "cn-test".into(),
        endpoint: Some(endpoint),
        timeout: Duration::from_secs(5),
        use_tls: false,
    }
}

fn basic_request() -> SingleSendMailRequest {
    SingleSendMailRequest {
        account_name: "noreply@mail.example.com".into(),
        from_alias: Some("AnyMail".into()),
        address_type: 1,
        reply_to_addr: false,
        to_address: vec!["dest@example.org".into()],
        subject: "hello".into(),
        text_body: Some("plain".into()),
        html_body: None,
        click_trace: false,
    }
}

/// Serve exactly one HTTP request and reply with a canned response.
fn spawn_one_shot_server(status: u16, body: &'static str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().expect("accept");
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        // Read until end of request headers.
        loop {
            let n = sock.read(&mut tmp).expect("read");
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let request = String::from_utf8_lossy(&buf);
        // Hand the first line to assertions via stderr for debugging.
        eprintln!(
            "mock-server received: {}",
            request.lines().next().unwrap_or("")
        );

        let reason = if status == 200 { "OK" } else { "Bad Request" };
        let response = format!(
            "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            status,
            reason,
            body.len(),
            body
        );
        sock.write_all(response.as_bytes()).expect("write");
        sock.flush().expect("flush");
    });
    format!("127.0.0.1:{port}")
}

#[test]
#[cfg_attr(miri, ignore)] // FFI cannot run under miri
fn single_send_mail_success() {
    let endpoint = spawn_one_shot_server(200, r#"{"RequestId":"req-123","EnvId":"env-456"}"#);
    let client = DmClient::new(mock_config(endpoint)).expect("client");
    let receipt = client.single_send_mail(&basic_request()).expect("send");
    assert_eq!(receipt.request_id, "req-123");
    assert_eq!(receipt.env_id, "env-456");
}

#[test]
#[cfg_attr(miri, ignore)]
fn api_error_is_parsed() {
    let endpoint = spawn_one_shot_server(
        400,
        r#"{"RequestId":"r1","Code":"InvalidMailAddress","Message":"bad address"}"#,
    );
    let client = DmClient::new(mock_config(endpoint)).expect("client");
    let err = client
        .single_send_mail(&basic_request())
        .expect_err("must fail");
    match &err {
        DmError::Api {
            http_status,
            code,
            message,
            request_id,
        } => {
            assert_eq!(*http_status, 400);
            assert_eq!(code.as_deref(), Some("InvalidMailAddress"));
            assert_eq!(message, "bad address");
            assert_eq!(request_id.as_deref(), Some("r1"));
        }
        other => panic!("unexpected error: {other:?}"),
    }
    assert!(!err.is_retryable());
}

#[test]
#[cfg_attr(miri, ignore)]
fn connection_refused_is_retryable() {
    // Nothing listens on this port.
    let client = DmClient::new(mock_config("127.0.0.1:1".into())).expect("client");
    let err = client
        .single_send_mail(&basic_request())
        .expect_err("must fail");
    assert!(err.is_retryable(), "expected retryable, got {err:?}");
}

#[test]
#[cfg_attr(miri, ignore)]
fn signature_matches_reference_implementation() {
    // The canonical-query/signature algorithm is computed in C by the shim;
    // verify it against an independent Rust implementation with fixed
    // nonce/timestamp.
    use aliyun_dm_sys as sys;
    use base64::Engine as _;
    use hmac::{Hmac, Mac};
    use sha1::Sha1;
    use std::ffi::{CStr, CString};

    let ak = "test-ak";
    let sk = "test-sk";
    let region = "cn-test";
    let nonce = "12345678-1234-1234-1234-123456789abc";
    let timestamp = "2026-11-30T00:00:00Z";

    let _client_cfg = mock_config("127.0.0.1:1".into());
    let c_ak = CString::new(ak).unwrap();
    let c_sk = CString::new(sk).unwrap();
    let c_region = CString::new(region).unwrap();
    // SAFETY: strings are valid CStrings; the handle is freed via the RAII
    // wrapper below (we must free manually here).
    let handle = unsafe {
        sys::dm_client_new(
            c_ak.as_ptr(),
            c_sk.as_ptr(),
            c_region.as_ptr(),
            std::ptr::null(),
        )
    };
    assert!(!handle.is_null());
    let c_nonce = CString::new(nonce).unwrap();
    let c_ts = CString::new(timestamp).unwrap();
    unsafe {
        sys::dm_client_set_fixed_nonce(handle, c_nonce.as_ptr(), c_ts.as_ptr());
    }

    let action = CString::new("SingleSendMail").unwrap();
    let k1 = CString::new("AccountName").unwrap();
    let v1 = CString::new("noreply@mail.example.com").unwrap();
    let k2 = CString::new("ToAddress").unwrap();
    let v2 = CString::new("dest@example.org").unwrap();
    let params = [
        sys::dm_param {
            key: k1.as_ptr(),
            value: v1.as_ptr(),
        },
        sys::dm_param {
            key: k2.as_ptr(),
            value: v2.as_ptr(),
        },
    ];
    let mut query = vec![0u8; 65536];
    let mut sig = vec![0u8; 64];
    // SAFETY: buffers are valid and sized per the header contract.
    let rc = unsafe {
        sys::dm_build_rpc_request(
            handle,
            action.as_ptr(),
            params.as_ptr(),
            params.len(),
            query.as_mut_ptr().cast(),
            query.len(),
            sig.as_mut_ptr().cast(),
            sig.len(),
        )
    };
    assert_eq!(rc, sys::DM_OK);
    let got_query = unsafe { CStr::from_ptr(query.as_ptr().cast()) }
        .to_string_lossy()
        .into_owned();
    let got_sig = unsafe { CStr::from_ptr(sig.as_ptr().cast()) }
        .to_string_lossy()
        .into_owned();
    // SAFETY: free the handle we created.
    unsafe { sys::dm_client_free(handle) };

    // Reference implementation.
    let pct = |s: &str| {
        let mut out = String::with_capacity(s.len());
        for b in s.bytes() {
            match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                    out.push(b as char)
                }
                _ => out.push_str(&format!("%{b:02X}")),
            }
        }
        out
    };
    let mut kvs: Vec<(&str, &str)> = vec![
        ("Action", "SingleSendMail"),
        ("AccessKeyId", ak),
        ("Format", "JSON"),
        ("RegionId", region),
        ("SignatureMethod", "HMAC-SHA1"),
        ("SignatureNonce", nonce),
        ("SignatureVersion", "1.0"),
        ("Timestamp", timestamp),
        ("Version", "2017-09-27"),
        ("AccountName", "noreply@mail.example.com"),
        ("ToAddress", "dest@example.org"),
    ];
    kvs.sort_by_key(|(k, _)| *k);
    let canonical = kvs
        .iter()
        .map(|(k, v)| format!("{}={}", pct(k), pct(v)))
        .collect::<Vec<_>>()
        .join("&");
    let sts = format!("GET&%2F&{}", pct(&canonical));

    let mut mac = Hmac::<Sha1>::new_from_slice(format!("{sk}&").as_bytes()).unwrap();
    mac.update(sts.as_bytes());
    let expect_sig = base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes());

    assert_eq!(got_query, canonical, "canonical query mismatch");
    assert_eq!(got_sig, expect_sig, "signature mismatch");
}
