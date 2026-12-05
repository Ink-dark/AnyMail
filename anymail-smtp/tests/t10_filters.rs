//! t10 integration coverage: the scanner clients speak the real wire
//! protocols (clamd INSTREAM and Rspamd checkv2 over HTTP).

use std::time::Duration;

use anymail_smtp::{ClamAvFilter, MessageFilter, RspamdFilter, ScanRequest, Verdict};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[tokio::test]
async fn clamav_instream_detects_malware() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        let mut command = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            socket.read_exact(&mut byte).await.expect("command");
            if byte[0] == 0 {
                break;
            }
            command.push(byte[0]);
        }
        assert_eq!(command, b"zINSTREAM");
        loop {
            let mut length = [0u8; 4];
            socket.read_exact(&mut length).await.expect("length");
            let length = u32::from_be_bytes(length) as usize;
            if length == 0 {
                break;
            }
            let mut chunk = vec![0u8; length];
            socket.read_exact(&mut chunk).await.expect("chunk");
        }
        socket
            .write_all(b"stream: Eicar-Test-Signature FOUND\0")
            .await
            .expect("reply");
    });

    let filter = ClamAvFilter::new(addr.to_string(), false, Duration::from_secs(2));
    let recipients = vec!["alice@example.com".to_string()];
    let request = ScanRequest {
        peer_ip: "192.0.2.10",
        helo: "client.test",
        sender: "bob@remote.test",
        recipients: &recipients,
        data: b"Subject: test\r\n\r\nEICAR\r\n",
    };
    match filter.check(&request).await {
        Verdict::Reject(reason) => assert!(reason.contains("Eicar"), "{reason}"),
        other => panic!("expected reject, got {other:?}"),
    }
    server.await.expect("server task");
}

#[tokio::test]
async fn clamav_ok_verdict_accepts() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        let mut buffer = [0u8; 1024];
        // Drain until the zero-length terminator arrives, then answer OK.
        let mut seen = Vec::new();
        loop {
            let read = socket.read(&mut buffer).await.expect("read");
            if read == 0 {
                break;
            }
            seen.extend_from_slice(&buffer[..read]);
            if seen.ends_with(&[0, 0, 0, 0]) {
                break;
            }
        }
        socket.write_all(b"stream: OK\0").await.expect("reply");
    });

    let filter = ClamAvFilter::new(addr.to_string(), false, Duration::from_secs(2));
    let recipients = vec!["alice@example.com".to_string()];
    let request = ScanRequest {
        peer_ip: "192.0.2.10",
        helo: "client.test",
        sender: "bob@remote.test",
        recipients: &recipients,
        data: b"Subject: clean\r\n\r\nhello\r\n",
    };
    assert_eq!(filter.check(&request).await, Verdict::Accept);
    server.await.expect("server task");
}

#[tokio::test]
async fn rspamd_checkv2_reject_is_honoured() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 1024];
        while !buffer.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = socket.read(&mut chunk).await.expect("read");
            if read == 0 {
                break;
            }
            buffer.extend_from_slice(&chunk[..read]);
        }
        let body = r#"{"action":"reject","score":20.5}"#;
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        socket
            .write_all(response.as_bytes())
            .await
            .expect("response");
    });

    let filter = RspamdFilter::new(
        format!("http://{addr}/checkv2"),
        false,
        Duration::from_secs(2),
    )
    .expect("filter");
    let recipients = vec!["alice@example.com".to_string()];
    let request = ScanRequest {
        peer_ip: "192.0.2.10",
        helo: "client.test",
        sender: "bob@remote.test",
        recipients: &recipients,
        data: b"Subject: spam\r\n\r\nbuy now\r\n",
    };
    match filter.check(&request).await {
        Verdict::Reject(reason) => assert!(reason.contains("rspamd"), "{reason}"),
        other => panic!("expected reject, got {other:?}"),
    }
    server.await.expect("server task");
}
