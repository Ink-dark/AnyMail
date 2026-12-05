//! Router-level integration tests for the read-only `/api/v1` surface.

use std::sync::Arc;

use anymail::api::api_router;
use anymail::http::{HttpState, SendProbe, WorkerObservation};
use anymail::metrics::Metrics;
use anymail_core::queue::QueueCounters;
use anymail_core::AnyMailConfig;
use anymail_store::{Database, ReceivedMessage};
use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::Router;
use serde_json::Value;
use tower::ServiceExt;

struct FakeWorker {
    counters: QueueCounters,
}

impl WorkerObservation for FakeWorker {
    fn counters(&self) -> &QueueCounters {
        &self.counters
    }

    fn alive(&self) -> bool {
        true
    }
}

fn config_with_tokens(tokens: &str) -> AnyMailConfig {
    let directmail = cfg!(feature = "backend-directmail");
    let backend = if directmail { "directmail" } else { "direct" };
    let relay = if directmail {
        "[send.directmail]\ntoken = \"t\"\n"
    } else {
        ""
    };
    let toml = format!(
        "[send]\nbackend = \"{backend}\"\n[smtp]\nlocal_domains = [\"example.com\"]\n{relay}\n{tokens}"
    );
    AnyMailConfig::from_toml_str(&toml).expect("valid test config")
}

fn harness(tokens: &str) -> (Arc<HttpState>, Arc<Database>) {
    let db = Arc::new(Database::open_in_memory().expect("in-memory db"));
    let state = HttpState::new(
        Arc::clone(&db),
        Arc::new(FakeWorker {
            counters: QueueCounters::default(),
        }),
        Metrics::new().expect("metrics"),
        Arc::new(config_with_tokens(tokens)),
        SendProbe::InProcess,
    );
    (state, db)
}

async fn get(router: Router, uri: &str, bearer: Option<&str>) -> (StatusCode, Value) {
    let mut builder = Request::builder().uri(uri);
    if let Some(token) = bearer {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let response = router
        .oneshot(builder.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn get_bytes(router: Router, uri: &str, bearer: &str) -> (StatusCode, Vec<u8>) {
    let response = router
        .oneshot(
            Request::builder()
                .uri(uri)
                .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, bytes.to_vec())
}

const ALICE_TOKEN: &str = "[[api.service_tokens]]\ntoken = \"alice-token\"\naccount = \"alice@example.com\"\nscopes = [\"mail:read\"]\n";

fn insert_message(db: &Database, mailbox: &str, path: &str) -> i64 {
    db.insert_message(&ReceivedMessage {
        mailbox: mailbox.into(),
        sender: "sender@remote.org".into(),
        subject: "hello".into(),
        message_id: Some("<abc@remote.org>".into()),
        maildir_path: path.into(),
        size: 42,
        spf: Some("pass".into()),
        dkim: Some("pass".into()),
        dmarc: None,
        attachments: Vec::new(),
        received_at: 1_700_000_000,
    })
    .unwrap()
}

#[tokio::test]
async fn requests_without_a_token_are_rejected() {
    let (state, _) = harness(ALICE_TOKEN);
    let (status, body) = get(api_router(Arc::clone(&state)), "/api/v1/mailboxes", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"]["code"], "UNAUTHENTICATED");
    assert!(body["error"]["trace_id"].is_string());

    let (status, _) = get(
        api_router(Arc::clone(&state)),
        "/api/v1/mailboxes",
        Some("wrong-token"),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn read_scope_lists_and_fetches_messages() {
    let (state, db) = harness(ALICE_TOKEN);
    let dir = tempfile::tempdir().unwrap();
    let raw_path = dir.path().join("message.eml");
    std::fs::write(&raw_path, b"Subject: hello\r\n\r\nbody").unwrap();
    let id = insert_message(&db, "alice@example.com", raw_path.to_str().unwrap());

    let (status, body) = get(
        api_router(Arc::clone(&state)),
        "/api/v1/mailboxes",
        Some("alice-token"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["owner"], "alice@example.com");
    assert_eq!(body["mailboxes"][0]["id"], "alice@example.com");
    assert_eq!(body["mailboxes"][0]["messages"], 1);

    let (status, body) = get(
        api_router(Arc::clone(&state)),
        "/api/v1/messages",
        Some("alice-token"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["messages"][0]["id"], id);
    assert_eq!(body["messages"][0]["subject"], "hello");

    let (status, body) = get(
        api_router(Arc::clone(&state)),
        &format!("/api/v1/messages/{id}"),
        Some("alice-token"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["from"], "sender@remote.org");
    assert_eq!(body["auth"]["spf"], "pass");
    assert!(body.get("maildir_path").is_none(), "path must not leak");

    let (status, bytes) = get_bytes(
        api_router(Arc::clone(&state)),
        &format!("/api/v1/messages/{id}/raw"),
        "alice-token",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bytes, b"Subject: hello\r\n\r\nbody");
}

#[tokio::test]
async fn another_account_is_invisible() {
    let (state, db) = harness(ALICE_TOKEN);
    let dir = tempfile::tempdir().unwrap();
    let raw_path = dir.path().join("bob.eml");
    std::fs::write(&raw_path, b"Subject: secret\r\n\r\nbob only").unwrap();
    let id = insert_message(&db, "bob@example.com", raw_path.to_str().unwrap());

    let (status, _) = get(
        api_router(Arc::clone(&state)),
        &format!("/api/v1/messages/{id}"),
        Some("alice-token"),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, _) = get(
        api_router(Arc::clone(&state)),
        &format!("/api/v1/messages/{id}/raw"),
        Some("alice-token"),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, body) = get(
        api_router(Arc::clone(&state)),
        "/api/v1/messages?mailbox=bob@example.com",
        Some("alice-token"),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"]["code"], "FORBIDDEN");
}

#[tokio::test]
async fn tokens_without_mail_read_are_forbidden() {
    let tokens = "[[api.service_tokens]]\ntoken = \"send-only\"\naccount = \"alice@example.com\"\nscopes = [\"mail:send\"]\n";
    let (state, _) = harness(tokens);
    let (status, body) = get(
        api_router(Arc::clone(&state)),
        "/api/v1/mailboxes",
        Some("send-only"),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"]["retryable"], false);
}
