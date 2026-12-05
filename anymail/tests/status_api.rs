//! Router-level integration tests for `/status/*` and `/_ops/*`.
//!
//! These build the real axum routers over an in-memory SQLite database and
//! call them through `tower::ServiceExt`, so extraction, headers, status
//! codes and JSON bodies are exercised end to end without opening a socket.

use std::sync::Arc;
use std::time::Duration;

use anymail::http::{ops_router, status_router, HttpState, SendProbe, WorkerObservation};
use anymail::metrics::Metrics;
use anymail_core::queue::{OutboundQueue, QueueCounters};
use anymail_core::{AnyMailConfig, Mail};
use anymail_store::Database;
use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::Router;
use serde_json::Value;
use tower::ServiceExt;

struct FakeWorker {
    counters: QueueCounters,
    alive: bool,
}

impl WorkerObservation for FakeWorker {
    fn counters(&self) -> &QueueCounters {
        &self.counters
    }

    fn alive(&self) -> bool {
        self.alive
    }
}

/// Builds a config valid for whichever backend this test binary was compiled
/// with.
fn base_config(extra: &str) -> AnyMailConfig {
    let directmail = cfg!(feature = "backend-directmail");
    let backend = if directmail { "directmail" } else { "direct" };
    let relay = if directmail {
        "[send.directmail]\ntoken = \"test-token\"\n"
    } else {
        ""
    };
    let toml = format!(
        "[send]\nbackend = \"{backend}\"\n[smtp]\nlocal_domains = [\"example.com\"]\n{relay}\n{extra}"
    );
    AnyMailConfig::from_toml_str(&toml).expect("valid test config")
}

struct Harness {
    state: Arc<HttpState>,
    db: Arc<Database>,
}

fn harness(config: AnyMailConfig, alive: bool) -> Harness {
    let db = Arc::new(Database::open_in_memory().expect("in-memory db"));
    let state = HttpState::new(
        Arc::clone(&db),
        Arc::new(FakeWorker {
            counters: QueueCounters::default(),
            alive,
        }),
        Metrics::new().expect("metrics"),
        Arc::new(config),
        SendProbe::InProcess,
    );
    Harness { state, db }
}

async fn get_json(router: Router, uri: &str) -> (StatusCode, Value) {
    let response = router
        .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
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

async fn get_text(router: Router, uri: &str) -> (StatusCode, String) {
    let response = router
        .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

async fn request(
    router: Router,
    method: &str,
    uri: &str,
    body: Option<&str>,
    bearer: Option<&str>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if body.is_some() {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
    }
    if let Some(token) = bearer {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let body = body
        .map(|body| Body::from(body.to_owned()))
        .unwrap_or_else(Body::empty);
    let response = router.oneshot(builder.body(body).unwrap()).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn live_and_healthz_are_ok() {
    let h = harness(base_config(""), true);
    for uri in ["/status/live", "/healthz"] {
        let (status, body) = get_json(status_router(Arc::clone(&h.state)), uri).await;
        assert_eq!(status, StatusCode::OK, "{uri}");
        assert_eq!(body["status"], "ok");
    }
}

#[tokio::test]
async fn summary_reports_every_component() {
    let h = harness(base_config(""), true);
    let (status, body) = get_json(status_router(Arc::clone(&h.state)), "/status/summary").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["service"], "anymail");
    assert_eq!(body["version"], env!("CARGO_PKG_VERSION"));
    assert!(body["uptime_sec"].is_u64());

    let components = &body["components"];
    assert_eq!(components["db"]["ok"], true);
    assert_eq!(components["queue"]["depth"], 0);
    assert_eq!(components["queue"]["dead"], 0);
    assert!(components["queue"]["oldest_age_sec"].is_null());
    assert_eq!(components["smtp"]["ok"], true);
    assert!(components["smtp"]["listening"].is_array());
    assert_eq!(components["pop3"]["enabled"], false);
    assert_eq!(components["send"]["sidecar_reachable"], true);
    assert!(components["send"]["backend"].is_string());

    assert_eq!(body["dns"]["mx"], "unknown");
    assert_eq!(body["dns"]["dkim"], "unknown");
    assert_eq!(body["tls"]["mta_sts"], false);
    assert!(body["tls"]["cert_expiry_days"].is_null());
}

#[tokio::test]
async fn summary_is_rate_limited_per_ip() {
    let h = harness(base_config("[api]\nstatus_rate_limit_per_min = 2\n"), true);

    let first = status_router(Arc::clone(&h.state))
        .oneshot(
            Request::builder()
                .uri("/status/summary")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::OK);
    assert_eq!(first.headers().get("x-ratelimit-remaining").unwrap(), "1");

    let second = get_json(status_router(Arc::clone(&h.state)), "/status/summary").await;
    assert_eq!(second.0, StatusCode::OK);

    let third = status_router(Arc::clone(&h.state))
        .oneshot(
            Request::builder()
                .uri("/status/summary")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(third.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(third.headers().contains_key(header::RETRY_AFTER));
    let bytes = axum::body::to_bytes(third.into_body(), usize::MAX)
        .await
        .unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["error"]["code"], "RATE_LIMITED");
    assert_eq!(body["error"]["retryable"], true);
}

#[tokio::test]
async fn readiness_follows_worker_liveness() {
    let down = harness(base_config(""), false);
    let (status, body) = get_json(status_router(Arc::clone(&down.state)), "/status/ready").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["checks"]["queue_worker"], false);

    let up = harness(base_config(""), true);
    let (status, body) = get_json(status_router(Arc::clone(&up.state)), "/status/ready").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "ready");
}

#[tokio::test]
async fn startup_succeeds_for_the_compiled_backend() {
    let h = harness(base_config(""), true);
    let (status, body) = get_json(status_router(Arc::clone(&h.state)), "/status/startup").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["checks"]["db"], true);
    assert_eq!(body["checks"]["dkim"], true);
}

#[tokio::test]
async fn ops_config_masks_secrets_and_requires_the_token() {
    let h = harness(base_config("[api]\nadmin_token = \"s3cret\"\n"), true);
    let router = ops_router(Arc::clone(&h.state));

    let (status, _) = request(router.clone(), "GET", "/_ops/config", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, _) = request(router.clone(), "GET", "/_ops/config", None, Some("wrong")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let response = router
        .oneshot(
            Request::builder()
                .uri("/_ops/config")
                .header(header::AUTHORIZATION, "Bearer s3cret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let raw = String::from_utf8(bytes.to_vec()).unwrap();
    assert!(!raw.contains("s3cret"), "admin token leaked: {raw}");
    let body: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(body["api"]["admin_token"], "***");
}

#[tokio::test]
async fn ops_metrics_work_for_loopback_without_a_token() {
    let h = harness(base_config(""), true);
    let (status, body) = get_text(ops_router(Arc::clone(&h.state)), "/_ops/metrics").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("anymail_queue_pending"), "{body}");
}

#[tokio::test]
async fn ops_can_retry_and_purge_dead_queue_rows() {
    let h = harness(base_config(""), true);
    let mail = Mail {
        from: "you@example.com".into(),
        from_alias: None,
        to: vec!["them@remote.org".into()],
        subject: "hello".into(),
        text: Some("body".into()),
        html: None,
    };
    for _ in 0..2 {
        let id = h.db.enqueue(mail.clone()).await.unwrap();
        h.db.claim_due(10, Duration::from_secs(60)).await.unwrap();
        h.db.mark_dead(id, "permanent").await.unwrap();
    }
    assert_eq!(h.db.stats().await.unwrap().dead, 2);

    let router = ops_router(Arc::clone(&h.state));
    let (status, body) = request(
        router.clone(),
        "POST",
        "/_ops/queue/retry",
        Some(r#"{"limit":1}"#),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["retried"], 1);
    assert_eq!(h.db.stats().await.unwrap().dead, 1);

    let (status, body) = request(router, "POST", "/_ops/queue/purge", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["purged"], 1);
    assert_eq!(h.db.stats().await.unwrap().dead, 0);
}

#[tokio::test]
async fn remote_ops_without_a_token_is_forbidden() {
    let h = harness(base_config(""), true);
    // Simulate a non-loopback peer through X-Forwarded-For; the extractor only
    // trusts it when the direct peer is loopback, which it is in tests.
    let response = ops_router(Arc::clone(&h.state))
        .oneshot(
            Request::builder()
                .uri("/_ops/metrics")
                .header("x-forwarded-for", "203.0.113.9")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}
