//! Public `/status/*` and loopback `/_ops/*` HTTP surfaces.
//!
//! Contract: `docs/AnyMail_API契约与状态端点.md` §5–§6.
//!
//! The status endpoints are anonymous and cheap, except `/status/summary`
//! which is rate limited per source IP. The ops endpoints live on a separate
//! listener (default `127.0.0.1:9100`) and require the admin token whenever
//! one is configured; without a token they only accept loopback peers.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anymail_core::config::{AnyMailConfig, SendBackend};
use anymail_core::queue::{OutboundQueue, QueueCounters, QueueWorker};
use anymail_store::Database;
use axum::body::Bytes;
use axum::extract::{FromRequestParts, State};
use axum::http::{header, request::Parts, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use serde_json::{json, Value};

use crate::metrics::Metrics;

/// How long the DNS/TLS probe snapshot is reused before recomputing.
const PROBE_CACHE_TTL: Duration = Duration::from_secs(300);
/// Default number of dead rows requeued by `/_ops/queue/retry`.
const DEFAULT_RETRY_LIMIT: usize = 100;

/// Reads the worker counters and liveness flag behind a trait object so the
/// HTTP layer does not depend on the concrete transport type.
pub trait WorkerObservation: Send + Sync {
    /// Counters shared with the Prometheus endpoint.
    fn counters(&self) -> &QueueCounters;
    /// Whether the delivery worker loop is still running.
    fn alive(&self) -> bool;
}

/// Observes the real [`QueueWorker`] plus the shutdown flag maintained by
/// [`crate::serve`].
pub struct LiveWorker {
    worker: Arc<QueueWorker<Database>>,
    alive: Arc<AtomicBool>,
}

impl LiveWorker {
    pub fn new(worker: Arc<QueueWorker<Database>>, alive: Arc<AtomicBool>) -> Self {
        Self { worker, alive }
    }
}

impl WorkerObservation for LiveWorker {
    fn counters(&self) -> &QueueCounters {
        self.worker.counters()
    }

    fn alive(&self) -> bool {
        self.alive.load(Ordering::Relaxed)
    }
}

/// Outbound backend reachability probe.
#[derive(Debug, Clone)]
pub enum SendProbe {
    /// Direct MX delivery happens in-process: always reachable.
    InProcess,
    /// The DirectMail relay sidecar: probe its TCP endpoint.
    Sidecar {
        host: String,
        port: u16,
        timeout: Duration,
    },
    /// A sidecar URL that could not be parsed; treat it as down.
    Unreachable,
}

impl SendProbe {
    /// Derives the probe from configuration.
    pub fn from_config(config: &AnyMailConfig) -> Self {
        match config.send.backend {
            SendBackend::Direct => SendProbe::InProcess,
            SendBackend::DirectMail => match sidecar_addr(&config.send.directmail.service_url) {
                Some((host, port)) => SendProbe::Sidecar {
                    host,
                    port,
                    timeout: Duration::from_secs(2),
                },
                None => SendProbe::Unreachable,
            },
        }
    }

    /// Whether the backend can currently accept a message.
    pub async fn reachable(&self) -> bool {
        match self {
            SendProbe::InProcess => true,
            SendProbe::Unreachable => false,
            SendProbe::Sidecar {
                host,
                port,
                timeout,
            } => matches!(
                tokio::time::timeout(
                    *timeout,
                    tokio::net::TcpStream::connect((host.as_str(), *port)),
                )
                .await,
                Ok(Ok(_))
            ),
        }
    }
}

/// Shared state for both HTTP listeners.
pub struct HttpState {
    pub db: Arc<Database>,
    pub worker: Arc<dyn WorkerObservation>,
    pub metrics: Arc<Metrics>,
    pub config: Arc<AnyMailConfig>,
    pub send: SendProbe,
    started: Instant,
    cache: Mutex<Option<CachedProbes>>,
    limiter: RateLimiter,
    /// Per-account quota for the business read API (`mail:read` 300/min).
    api_limiter: RateLimiter<String>,
}

struct CachedProbes {
    computed_at: Instant,
    dns: Value,
    tls: Value,
}

impl HttpState {
    /// Builds the shared state. The startup instant is captured here so
    /// `/status/summary` reports process uptime.
    pub fn new(
        db: Arc<Database>,
        worker: Arc<dyn WorkerObservation>,
        metrics: Arc<Metrics>,
        config: Arc<AnyMailConfig>,
        send: SendProbe,
    ) -> Arc<Self> {
        let limiter = RateLimiter::new(config.api.status_rate_limit_per_min);
        Arc::new(Self {
            db,
            worker,
            metrics,
            config,
            send,
            started: Instant::now(),
            cache: Mutex::new(None),
            limiter,
            api_limiter: RateLimiter::new(300),
        })
    }

    /// Counts one read request for a service account.
    pub(crate) fn check_read_quota(&self, account: &str) -> RateCheck {
        self.api_limiter.check(account.to_string())
    }

    /// Returns the cached DNS/TLS snapshot, recomputing it at most every
    /// [`PROBE_CACHE_TTL`] so probes never hammer authoritative DNS.
    fn probes(&self) -> (Value, Value) {
        let mut guard = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        let fresh = guard
            .as_ref()
            .map(|c| c.computed_at.elapsed() < PROBE_CACHE_TTL)
            .unwrap_or(false);
        if !fresh {
            let (dns, tls) = compute_dns_tls(&self.config);
            *guard = Some(CachedProbes {
                computed_at: Instant::now(),
                dns: dns.clone(),
                tls: tls.clone(),
            });
        }
        let cached = guard.as_ref().expect("cache filled above");
        (cached.dns.clone(), cached.tls.clone())
    }
}

/// Best-effort DNS/TLS snapshot.
///
/// Values are intentionally conservative: `unknown` means "not verified",
/// never "broken". A real resolver-backed implementation can replace this
/// without changing the response shape.
fn compute_dns_tls(config: &AnyMailConfig) -> (Value, Value) {
    let dkim_ok = matches!(config.send.backend, SendBackend::Direct)
        && config
            .send
            .direct
            .dkim_key_path
            .as_ref()
            .map(|path| path.exists())
            .unwrap_or(false);
    let dns = json!({
        "mx": "unknown",
        "spf": "unknown",
        "dkim": if dkim_ok { "ok" } else { "unknown" },
        "dmarc": "unknown",
    });
    let tls = json!({
        "cert_expiry_days": null,
        "mta_sts": false,
        "dane": false,
    });
    (dns, tls)
}

/// Source IP of a request, trusting `X-Forwarded-For` only when the direct
/// peer is a loopback reverse proxy.
pub struct ClientIp(pub IpAddr);

impl<S: Send + Sync> FromRequestParts<S> for ClientIp {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let peer = parts
            .extensions
            .get::<axum::extract::ConnectInfo<SocketAddr>>()
            .map(|info| info.0.ip());
        let forwarded = parts
            .headers
            .get("x-forwarded-for")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(',').next())
            .and_then(|value| value.trim().parse::<IpAddr>().ok());
        let ip = match peer {
            Some(ip) if !ip.is_loopback() => ip,
            _ => forwarded
                .or(peer)
                .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        };
        Ok(ClientIp(ip))
    }
}

/// Fixed-window rate limiter keyed by IP (anonymous status) or account
/// (business API).
pub struct RateLimiter<K = IpAddr> {
    limit: u32,
    window: Duration,
    buckets: Mutex<HashMap<K, Bucket>>,
}

struct Bucket {
    window_start: Instant,
    count: u32,
}

/// Outcome of a rate-limit check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateCheck {
    pub allowed: bool,
    pub limit: u32,
    pub remaining: u32,
    pub reset_secs: u64,
}

impl<K: Hash + Eq> RateLimiter<K> {
    pub fn new(limit: u32) -> Self {
        Self {
            limit: limit.max(1),
            window: Duration::from_secs(60),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Counts one request for `key`.
    pub fn check(&self, key: K) -> RateCheck {
        let now = Instant::now();
        let mut buckets = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        // Bound memory if an attacker cycles source addresses.
        if buckets.len() > 4096 {
            buckets.retain(|_, bucket| now.duration_since(bucket.window_start) < self.window);
        }
        let bucket = buckets.entry(key).or_insert(Bucket {
            window_start: now,
            count: 0,
        });
        let elapsed = now.duration_since(bucket.window_start);
        if elapsed >= self.window {
            bucket.window_start = now;
            bucket.count = 0;
        }
        let reset_secs = self
            .window
            .saturating_sub(now.duration_since(bucket.window_start))
            .as_secs()
            .max(1);
        if bucket.count >= self.limit {
            return RateCheck {
                allowed: false,
                limit: self.limit,
                remaining: 0,
                reset_secs,
            };
        }
        bucket.count += 1;
        RateCheck {
            allowed: true,
            limit: self.limit,
            remaining: self.limit.saturating_sub(bucket.count),
            reset_secs,
        }
    }
}

/// Anonymous health/status routes.
pub fn status_router(state: Arc<HttpState>) -> Router {
    Router::new()
        .route("/healthz", get(live))
        .route("/status/live", get(live))
        .route("/status/ready", get(ready))
        .route("/status/startup", get(startup))
        .route("/status/summary", get(summary))
        .with_state(state)
}

/// Loopback-only ops routes.
pub fn ops_router(state: Arc<HttpState>) -> Router {
    Router::new()
        .route("/_ops/metrics", get(ops_metrics))
        .route("/_ops/config", get(ops_config))
        .route("/_ops/queue/retry", post(ops_queue_retry))
        .route("/_ops/queue/purge", post(ops_queue_purge))
        .with_state(state)
}

/// Serializes a JSON body without pulling in axum's `json` feature (which is
/// unavailable in air-gapped builds).
pub(crate) fn json_response(status: StatusCode, value: &Value) -> Response {
    match serde_json::to_vec(value) {
        Ok(bytes) => (status, [(header::CONTENT_TYPE, "application/json")], bytes).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("encoding json failed: {err}"),
        )
            .into_response(),
    }
}

async fn live() -> Response {
    json_response(StatusCode::OK, &json!({ "status": "ok" }))
}

async fn ready(State(state): State<Arc<HttpState>>) -> Response {
    let db_ok = state.db.stats().await.is_ok();
    let worker_ok = state.worker.alive();
    let send_ok = state.send.reachable().await;
    let ready = db_ok && worker_ok && send_ok;
    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    let mut response = json_response(
        status,
        &json!({
            "status": if ready { "ready" } else { "not_ready" },
            "checks": {
                "db": db_ok,
                "queue_worker": worker_ok,
                "send_backend": send_ok,
            },
        }),
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn startup(State(state): State<Arc<HttpState>>) -> Response {
    let db_ok = state.db.stats().await.is_ok();
    let dkim_ok = match state.config.send.backend {
        SendBackend::Direct => state
            .config
            .send
            .direct
            .dkim_key_path
            .as_ref()
            .map(|path| path.exists())
            .unwrap_or(true),
        SendBackend::DirectMail => true,
    };
    let ok = db_ok && dkim_ok;
    let status = if ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    json_response(
        status,
        &json!({
            "status": if ok { "ready" } else { "starting" },
            "checks": { "db": db_ok, "dkim": dkim_ok },
        }),
    )
}

async fn summary(State(state): State<Arc<HttpState>>, ip: ClientIp) -> Response {
    let check = state.limiter.check(ip.0);
    if !check.allowed {
        return rate_limited(check.reset_secs);
    }

    let db_start = Instant::now();
    let stats = state.db.stats().await;
    let db_latency_ms = db_start.elapsed().as_millis() as u64;
    let db_ok = stats.is_ok();
    let queue = stats.unwrap_or_default();
    let oldest_age = state.db.oldest_pending_age_secs().await.ok().flatten();
    let sidecar_reachable = state.send.reachable().await;
    let (dns, tls) = state.probes();

    let mut smtp_ports = vec![port_of(&state.config.server.listen)];
    smtp_ports.push(port_of(&state.config.submission.listen));
    let mut imap_ports = vec![port_of(&state.config.imap.listen)];
    if let Some(imaps) = &state.config.imap.imaps_listen {
        imap_ports.push(port_of(imaps));
    }

    let body = json!({
        "service": "anymail",
        "version": env!("CARGO_PKG_VERSION"),
        "sha": option_env!("ANYMAIL_GIT_SHA").unwrap_or("dev"),
        "uptime_sec": state.started.elapsed().as_secs(),
        "components": {
            "db": { "ok": db_ok, "latency_ms": db_latency_ms },
            "queue": {
                "ok": db_ok,
                "depth": queue.pending,
                "dead": queue.dead,
                "oldest_age_sec": oldest_age,
            },
            "smtp": { "ok": true, "listening": smtp_ports, "sessions": 0 },
            "imap": { "ok": true, "listening": imap_ports, "sessions": 0 },
            "pop3": { "ok": true, "listening": [], "enabled": false, "sessions": 0 },
            "send": {
                "ok": sidecar_reachable,
                "backend": backend_label(state.config.send.backend),
                "sidecar_reachable": sidecar_reachable,
                "require_tls": state.config.send.direct.require_tls,
            },
        },
        "dns": dns,
        "tls": tls,
    });

    let mut response = json_response(StatusCode::OK, &body);
    apply_limit_headers(&mut response, check);
    response
}

fn backend_label(backend: SendBackend) -> &'static str {
    match backend {
        SendBackend::Direct => "direct",
        SendBackend::DirectMail => "directmail-py",
    }
}

fn port_of(listen: &str) -> String {
    listen
        .rsplit_once(':')
        .map(|(_, port)| port.to_string())
        .unwrap_or_else(|| listen.to_string())
}

fn rate_limited(retry_after_secs: u64) -> Response {
    let mut response = json_response(
        StatusCode::TOO_MANY_REQUESTS,
        &json!({
            "error": {
                "code": "RATE_LIMITED",
                "message": "status summary rate limit exceeded",
                "retryable": true,
                "retry_after_ms": retry_after_secs.saturating_mul(1000),
            }
        }),
    );
    if let Ok(value) = HeaderValue::from_str(&retry_after_secs.to_string()) {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}

pub(crate) fn apply_limit_headers(response: &mut Response, check: RateCheck) {
    let header_value = |value: u32| {
        HeaderValue::from_str(&value.to_string()).unwrap_or_else(|_| HeaderValue::from_static("0"))
    };
    response.headers_mut().insert(
        HeaderName::from_static("x-ratelimit-limit"),
        header_value(check.limit),
    );
    response.headers_mut().insert(
        HeaderName::from_static("x-ratelimit-remaining"),
        header_value(check.remaining),
    );
    response.headers_mut().insert(
        HeaderName::from_static("x-ratelimit-reset"),
        header_value(check.reset_secs as u32),
    );
}

// ---------------------------------------------------------------------------
// Ops endpoints
// ---------------------------------------------------------------------------

async fn ops_metrics(
    State(state): State<Arc<HttpState>>,
    ip: ClientIp,
    headers: HeaderMap,
) -> Response {
    if let Some(denied) = authorize(&state, &headers, ip.0) {
        return denied;
    }
    if let Ok(stats) = state.db.stats().await {
        state.metrics.refresh(stats, state.worker.counters());
    }
    match state.metrics.encode() {
        Ok(body) => (
            [(
                header::CONTENT_TYPE,
                "text/plain; version=0.0.4; charset=utf-8",
            )],
            body,
        )
            .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("encoding metrics failed: {err}"),
        )
            .into_response(),
    }
}

async fn ops_config(
    State(state): State<Arc<HttpState>>,
    ip: ClientIp,
    headers: HeaderMap,
) -> Response {
    if let Some(denied) = authorize(&state, &headers, ip.0) {
        return denied;
    }
    json_response(StatusCode::OK, &redacted_config(&state.config))
}

async fn ops_queue_retry(
    State(state): State<Arc<HttpState>>,
    ip: ClientIp,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(denied) = authorize(&state, &headers, ip.0) {
        return denied;
    }
    let limit = serde_json::from_slice::<Value>(&body)
        .ok()
        .and_then(|value| value.get("limit").and_then(Value::as_u64))
        .map(|value| value as usize)
        .unwrap_or(DEFAULT_RETRY_LIMIT)
        .clamp(1, 10_000);
    match state.db.retry_dead(limit).await {
        Ok(retried) => {
            tracing::info!(action = "queue.retry", retried, limit, "ops action");
            json_response(StatusCode::OK, &json!({ "retried": retried }))
        }
        Err(err) => internal_error(err),
    }
}

async fn ops_queue_purge(
    State(state): State<Arc<HttpState>>,
    ip: ClientIp,
    headers: HeaderMap,
) -> Response {
    if let Some(denied) = authorize(&state, &headers, ip.0) {
        return denied;
    }
    match state.db.purge_dead().await {
        Ok(purged) => {
            tracing::info!(action = "queue.purge", purged, "ops action");
            json_response(StatusCode::OK, &json!({ "purged": purged }))
        }
        Err(err) => internal_error(err),
    }
}

fn internal_error(err: anymail_store::StoreError) -> Response {
    tracing::error!(error = %err, "ops action failed");
    json_response(
        StatusCode::INTERNAL_SERVER_ERROR,
        &json!({
            "error": { "code": "INTERNAL", "message": err.to_string(), "retryable": true }
        }),
    )
}

/// Authorizes an `/_ops` request. Returns `Some(response)` to reject.
fn authorize(state: &HttpState, headers: &HeaderMap, ip: IpAddr) -> Option<Response> {
    if let Some(expected) = state.config.api.admin_token.as_deref() {
        let provided = headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "))
            .map(str::trim)
            .unwrap_or_default();
        if constant_time_eq(provided.as_bytes(), expected.as_bytes()) {
            return None;
        }
        return Some(unauthorized());
    }
    // No token configured: the listener is loopback-only, but deny remote
    // peers anyway in case it is rebound by mistake.
    if ip.is_loopback() {
        None
    } else {
        Some(json_response(
            StatusCode::FORBIDDEN,
            &json!({
                "error": {
                    "code": "FORBIDDEN",
                    "message": "configure [api].admin_token to access /_ops remotely",
                    "retryable": false,
                }
            }),
        ))
    }
}

fn unauthorized() -> Response {
    let mut response = json_response(
        StatusCode::UNAUTHORIZED,
        &json!({
            "error": { "code": "UNAUTHENTICATED", "message": "admin token required", "retryable": false }
        }),
    );
    response
        .headers_mut()
        .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    response
}

/// Compares two byte strings without early-returning on the first mismatch.
pub(crate) fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    let mut diff = u8::from(left.len() != right.len());
    let len = left.len().max(right.len());
    for index in 0..len {
        let a = left.get(index).copied().unwrap_or(0);
        let b = right.get(index).copied().unwrap_or(0);
        diff |= a ^ b;
    }
    diff == 0
}

/// Deep-copies the config as JSON with every secret masked.
fn redacted_config(config: &AnyMailConfig) -> Value {
    let mut value = serde_json::to_value(config).unwrap_or_else(|_| json!({}));
    mask_secrets(&mut value);
    value
}

fn mask_secrets(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (key, child) in map.iter_mut() {
                let key = key.to_ascii_lowercase();
                let secret = key.contains("token")
                    || key.contains("password")
                    || key.contains("secret")
                    || key.contains("dkim_key_path")
                    || key.contains("private_key");
                if secret && !child.is_null() {
                    *child = json!("***");
                } else {
                    mask_secrets(child);
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(mask_secrets),
        _ => {}
    }
}

/// Splits an `http(s)://host:port/path` URL into a TCP target.
fn sidecar_addr(url: &str) -> Option<(String, u16)> {
    let (scheme, rest) = url.split_once("://")?;
    let default_port = match scheme {
        "http" => 80,
        "https" => 443,
        _ => return None,
    };
    let authority = rest.split('/').next()?;
    if authority.is_empty() {
        return None;
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() && !port.is_empty() => {
            Some((host.to_string(), port.parse().ok()?))
        }
        Some(_) => None,
        None => Some((authority.to_string(), default_port)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn constant_time_comparison_matches_equality() {
        assert!(constant_time_eq(b"secret", b"secret"));
        assert!(!constant_time_eq(b"secret", b"secreT"));
        assert!(!constant_time_eq(b"secret", b"secret-longer"));
        assert!(constant_time_eq(b"", b""));
    }

    #[test]
    fn rate_limiter_stops_after_the_limit() {
        let limiter = RateLimiter::new(2);
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        assert!(limiter.check(ip).allowed);
        assert!(limiter.check(ip).allowed);
        let blocked = limiter.check(ip);
        assert!(!blocked.allowed);
        assert_eq!(blocked.remaining, 0);
        assert!(blocked.reset_secs >= 1);
    }

    #[test]
    fn rate_limiter_is_per_ip() {
        let limiter = RateLimiter::new(1);
        assert!(
            limiter
                .check(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))
                .allowed
        );
        assert!(
            !limiter
                .check(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))
                .allowed
        );
        assert!(
            limiter
                .check(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)))
                .allowed
        );
    }

    #[test]
    fn sidecar_url_parsing() {
        assert_eq!(
            sidecar_addr("http://127.0.0.1:8081/v1/send"),
            Some(("127.0.0.1".into(), 8081))
        );
        assert_eq!(
            sidecar_addr("https://relay.example.com/v1/send"),
            Some(("relay.example.com".into(), 443))
        );
        assert_eq!(sidecar_addr("not a url"), None);
    }

    #[test]
    fn port_extraction() {
        assert_eq!(port_of("0.0.0.0:25"), "25");
        assert_eq!(port_of("127.0.0.1:8080"), "8080");
    }

    #[test]
    fn secret_masking_hides_tokens_and_keys() {
        let mut value = json!({
            "send": { "directmail": { "token": "abc", "service_url": "http://x" } },
            "api": { "admin_token": "def" },
            "send_direct": { "dkim_key_path": "/etc/key.pem" },
            "plain": 1
        });
        mask_secrets(&mut value);
        assert_eq!(value["send"]["directmail"]["token"], "***");
        assert_eq!(value["api"]["admin_token"], "***");
        assert_eq!(value["send_direct"]["dkim_key_path"], "***");
        assert_eq!(value["send"]["directmail"]["service_url"], "http://x");
        assert_eq!(value["plain"], 1);
    }
}
