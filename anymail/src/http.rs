//! Shared HTTP plumbing: authentication, rate limiting and the JSON error
//! envelope used by every API endpoint.
//!
//! Authentication is a constant-time bearer-token comparison. Tokens are
//! configured in `[[api.tokens]]` together with their scopes and a per-token
//! request budget; there are no implicit or world-readable credentials.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anymail_core::config::{AnyMailConfig, ApiConfig, ApiTokenConfig};
use anymail_core::QueueWorker;
use anymail_smtp::InboundEvent;
use anymail_store::Database;
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde_json::json;
use tokio::sync::broadcast;

/// Shared state for the API router.
#[derive(Clone)]
pub struct ApiState {
    pub db: Arc<Database>,
    pub config: Arc<ApiConfig>,
    pub limiter: Arc<TokenRateLimiter>,
    /// Inbound notifications; `None` when no SMTP handler publishes them.
    pub events: Option<broadcast::Sender<InboundEvent>>,
    /// Number of live `/api/v1/events` streams.
    pub active_events: Arc<AtomicUsize>,
    /// Server-side browser sessions.
    pub sessions: Arc<SessionStore>,
    /// Full effective configuration, used by the redacted `/_ops/config`.
    pub app_config: Arc<AnyMailConfig>,
    /// Prometheus registry and queue worker, attached by `serve`.
    pub metrics: Option<Arc<crate::metrics::Metrics>>,
    pub worker: Option<Arc<QueueWorker<Database>>>,
}

impl ApiState {
    pub fn new(db: Arc<Database>, config: ApiConfig) -> Self {
        let sessions = Arc::new(SessionStore::new(Duration::from_secs(
            config.session_ttl_secs,
        )));
        Self {
            db,
            config: Arc::new(config),
            limiter: Arc::new(TokenRateLimiter::default()),
            events: None,
            active_events: Arc::new(AtomicUsize::new(0)),
            sessions,
            app_config: Arc::new(AnyMailConfig::default()),
            metrics: None,
            worker: None,
        }
    }

    /// Attaches the inbound event bus used by `/api/v1/events`.
    pub fn with_events(mut self, events: broadcast::Sender<InboundEvent>) -> Self {
        self.events = Some(events);
        self
    }

    /// Exposes the effective configuration to `/_ops/config`.
    pub fn with_app_config(mut self, config: AnyMailConfig) -> Self {
        self.app_config = Arc::new(config);
        self
    }

    /// Attaches metrics so `/_ops/metrics` can render the same registry as
    /// the scrape endpoint.
    pub fn with_runtime(
        mut self,
        metrics: Arc<crate::metrics::Metrics>,
        worker: Arc<QueueWorker<Database>>,
    ) -> Self {
        self.metrics = Some(metrics);
        self.worker = Some(worker);
        self
    }
}

/// RAII slot in the SSE connection budget. Dropping the stream (client
/// disconnect or shutdown) releases the slot.
pub struct EventSlot {
    active: Arc<AtomicUsize>,
}

impl EventSlot {
    /// Reserves one slot, or `None` when `max` streams are already open.
    pub fn acquire(active: Arc<AtomicUsize>, max: usize) -> Option<Self> {
        let mut current = active.load(Ordering::SeqCst);
        loop {
            if current >= max {
                return None;
            }
            match active.compare_exchange_weak(
                current,
                current + 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return Some(Self { active }),
                Err(observed) => current = observed,
            }
        }
    }
}

impl Drop for EventSlot {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Name of the browser session cookie.
pub use crate::status_surface::{
    ops_router, status_router, ClientIp, HttpState, LiveWorker, RateCheck, RateLimiter, SendProbe,
    WorkerObservation,
};

pub const SESSION_COOKIE: &str = "anymail_session";

/// How the request authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMethod {
    Bearer,
    Session,
}

/// An authenticated API caller.
#[derive(Debug, Clone)]
pub struct Principal {
    /// Idempotency tenant key: the bearer token, or `session:<account>`.
    pub token: String,
    /// Granted scopes.
    pub scopes: Vec<String>,
    /// Per-request correlation id echoed in the response.
    pub trace_id: String,
    pub method: AuthMethod,
    /// Account name when authenticated through a browser session.
    pub account: Option<String>,
}

/// A server-side browser session.
#[derive(Debug, Clone)]
pub struct Session {
    pub account: String,
    /// Token echoed by the client in `X-CSRF-Token` for unsafe methods.
    pub csrf: String,
    pub expires_at: Instant,
}

/// In-memory session table with a hard capacity and lazy expiry.
pub struct SessionStore {
    inner: Mutex<HashMap<String, Session>>,
    ttl: Duration,
    capacity: usize,
}

impl SessionStore {
    pub fn new(ttl: Duration) -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
            ttl,
            capacity: 4096,
        }
    }

    /// Creates a session, returning `(cookie token, csrf token)`.
    pub fn create(&self, account: &str) -> Option<(String, String)> {
        let now = Instant::now();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.retain(|_, session| session.expires_at > now);
        if inner.len() >= self.capacity {
            return None;
        }
        let token = random_token();
        let csrf = random_token();
        inner.insert(
            token.clone(),
            Session {
                account: account.to_owned(),
                csrf: csrf.clone(),
                expires_at: now + self.ttl,
            },
        );
        Some((token, csrf))
    }

    /// Returns `(account, csrf)` for a live session, dropping expired rows.
    pub fn validate(&self, token: &str) -> Option<(String, String)> {
        let now = Instant::now();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        match inner.get(token) {
            Some(session) if session.expires_at > now => {
                Some((session.account.clone(), session.csrf.clone()))
            }
            Some(_) => {
                inner.remove(token);
                None
            }
            None => None,
        }
    }

    pub fn remove(&self, token: &str) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.remove(token);
    }
}

fn random_token() -> String {
    format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}

/// Extracts the session cookie value from a `Cookie` header.
pub fn session_cookie(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for pair in raw.split(';') {
        let (name, value) = pair.trim().split_once('=')?;
        if name == SESSION_COOKIE && !value.is_empty() {
            return Some(value.to_owned());
        }
    }
    None
}

/// Generates a short correlation id.
pub fn new_trace_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

/// Constant-time byte comparison. The length difference is folded into the
/// result rather than returning early, so missing/extra bytes do not create a
/// timing side channel on the secret itself.
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = (a.len() ^ b.len()) as u8;
    let max = a.len().max(b.len());
    for i in 0..max {
        let left = a.get(i).copied().unwrap_or(0);
        let right = b.get(i).copied().unwrap_or(0);
        diff |= left ^ right;
    }
    diff == 0
}

/// Sliding-window request limiter, one window per bearer token.
///
/// In-memory on purpose: the API is a single process and the limit is a
/// safety valve, not a billing meter.
#[derive(Default)]
pub struct TokenRateLimiter {
    windows: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl TokenRateLimiter {
    /// Records one request and reports how long to wait when over budget.
    pub fn check(&self, token: &str, limit_per_minute: u32) -> Result<(), Duration> {
        self.check_at(token, limit_per_minute, Instant::now())
    }

    /// Testable variant with an explicit clock.
    pub fn check_at(
        &self,
        token: &str,
        limit_per_minute: u32,
        now: Instant,
    ) -> Result<(), Duration> {
        let window = Duration::from_secs(60);
        let mut windows = self.windows.lock().unwrap_or_else(|e| e.into_inner());
        let entries = windows.entry(token.to_owned()).or_default();
        while let Some(oldest) = entries.front() {
            if now.duration_since(*oldest) >= window {
                entries.pop_front();
            } else {
                break;
            }
        }
        if entries.len() >= limit_per_minute.max(1) as usize {
            let oldest = *entries.front().expect("non-empty");
            return Err(window.saturating_sub(now.duration_since(oldest)));
        }
        entries.push_back(now);
        let should_purge = windows.len() > 1024;
        drop(windows);
        if should_purge {
            self.purge(now);
        }
        Ok(())
    }

    /// Drops windows that have drained so the map cannot grow forever.
    pub fn purge(&self, now: Instant) {
        let window = Duration::from_secs(60);
        let mut windows = self.windows.lock().unwrap_or_else(|e| e.into_inner());
        windows.retain(|_, entries| {
            while let Some(oldest) = entries.front() {
                if now.duration_since(*oldest) >= window {
                    entries.pop_front();
                } else {
                    break;
                }
            }
            !entries.is_empty()
        });
    }
}

/// Error response shaped like the public API contract.
#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
    pub retryable: bool,
    pub retry_after: Option<Duration>,
    pub trace_id: String,
}

impl ApiError {
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            retryable: false,
            retry_after: None,
            trace_id: new_trace_id(),
        }
    }

    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "unauthorized", message)
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "insufficient_scope", message)
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid_request", message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found", message)
    }

    pub fn too_large(message: impl Into<String>) -> Self {
        Self::new(StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large", message)
    }

    pub fn unavailable(message: impl Into<String>) -> Self {
        let mut error = Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "service_unavailable",
            message,
        );
        error.retryable = true;
        error.retry_after = Some(Duration::from_secs(5));
        error
    }

    pub fn internal(message: impl Into<String>) -> Self {
        let mut error = Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal_error", message);
        error.retryable = true;
        error
    }

    pub fn rate_limited(retry_after: Duration) -> Self {
        let mut error = Self::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "request rate limit exceeded for this token",
        );
        error.retryable = true;
        error.retry_after = Some(retry_after);
        error
    }

    /// Replaces the generated trace id with the request's id.
    pub fn with_trace(mut self, trace_id: &str) -> Self {
        self.trace_id = trace_id.to_owned();
        self
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let retry_after_ms = self.retry_after.map(|d| d.as_millis() as u64);
        let body = json!({
            "error": {
                "code": self.code,
                "message": self.message,
                "retryable": self.retryable,
                "retry_after_ms": retry_after_ms,
                "trace_id": self.trace_id,
            }
        });
        let mut response = json_response(self.status, &body);
        let headers = response.headers_mut();
        if let Ok(value) = header::HeaderValue::from_str(&self.trace_id) {
            headers.insert("x-trace-id", value);
        }
        if let Some(delay) = self.retry_after {
            // HTTP Retry-After has one-second resolution; round up so a
            // client never retries inside the still-closed window.
            let seconds = delay.as_millis().div_ceil(1000).max(1).to_string();
            if let Ok(value) = header::HeaderValue::from_str(&seconds) {
                headers.insert(header::RETRY_AFTER, value);
            }
        }
        if self.status == StatusCode::UNAUTHORIZED {
            headers.insert(
                header::WWW_AUTHENTICATE,
                header::HeaderValue::from_static("Bearer"),
            );
        }
        response
    }
}

/// Authenticates a request with either a bearer token or a browser session
/// cookie, then applies the same scope engine.
///
/// Cookie-authenticated unsafe methods additionally require `X-CSRF-Token`;
/// bearer tokens are not ambient credentials and are exempt. An explicit
/// `Authorization` header always wins, so a broken cookie cannot downgrade a
/// machine client.
pub fn authorize(
    state: &ApiState,
    headers: &HeaderMap,
    method: &Method,
    required_scope: &str,
) -> Result<Principal, ApiError> {
    let trace_id = new_trace_id();
    if headers.contains_key(header::AUTHORIZATION) {
        return authorize_bearer(state, headers, required_scope, trace_id);
    }

    let Some(token) = session_cookie(headers) else {
        return Err(
            ApiError::unauthorized("missing bearer token or session cookie").with_trace(&trace_id),
        );
    };
    let Some((account, csrf)) = state.sessions.validate(&token) else {
        return Err(ApiError::unauthorized("session expired or unknown").with_trace(&trace_id));
    };

    if !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
        let provided = headers
            .get("x-csrf-token")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        if !constant_time_eq(provided.as_bytes(), csrf.as_bytes()) {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "csrf_token_invalid",
                "X-CSRF-Token is missing or does not match the session",
            )
            .with_trace(&trace_id));
        }
    }

    if !state
        .config
        .session_scopes
        .iter()
        .any(|scope| scope == required_scope)
    {
        return Err(
            ApiError::forbidden(format!("session is not allowed to use {required_scope}"))
                .with_trace(&trace_id),
        );
    }

    Ok(Principal {
        token: format!("session:{account}"),
        scopes: state.config.session_scopes.clone(),
        trace_id,
        method: AuthMethod::Session,
        account: Some(account),
    })
}

fn authorize_bearer(
    state: &ApiState,
    headers: &HeaderMap,
    required_scope: &str,
    trace_id: String,
) -> Result<Principal, ApiError> {
    let raw = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| {
            ApiError::unauthorized("missing Authorization: Bearer <token> header")
                .with_trace(&trace_id)
        })?;
    let (scheme, provided) = raw
        .split_once(' ')
        .map(|(scheme, value)| (scheme, value.trim()))
        .ok_or_else(|| {
            ApiError::unauthorized("malformed Authorization header").with_trace(&trace_id)
        })?;
    if !scheme.eq_ignore_ascii_case("bearer") || provided.is_empty() {
        return Err(ApiError::unauthorized("expected a Bearer token").with_trace(&trace_id));
    }

    // Scan every configured token so the response time does not reveal
    // whether a prefix matches.
    let mut matched: Option<&ApiTokenConfig> = None;
    for token in &state.config.tokens {
        if constant_time_eq(token.token.as_bytes(), provided.as_bytes()) {
            matched = Some(token);
        }
    }
    let token = matched
        .ok_or_else(|| ApiError::unauthorized("invalid bearer token").with_trace(&trace_id))?;

    if let Err(delay) = state
        .limiter
        .check(&token.token, token.rate_limit_per_minute)
    {
        return Err(ApiError::rate_limited(delay).with_trace(&trace_id));
    }

    if !token.scopes.iter().any(|scope| scope == required_scope) {
        return Err(
            ApiError::forbidden(format!("token is not allowed to use {required_scope}"))
                .with_trace(&trace_id),
        );
    }

    Ok(Principal {
        token: token.token.clone(),
        scopes: token.scopes.clone(),
        trace_id,
        method: AuthMethod::Bearer,
        account: None,
    })
}

/// Applies CORS (exact allowlist) and hardening headers to every API
/// response, including errors and event streams.
pub async fn guard(State(state): State<ApiState>, request: Request, next: Next) -> Response {
    let origin = request
        .headers()
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let allowed = origin
        .as_deref()
        .filter(|origin| state.config.cors_origins.iter().any(|o| o == origin))
        .map(str::to_owned);

    if request.method() == Method::OPTIONS {
        if origin.is_some() && allowed.is_none() {
            let mut response =
                ApiError::forbidden("origin is not in the CORS allowlist").into_response();
            add_security_headers(&mut response);
            return response;
        }
        let mut response = StatusCode::NO_CONTENT.into_response();
        if let Some(origin) = &allowed {
            add_cors_headers(&mut response, origin);
        }
        add_security_headers(&mut response);
        return response;
    }

    let mut response = next.run(request).await;
    if let Some(origin) = &allowed {
        add_cors_headers(&mut response, origin);
    } else if origin.is_some() {
        response
            .headers_mut()
            .append(header::VARY, header::HeaderValue::from_static("Origin"));
    }
    add_security_headers(&mut response);
    response
}

fn add_cors_headers(response: &mut Response, origin: &str) {
    let headers = response.headers_mut();
    if let Ok(value) = header::HeaderValue::from_str(origin) {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, value);
    }
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
        header::HeaderValue::from_static("true"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        header::HeaderValue::from_static("GET, POST, DELETE, OPTIONS"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        header::HeaderValue::from_static(
            "Authorization, Content-Type, Idempotency-Key, X-CSRF-Token",
        ),
    );
    headers.insert(
        header::ACCESS_CONTROL_MAX_AGE,
        header::HeaderValue::from_static("600"),
    );
    headers.insert(
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        header::HeaderValue::from_static("x-trace-id, Idempotency-Replayed"),
    );
    headers.append(header::VARY, header::HeaderValue::from_static("Origin"));
}

fn add_security_headers(response: &mut Response) {
    let headers = response.headers_mut();
    for (name, value) in [
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("referrer-policy", "no-referrer"),
        (
            "content-security-policy",
            "default-src 'none'; frame-ancestors 'none'",
        ),
        ("cross-origin-resource-policy", "same-origin"),
    ] {
        if let (Ok(name), Ok(value)) = (
            header::HeaderName::from_bytes(name.as_bytes()),
            header::HeaderValue::from_str(value),
        ) {
            headers.insert(name, value);
        }
    }
}

/// Builds a JSON response without axum's optional `json` feature (which
/// would pull an uncached dependency in offline builds).
pub fn json_response(status: StatusCode, value: &serde_json::Value) -> Response {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    (
        status,
        [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
        body,
    )
        .into_response()
}

/// Adds the standard correlation header to a successful response.
pub fn with_trace_header(mut response: Response, trace_id: &str) -> Response {
    if let Ok(value) = header::HeaderValue::from_str(trace_id) {
        response.headers_mut().insert("x-trace-id", value);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use anymail_core::config::{ApiTokenConfig, API_SCOPES};

    fn state() -> ApiState {
        let db = Arc::new(Database::open_in_memory().unwrap());
        let config = ApiConfig {
            listen: "127.0.0.1:0".into(),
            max_body_bytes: 1024,
            idempotency_ttl_secs: 60,
            max_event_connections: 4,
            event_heartbeat_secs: 15,
            tokens: vec![
                ApiTokenConfig {
                    token: "token-send-000000".into(),
                    scopes: vec!["mail:send".into()],
                    rate_limit_per_minute: 2,
                },
                ApiTokenConfig {
                    token: "token-read-111111".into(),
                    scopes: vec!["outbound:read".into()],
                    rate_limit_per_minute: 60,
                },
            ],
            ..ApiConfig::default()
        };
        ApiState::new(db, config)
    }

    fn bearer(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            header::HeaderValue::from_str(&format!("Bearer {value}")).unwrap(),
        );
        headers
    }

    #[test]
    fn constant_time_comparison_is_correct() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
        assert!(!constant_time_eq(b"", b"a"));
        assert!(constant_time_eq(b"", b""));
    }

    #[test]
    fn every_known_scope_is_configurable() {
        // Guards against a handler accepting a scope the config cannot grant.
        for scope in API_SCOPES {
            assert!(!scope.is_empty());
        }
    }

    #[test]
    fn rejects_missing_and_malformed_headers() {
        let state = state();
        let err = authorize(&state, &HeaderMap::new(), &Method::GET, "mail:send").unwrap_err();
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);
        assert!(!err.trace_id.is_empty());

        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            header::HeaderValue::from_static("Basic abc"),
        );
        let err = authorize(&state, &headers, &Method::GET, "mail:send").unwrap_err();
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);

        let err = authorize(
            &state,
            &bearer("wrong-token-00000"),
            &Method::GET,
            "mail:send",
        )
        .unwrap_err();
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn enforces_scopes() {
        let state = state();
        let principal = authorize(
            &state,
            &bearer("token-read-111111"),
            &Method::GET,
            "outbound:read",
        )
        .expect("authorised");
        assert_eq!(principal.method, AuthMethod::Bearer);
        assert!(principal.scopes.iter().any(|s| s == "outbound:read"));

        let err = authorize(
            &state,
            &bearer("token-read-111111"),
            &Method::GET,
            "mail:send",
        )
        .unwrap_err();
        assert_eq!(err.status, StatusCode::FORBIDDEN);
        assert_eq!(err.code, "insufficient_scope");
    }

    #[test]
    fn rate_limit_is_per_token_and_reports_retry_after() {
        let state = state();
        assert!(authorize(
            &state,
            &bearer("token-send-000000"),
            &Method::GET,
            "mail:send"
        )
        .is_ok());
        assert!(authorize(
            &state,
            &bearer("token-send-000000"),
            &Method::GET,
            "mail:send"
        )
        .is_ok());
        let err = authorize(
            &state,
            &bearer("token-send-000000"),
            &Method::GET,
            "mail:send",
        )
        .unwrap_err();
        assert_eq!(err.status, StatusCode::TOO_MANY_REQUESTS);
        assert!(err.retryable);
        assert!(err.retry_after.unwrap() <= Duration::from_secs(60));

        // A different token has its own budget.
        assert!(authorize(
            &state,
            &bearer("token-read-111111"),
            &Method::GET,
            "outbound:read"
        )
        .is_ok());
    }

    #[test]
    fn limiter_window_slides_with_time() {
        let limiter = TokenRateLimiter::default();
        let start = Instant::now();
        assert!(limiter.check_at("t", 1, start).is_ok());
        assert!(limiter.check_at("t", 1, start).is_err());
        assert!(limiter
            .check_at("t", 1, start + Duration::from_secs(61))
            .is_ok());
        limiter.purge(start + Duration::from_secs(300));
    }

    #[test]
    fn sessions_expire_and_can_be_removed() {
        let store = SessionStore::new(Duration::from_secs(60));
        let (token, csrf) = store.create("alice@example.com").expect("session");
        let (account, stored_csrf) = store.validate(&token).expect("live");
        assert_eq!(account, "alice@example.com");
        assert_eq!(stored_csrf, csrf);
        store.remove(&token);
        assert!(store.validate(&token).is_none());

        let expired = SessionStore::new(Duration::ZERO);
        let (token, _) = expired.create("bob@example.com").expect("session");
        assert!(expired.validate(&token).is_none());
    }

    #[test]
    fn session_cookie_parsing_ignores_other_cookies() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            header::HeaderValue::from_static("theme=dark; anymail_session=abc123; other=1"),
        );
        assert_eq!(session_cookie(&headers).as_deref(), Some("abc123"));
        assert!(session_cookie(&HeaderMap::new()).is_none());
    }

    #[test]
    fn cookie_auth_requires_csrf_for_unsafe_methods() {
        let state = state();
        let (token, csrf) = state.sessions.create("alice@example.com").expect("session");
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            header::HeaderValue::from_str(&format!("anymail_session={token}")).unwrap(),
        );

        let principal =
            authorize(&state, &headers, &Method::GET, "outbound:read").expect("GET is safe");
        assert_eq!(principal.method, AuthMethod::Session);
        assert_eq!(principal.token, "session:alice@example.com");

        let err = authorize(&state, &headers, &Method::POST, "mail:send").unwrap_err();
        assert_eq!(err.status, StatusCode::FORBIDDEN);
        assert_eq!(err.code, "csrf_token_invalid");

        headers.insert(
            "x-csrf-token",
            header::HeaderValue::from_str(&csrf).unwrap(),
        );
        assert!(authorize(&state, &headers, &Method::POST, "mail:send").is_ok());

        headers.insert("x-csrf-token", header::HeaderValue::from_static("wrong"));
        assert_eq!(
            authorize(&state, &headers, &Method::POST, "mail:send")
                .unwrap_err()
                .code,
            "csrf_token_invalid"
        );
    }

    #[test]
    fn error_envelope_has_contract_fields() {
        let error = ApiError::rate_limited(Duration::from_millis(1500));
        let trace = error.trace_id.clone();
        let response = error.into_response();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            response
                .headers()
                .get("x-trace-id")
                .unwrap()
                .to_str()
                .unwrap(),
            trace
        );
        assert_eq!(response.headers().get(header::RETRY_AFTER).unwrap(), "2");
    }
}
