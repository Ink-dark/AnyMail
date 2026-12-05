//! Authenticated send API (`/api/v1/messages`) and delivery status
//! (`/api/v1/outbound/{batch_id}`).
//!
//! The request body is `multipart/form-data` with `from`, `to`, `subject`,
//! `text`, `html` and repeatable `attachment` parts. Attachments are composed
//! into an RFC 5322 MIME message and enqueued through the same outbound queue
//! used by SMTP submission, so retries, DSNs and metrics apply unchanged.

use std::collections::HashSet;
use std::time::Duration;

use anymail_core::config::ApiConfig;
use anymail_core::queue::OutboundQueue;
use anymail_store::Database;
use axum::extract::{Path, Request, State};
use axum::http::{header, HeaderMap, Method, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use base64::Engine as _;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::convert::Infallible;
use std::sync::Arc;
use tokio::sync::broadcast;

use crate::audit;
use crate::http::{
    authorize, json_response, new_trace_id, session_cookie, with_trace_header, ApiError, ApiState,
    AuthMethod, EventSlot, Principal, SESSION_COOKIE,
};

/// Routes served by the API listener.
pub use crate::read_api::api_router;

pub fn router(state: ApiState) -> Router {
    let guard_state = state.clone();
    Router::new()
        .route("/api/v1/messages", post(send_message))
        .route("/api/v1/outbound/{batch_id}", get(outbound_status))
        .route("/api/v1/events", get(events))
        .route("/api/v1/session", post(login).delete(logout))
        .route("/_ops/metrics", get(ops_metrics))
        .route("/_ops/config", get(ops_config))
        .route("/_ops/queue/retry", post(ops_queue_retry))
        .route("/_ops/queue/purge", post(ops_queue_purge))
        .with_state(state)
        .layer(axum::middleware::from_fn_with_state(
            guard_state,
            crate::http::guard,
        ))
}

/// Binds the API listener and serves until `shutdown` resolves.
pub async fn serve_api<S>(state: ApiState, listen: String, shutdown: S) -> anyhow::Result<()>
where
    S: std::future::Future<Output = ()> + Send + 'static,
{
    serve_router(router(state), listen, shutdown).await
}

/// Serves an already-composed router, so the read-only and status surfaces can
/// share one listener with the send API.
pub async fn serve_router<S>(app: Router, listen: String, shutdown: S) -> anyhow::Result<()>
where
    S: std::future::Future<Output = ()> + Send + 'static,
{
    let listener = tokio::net::TcpListener::bind(&listen)
        .await
        .map_err(|err| anyhow::anyhow!("binding API listener on {listen}: {err}"))?;
    tracing::info!(addr = %listen, "HTTP API listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await
        .map_err(|err| anyhow::anyhow!("API server failed: {err}"))?;
    Ok(())
}

/// `POST /api/v1/messages`
async fn send_message(
    State(state): State<ApiState>,
    headers: HeaderMap,
    request: Request,
) -> Result<Response, ApiError> {
    let method = request.method().clone();
    let principal = authorize(&state, &headers, &method, "mail:send")?;
    tracing::debug!(
        scopes = ?principal.scopes,
        auth = ?principal.method,
        account = principal.account.as_deref().unwrap_or(""),
        "authorised API send"
    );
    let trace_id = principal.trace_id.clone();

    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    if !content_type
        .to_ascii_lowercase()
        .starts_with("multipart/form-data")
    {
        return Err(ApiError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
            "Content-Type must be multipart/form-data",
        )
        .with_trace(&trace_id));
    }

    let idempotency_key = optional_idempotency_key(&headers, &trace_id)?;

    let limit = state.config.max_body_bytes;
    let body = axum::body::to_bytes(request.into_body(), limit)
        .await
        .map_err(|_| {
            ApiError::too_large(format!("request body exceeds {limit} bytes")).with_trace(&trace_id)
        })?;

    let parts = parse_multipart(&content_type, &body).map_err(|message| {
        ApiError::bad_request(format!("invalid multipart body: {message}")).with_trace(&trace_id)
    })?;
    let upload = SendRequest::from_parts(&parts)
        .map_err(|message| ApiError::bad_request(message).with_trace(&trace_id))?;
    let request_hash = upload.fingerprint();

    // A repeated key returns the original response without enqueueing again.
    if let Some(key) = &idempotency_key {
        match state.db.idempotency_get(&principal.token, key) {
            Ok(Some(record)) if record.request_hash == request_hash => {
                let replay = serde_json::from_str::<Value>(&record.response)
                    .unwrap_or_else(|_| json!({ "idempotent_replay": true }));
                let mut response = json_response(
                    StatusCode::from_u16(record.status).unwrap_or(StatusCode::OK),
                    &replay,
                );
                response.headers_mut().insert(
                    "idempotency-replayed",
                    header::HeaderValue::from_static("true"),
                );
                return Ok(with_trace_header(response, &trace_id));
            }
            Ok(Some(_)) => {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    "idempotency_conflict",
                    "Idempotency-Key was already used with a different request",
                )
                .with_trace(&trace_id));
            }
            Ok(None) => {}
            Err(err) => {
                tracing::error!(error = %err, "idempotency lookup failed");
                return Err(ApiError::internal("idempotency lookup failed").with_trace(&trace_id));
            }
        }
    }

    let message = upload.compose(&trace_id)?;
    let row = state
        .db
        .enqueue_raw(&upload.from, &upload.to, &message)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "enqueueing API message failed");
            ApiError::internal("could not enqueue the message").with_trace(&trace_id)
        })?;
    let batch_id = state
        .db
        .batch_id_for_row(row)
        .map_err(|err| {
            tracing::error!(error = %err, "reading batch id failed");
            ApiError::internal("could not read the queue batch").with_trace(&trace_id)
        })?
        .ok_or_else(|| {
            ApiError::internal("enqueued message has no batch id").with_trace(&trace_id)
        })?;

    audit::record(
        "mail.send",
        principal.account.as_deref().unwrap_or("api-token"),
        &trace_id,
        "queued",
        json!({ "batch_id": batch_id, "recipients": upload.to.len() }),
    );
    let location = format!("/api/v1/outbound/{batch_id}");
    let payload = json!({
        "batch_id": batch_id,
        "status": "queued",
        "recipients": upload.to,
        "trace_id": trace_id,
    });
    if let Some(key) = &idempotency_key {
        let ttl = Duration::from_secs(state.config.idempotency_ttl_secs);
        if let Err(err) = state.db.idempotency_put(
            &principal.token,
            key,
            &request_hash,
            StatusCode::ACCEPTED.as_u16(),
            &payload.to_string(),
            ttl,
        ) {
            // The message is already queued; surface the lost replay
            // guarantee in the logs without inviting a duplicate retry.
            tracing::error!(error = %err, "storing idempotent response failed");
        }
    }

    let mut response = json_response(StatusCode::ACCEPTED, &payload);
    if let Ok(value) = header::HeaderValue::from_str(&location) {
        response.headers_mut().insert(header::LOCATION, value);
    }
    Ok(with_trace_header(response, &trace_id))
}

/// `GET /api/v1/outbound/{batch_id}`
async fn outbound_status(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(batch_id): Path<String>,
) -> Result<Response, ApiError> {
    let principal = authorize(&state, &headers, &Method::GET, "outbound:read")?;
    let trace_id = principal.trace_id.clone();

    let valid = !batch_id.is_empty()
        && batch_id.len() <= 64
        && batch_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-');
    if !valid {
        return Err(ApiError::bad_request("invalid batch id").with_trace(&trace_id));
    }

    let batch = state
        .db
        .outbound_batch(&batch_id)
        .map_err(|err| {
            tracing::error!(error = %err, "reading batch status failed");
            ApiError::internal("could not read the batch status").with_trace(&trace_id)
        })?
        .ok_or_else(|| ApiError::not_found("unknown batch id").with_trace(&trace_id))?;

    let overall = if batch.pending > 0 {
        "pending"
    } else if batch.dead == 0 {
        "sent"
    } else if batch.dead == batch.total {
        "failed"
    } else {
        "partial"
    };
    let recipients: Vec<Value> = batch
        .recipients
        .iter()
        .map(|recipient| {
            json!({
                "recipient": recipient.recipient,
                "status": recipient.status,
                "attempts": recipient.attempts,
                "last_error": recipient.last_error,
                "receipt": recipient
                    .receipt
                    .as_deref()
                    .and_then(|raw| serde_json::from_str::<Value>(raw).ok()),
            })
        })
        .collect();

    let body = json!({
        "batch_id": batch.batch_id,
        "status": overall,
        "total": batch.total,
        "pending": batch.pending,
        "sent": batch.sent,
        "dead": batch.dead,
        "created_at": batch.created_at,
        "updated_at": batch.updated_at,
        "recipients": recipients,
        "trace_id": trace_id,
    });
    Ok(with_trace_header(
        json_response(StatusCode::OK, &body),
        &trace_id,
    ))
}

/// `POST /api/v1/session` — exchanges mailbox credentials for an HttpOnly
/// session cookie and a CSRF token.
///
/// The response is deliberately identical for unknown accounts and wrong
/// passwords, and carries `Cache-Control: no-store`.
async fn login(State(state): State<ApiState>, request: Request) -> Result<Response, ApiError> {
    let trace_id = new_trace_id();
    let content_type = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if !content_type.starts_with("application/json") {
        return Err(ApiError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
            "Content-Type must be application/json",
        )
        .with_trace(&trace_id));
    }
    let limit = 8 * 1024;
    let body = axum::body::to_bytes(request.into_body(), limit)
        .await
        .map_err(|_| {
            ApiError::too_large(format!("login body exceeds {limit} bytes")).with_trace(&trace_id)
        })?;
    let value: Value = serde_json::from_slice(&body).map_err(|_| {
        ApiError::bad_request("login body must be a JSON object").with_trace(&trace_id)
    })?;
    let account = value
        .get("account")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or_default()
        .to_owned();
    let password = value
        .get("password")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    if account.is_empty() || account.len() > 320 || password.is_empty() {
        return Err(
            ApiError::bad_request("account and password are required").with_trace(&trace_id)
        );
    }

    // Brute-force guard. The key is account-scoped so one noisy client cannot
    // exhaust the budget for every user.
    if let Err(delay) = state.limiter.check(&format!("login:{account}"), 10) {
        return Err(ApiError::rate_limited(delay).with_trace(&trace_id));
    }

    let db = Arc::clone(&state.db);
    let verify_account = account.clone();
    let verify_password = password.clone();
    let valid =
        tokio::task::spawn_blocking(move || db.verify_account(&verify_account, &verify_password))
            .await
            .map_err(|err| {
                tracing::error!(error = %err, "password verification task failed");
                ApiError::internal("could not verify credentials").with_trace(&trace_id)
            })?
            .map_err(|err| {
                tracing::error!(error = %err, "password verification failed");
                ApiError::internal("could not verify credentials").with_trace(&trace_id)
            })?;
    if !valid {
        audit::record(
            "auth.login",
            &account,
            &trace_id,
            "denied",
            json!({ "reason": "invalid_credentials" }),
        );
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid_credentials",
            "account or password is incorrect",
        )
        .with_trace(&trace_id));
    }

    let Some((token, csrf)) = state.sessions.create(&account) else {
        return Err(ApiError::unavailable("session capacity exhausted").with_trace(&trace_id));
    };
    audit::record("auth.login", &account, &trace_id, "success", json!({}));
    let ttl = state.config.session_ttl_secs;
    let mut cookie =
        format!("{SESSION_COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={ttl}");
    if state.config.secure_cookies {
        cookie.push_str("; Secure");
    }

    let mut response = json_response(
        StatusCode::OK,
        &json!({
            "account": account,
            "csrf_token": csrf,
            "expires_in": ttl,
            "trace_id": trace_id,
        }),
    );
    let headers = response.headers_mut();
    if let Ok(value) = header::HeaderValue::from_str(&cookie) {
        headers.insert(header::SET_COOKIE, value);
    }
    headers.insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    Ok(with_trace_header(response, &trace_id))
}

/// `DELETE /api/v1/session` — invalidates the current session cookie.
async fn logout(State(state): State<ApiState>, headers: HeaderMap) -> Result<Response, ApiError> {
    let trace_id = new_trace_id();
    let actor = session_cookie(&headers)
        .and_then(|token| state.sessions.validate(&token).map(|(account, _)| account))
        .unwrap_or_else(|| "unknown".into());
    if let Some(token) = session_cookie(&headers) {
        state.sessions.remove(&token);
    }
    audit::record("auth.logout", &actor, &trace_id, "success", json!({}));
    let mut response = json_response(
        StatusCode::OK,
        &json!({ "status": "logged_out", "trace_id": trace_id }),
    );
    response.headers_mut().insert(
        header::SET_COOKIE,
        header::HeaderValue::from_static(
            "anymail_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0",
        ),
    );
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    Ok(with_trace_header(response, &trace_id))
}

/// `GET /api/v1/events` — server-sent notifications for accepted inbound mail.
///
/// Each connection holds one slot in `[api].max_event_connections`; when the
/// budget is exhausted new clients get 503 with `Retry-After` instead of
/// queueing in memory. A keep-alive comment is sent every
/// `[api].event_heartbeat_secs` so dead peers are detected promptly.
async fn events(State(state): State<ApiState>, headers: HeaderMap) -> Result<Response, ApiError> {
    let principal = authorize(&state, &headers, &Method::GET, "events:read")?;
    let trace_id = principal.trace_id.clone();

    let Some(sender) = state.events.clone() else {
        return Err(ApiError::unavailable("event stream is not available").with_trace(&trace_id));
    };
    let slot = EventSlot::acquire(
        Arc::clone(&state.active_events),
        state.config.max_event_connections,
    )
    .ok_or_else(|| {
        ApiError::unavailable("too many concurrent event streams").with_trace(&trace_id)
    })?;

    let receiver = sender.subscribe();
    let stream =
        futures_util::stream::unfold((receiver, slot), |(mut receiver, slot)| async move {
            match receiver.recv().await {
                Ok(event) => {
                    let data = serde_json::to_string(&json!({
                        "message_id": event.message_id,
                        "mailbox": event.mailbox,
                        "sender": event.sender,
                        "subject": event.subject,
                        "size": event.size,
                        "received_at": event.received_at,
                    }))
                    .unwrap_or_else(|_| "{}".into());
                    let item = Event::default()
                        .event("message")
                        .id(event.message_id.to_string())
                        .data(data);
                    Some((Ok::<_, Infallible>(item), (receiver, slot)))
                }
                Err(broadcast::error::RecvError::Lagged(skipped)) => Some((
                    Ok::<_, Infallible>(Event::default().event("lagged").data(skipped.to_string())),
                    (receiver, slot),
                )),
                Err(broadcast::error::RecvError::Closed) => None,
            }
        });
    let keep_alive = KeepAlive::new()
        .interval(Duration::from_secs(state.config.event_heartbeat_secs))
        .text("keep-alive");

    let mut response = Sse::new(stream).keep_alive(keep_alive).into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-cache"),
    );
    response
        .headers_mut()
        .insert("x-accel-buffering", header::HeaderValue::from_static("no"));
    Ok(with_trace_header(response, &trace_id))
}

/// Operator endpoints must never be reachable with an ambient cookie; a
/// stolen session must not gain queue-control rights.
fn require_operator(principal: &Principal) -> Result<(), ApiError> {
    if principal.method != AuthMethod::Bearer {
        return Err(ApiError::forbidden(
            "operation endpoints require a bearer token, not a browser session",
        )
        .with_trace(&principal.trace_id));
    }
    Ok(())
}

/// `GET /_ops/metrics` — same registry as `/metrics`, behind operator auth.
async fn ops_metrics(
    State(state): State<ApiState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let principal = authorize(&state, &headers, &Method::GET, "ops:read")?;
    require_operator(&principal)?;
    let Some(metrics) = &state.metrics else {
        return Err(
            ApiError::unavailable("metrics are not attached").with_trace(&principal.trace_id)
        );
    };
    if let Ok(stats) = state.db.stats().await {
        if let Some(worker) = &state.worker {
            metrics.refresh(stats, worker.counters());
        }
    }
    let body = metrics.encode().map_err(|err| {
        tracing::error!(error = %err, "encoding metrics failed");
        ApiError::internal("could not encode metrics").with_trace(&principal.trace_id)
    })?;
    audit::record(
        "ops.metrics",
        principal.account.as_deref().unwrap_or("api-token"),
        &principal.trace_id,
        "success",
        json!({}),
    );
    Ok(with_trace_header(
        (
            [(
                header::CONTENT_TYPE,
                "text/plain; version=0.0.4; charset=utf-8",
            )],
            body,
        )
            .into_response(),
        &principal.trace_id,
    ))
}

/// `GET /_ops/config` — effective configuration with every secret omitted.
async fn ops_config(
    State(state): State<ApiState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let principal = authorize(&state, &headers, &Method::GET, "ops:read")?;
    require_operator(&principal)?;
    let cfg = &state.app_config;
    let body = json!({
        "backend": anymail_send::BACKEND_NAME,
        "server": {
            "listen": cfg.server.listen,
            "helo_domain": cfg.server.helo_domain,
        },
        "smtp": {
            "local_domains": cfg.smtp.local_domains,
            "max_message_size": cfg.smtp.max_message_size,
            "greylist": cfg.smtp.greylist,
            "tls_enabled": cfg.smtp.tls_enabled(),
            "max_connections": cfg.smtp.max_connections,
            "max_connections_per_ip": cfg.smtp.max_connections_per_ip,
        },
        "submission": { "listen": cfg.submission.listen },
        "imap": {
            "listen": cfg.imap.listen,
            "imaps_listen": cfg.imap.imaps_listen,
            "max_connections": cfg.imap.max_connections,
        },
        "queue": {
            "max_attempts": cfg.queue.max_attempts,
            "backoff_base_secs": cfg.queue.backoff_base_secs,
            "backoff_max_secs": cfg.queue.backoff_max_secs,
            "delivery_timeout_secs": cfg.queue.delivery_timeout_secs,
            "lease_secs": cfg.queue.lease_secs,
            "dead_retention_secs": cfg.queue.dead_retention_secs,
        },
        "store": {
            "maildir": cfg.store.maildir,
            "db_path": cfg.store.db_path,
            "attachment_store": cfg.store.attachment_store,
        },
        "api": {
            "listen": cfg.api.listen,
            "enabled": cfg.api.enabled(),
            "token_count": cfg.api.tokens.len(),
            "cors_origins": cfg.api.cors_origins,
            "session_ttl_secs": cfg.api.session_ttl_secs,
            "max_event_connections": cfg.api.max_event_connections,
        },
        "trace_id": principal.trace_id,
    });
    audit::record(
        "ops.config",
        principal.account.as_deref().unwrap_or("api-token"),
        &principal.trace_id,
        "success",
        json!({}),
    );
    Ok(with_trace_header(
        json_response(StatusCode::OK, &body),
        &principal.trace_id,
    ))
}

/// `POST /_ops/queue/retry` — re-arms every dead recipient of one batch.
async fn ops_queue_retry(
    State(state): State<ApiState>,
    headers: HeaderMap,
    request: Request,
) -> Result<Response, ApiError> {
    let principal = authorize(&state, &headers, &Method::POST, "ops:write")?;
    require_operator(&principal)?;
    let trace_id = principal.trace_id.clone();
    let value = read_json_body(request, 4 * 1024, &trace_id).await?;
    let batch_id = value
        .get("batch_id")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if batch_id.is_empty()
        || batch_id.len() > 64
        || !batch_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(ApiError::bad_request("batch_id is required").with_trace(&trace_id));
    }
    if state
        .db
        .outbound_batch(batch_id)
        .map_err(|err| {
            tracing::error!(error = %err, "reading batch for retry failed");
            ApiError::internal("could not read the batch").with_trace(&trace_id)
        })?
        .is_none()
    {
        return Err(ApiError::not_found("unknown batch id").with_trace(&trace_id));
    }
    let retried = state.db.retry_batch(batch_id).map_err(|err| {
        tracing::error!(error = %err, "re-arming batch failed");
        ApiError::internal("could not re-arm the batch").with_trace(&trace_id)
    })?;
    audit::record(
        "ops.queue.retry",
        principal.account.as_deref().unwrap_or("api-token"),
        &trace_id,
        "success",
        json!({ "batch_id": batch_id, "retried": retried }),
    );
    Ok(with_trace_header(
        json_response(
            StatusCode::OK,
            &json!({ "batch_id": batch_id, "retried": retried, "trace_id": trace_id }),
        ),
        &trace_id,
    ))
}

/// `POST /_ops/queue/purge` — deletes dead queue rows older than
/// `older_than_secs` (default 0, i.e. all dead rows).
async fn ops_queue_purge(
    State(state): State<ApiState>,
    headers: HeaderMap,
    request: Request,
) -> Result<Response, ApiError> {
    let principal = authorize(&state, &headers, &Method::POST, "ops:write")?;
    require_operator(&principal)?;
    let trace_id = principal.trace_id.clone();
    let value = read_json_body(request, 4 * 1024, &trace_id).await?;
    let older_than = value
        .get("older_than_secs")
        .and_then(Value::as_u64)
        .unwrap_or(0)
        .min(365 * 24 * 3600);
    let purged = state
        .db
        .purge_dead(Duration::from_secs(older_than))
        .map_err(|err| {
            tracing::error!(error = %err, "purging dead queue rows failed");
            ApiError::internal("could not purge the queue").with_trace(&trace_id)
        })?;
    audit::record(
        "ops.queue.purge",
        principal.account.as_deref().unwrap_or("api-token"),
        &trace_id,
        "success",
        json!({ "older_than_secs": older_than, "purged": purged }),
    );
    Ok(with_trace_header(
        json_response(
            StatusCode::OK,
            &json!({ "purged": purged, "older_than_secs": older_than, "trace_id": trace_id }),
        ),
        &trace_id,
    ))
}

async fn read_json_body(request: Request, limit: usize, trace_id: &str) -> Result<Value, ApiError> {
    let body = axum::body::to_bytes(request.into_body(), limit)
        .await
        .map_err(|_| {
            ApiError::too_large(format!("request body exceeds {limit} bytes")).with_trace(trace_id)
        })?;
    if body.is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_slice(&body)
        .map_err(|_| ApiError::bad_request("body must be a JSON object").with_trace(trace_id))
}

fn optional_idempotency_key(
    headers: &HeaderMap,
    trace_id: &str,
) -> Result<Option<String>, ApiError> {
    let mut values = headers.get_all("idempotency-key").iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(
            ApiError::bad_request("Idempotency-Key must appear exactly once").with_trace(trace_id),
        );
    }
    let key = first
        .to_str()
        .map_err(|_| {
            ApiError::bad_request("Idempotency-Key is not valid ASCII").with_trace(trace_id)
        })?
        .trim()
        .to_owned();
    if key.is_empty() || key.len() > 255 || !key.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(ApiError::bad_request(
            "Idempotency-Key must be 1-255 visible ASCII characters",
        )
        .with_trace(trace_id));
    }
    Ok(Some(key))
}

// ------------------------------------------------------------------ model

/// One parsed multipart part.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Part {
    name: String,
    filename: Option<String>,
    content_type: String,
    data: Vec<u8>,
}

/// An attachment accepted by the API.
#[derive(Debug, Clone)]
struct Attachment {
    filename: String,
    content_type: String,
    data: Vec<u8>,
}

/// Validated send request.
#[derive(Debug, Clone)]
struct SendRequest {
    from: String,
    from_alias: Option<String>,
    to: Vec<String>,
    subject: String,
    text: Option<String>,
    html: Option<String>,
    attachments: Vec<Attachment>,
}

impl SendRequest {
    fn from_parts(parts: &[Part]) -> Result<Self, String> {
        let mut from = None;
        let mut from_alias = None;
        let mut to = Vec::new();
        let mut subject = String::new();
        let mut text = None;
        let mut html = None;
        let mut attachments = Vec::new();

        for part in parts {
            match part.name.as_str() {
                "from" => {
                    from = Some(
                        String::from_utf8(part.data.clone())
                            .map_err(|_| "from must be UTF-8")?
                            .trim()
                            .to_owned(),
                    )
                }
                "from_alias" => {
                    from_alias = Some(
                        String::from_utf8(part.data.clone())
                            .map_err(|_| "from_alias must be UTF-8")?
                            .trim()
                            .to_owned(),
                    )
                }
                "to" => {
                    let value =
                        String::from_utf8(part.data.clone()).map_err(|_| "to must be UTF-8")?;
                    for address in value.split(',') {
                        let address = address.trim();
                        if !address.is_empty() {
                            to.push(address.to_owned());
                        }
                    }
                }
                "subject" => {
                    subject = String::from_utf8(part.data.clone())
                        .map_err(|_| "subject must be UTF-8")?
                        .trim()
                        .to_owned()
                }
                "text" => {
                    text = Some(
                        String::from_utf8(part.data.clone()).map_err(|_| "text must be UTF-8")?,
                    )
                }
                "html" => {
                    html = Some(
                        String::from_utf8(part.data.clone()).map_err(|_| "html must be UTF-8")?,
                    )
                }
                "attachment" | "attachments" => attachments.push(Attachment {
                    filename: sanitize_filename(part.filename.as_deref().unwrap_or("")),
                    content_type: sanitize_content_type(&part.content_type),
                    data: part.data.clone(),
                }),
                other => return Err(format!("unknown multipart field {other:?}")),
            }
        }

        let from = from.ok_or("missing required field \"from\"")?;
        validate_address(&from).map_err(|err| format!("invalid from: {err}"))?;
        if to.is_empty() {
            return Err("missing required field \"to\"".into());
        }
        let mut seen = HashSet::new();
        to.retain(|address| seen.insert(address.to_ascii_lowercase()));
        if to.len() > 100 {
            return Err("too many recipients (max 100)".into());
        }
        for address in &to {
            validate_address(address).map_err(|err| format!("invalid recipient: {err}"))?;
        }
        if attachments.len() > 20 {
            return Err("too many attachments (max 20)".into());
        }
        if text.is_none() && html.is_none() && attachments.is_empty() {
            return Err("message needs text, html or an attachment".into());
        }
        if text.as_ref().is_some_and(|body| body.is_empty())
            && html.as_ref().is_some_and(|body| body.is_empty())
            && attachments.is_empty()
        {
            return Err("message body is empty".into());
        }

        Ok(Self {
            from,
            from_alias: from_alias.filter(|alias| !alias.is_empty()),
            to,
            subject,
            text,
            html,
            attachments,
        })
    }

    /// Stable digest of everything that affects the queued message.
    fn fingerprint(&self) -> String {
        let mut hasher = Sha256::new();
        let mut field = |bytes: &[u8]| {
            hasher.update((bytes.len() as u64).to_le_bytes());
            hasher.update(bytes);
        };
        field(self.from.as_bytes());
        field(self.from_alias.as_deref().unwrap_or("").as_bytes());
        for recipient in &self.to {
            field(recipient.as_bytes());
        }
        field(self.subject.as_bytes());
        field(self.text.as_deref().unwrap_or("").as_bytes());
        field(self.html.as_deref().unwrap_or("").as_bytes());
        for attachment in &self.attachments {
            field(attachment.filename.as_bytes());
            field(attachment.content_type.as_bytes());
            field(&attachment.data);
        }
        format!(
            "sha256:{}",
            base64::engine::general_purpose::STANDARD.encode(hasher.finalize())
        )
    }

    /// Renders a complete RFC 5322 message with CRLF line endings.
    fn compose(&self, trace_id: &str) -> Result<Vec<u8>, ApiError> {
        let message = compose_message(self, trace_id);
        if message.len() > 64 * 1024 * 1024 {
            return Err(ApiError::too_large("composed message is too large").with_trace(trace_id));
        }
        Ok(message.into_bytes())
    }
}

// ------------------------------------------------------------------ MIME

fn compose_message(request: &SendRequest, trace_id: &str) -> String {
    let now = chrono::Utc::now();
    let domain = request
        .from
        .rsplit_once('@')
        .map(|(_, domain)| domain)
        .unwrap_or("localhost");
    let message_id = format!("<api-{}@{}>", trace_id, domain);

    let mut headers = String::new();
    headers.push_str(&format!("From: {}\r\n", format_from(request)));
    headers.push_str(&format!("To: {}\r\n", request.to.join(", ")));
    headers.push_str(&format!(
        "Subject: {}\r\n",
        encode_header_text(&sanitize_header(&request.subject))
    ));
    headers.push_str(&format!("Date: {}\r\n", now.to_rfc2822()));
    headers.push_str(&format!("Message-ID: {message_id}\r\n"));
    headers.push_str("MIME-Version: 1.0\r\n");
    headers.push_str(&format!(
        "X-AnyMail-Trace: {}\r\n",
        sanitize_header(trace_id)
    ));

    let body = if request.attachments.is_empty() {
        body_without_attachments(request)
    } else {
        body_with_attachments(request)
    };
    headers.push_str(&body.content_type_header);
    headers.push_str("\r\n");
    headers.push_str(&body.body);
    headers
}

struct RenderedBody {
    content_type_header: String,
    body: String,
}

fn body_without_attachments(request: &SendRequest) -> RenderedBody {
    match (&request.text, &request.html) {
        (None, Some(html)) => RenderedBody {
            content_type_header: "Content-Type: text/html; charset=utf-8\r\n\
                                  Content-Transfer-Encoding: base64\r\n"
                .into(),
            body: base64_block(html.as_bytes()),
        },
        (Some(text), None) => RenderedBody {
            content_type_header: "Content-Type: text/plain; charset=utf-8\r\n\
                                  Content-Transfer-Encoding: base64\r\n"
                .into(),
            body: base64_block(text.as_bytes()),
        },
        (Some(text), Some(html)) => {
            let boundary = format!("anymail-alt-{}", uuid::Uuid::new_v4().simple());
            let mut body = String::new();
            body.push_str(&format!(
                "--{boundary}\r\nContent-Type: text/plain; charset=utf-8\r\n\
                 Content-Transfer-Encoding: base64\r\n\r\n{}\r\n",
                base64_block(text.as_bytes())
            ));
            body.push_str(&format!(
                "--{boundary}\r\nContent-Type: text/html; charset=utf-8\r\n\
                 Content-Transfer-Encoding: base64\r\n\r\n{}\r\n",
                base64_block(html.as_bytes())
            ));
            body.push_str(&format!("--{boundary}--\r\n"));
            RenderedBody {
                content_type_header: format!(
                    "Content-Type: multipart/alternative; boundary=\"{boundary}\"\r\n"
                ),
                body,
            }
        }
        (None, None) => RenderedBody {
            content_type_header: "Content-Type: text/plain; charset=utf-8\r\n\
                                  Content-Transfer-Encoding: base64\r\n"
                .into(),
            body: base64_block(b""),
        },
    }
}

fn body_with_attachments(request: &SendRequest) -> RenderedBody {
    let boundary = format!("anymail-mix-{}", uuid::Uuid::new_v4().simple());
    let alt_boundary = format!("anymail-alt-{}", uuid::Uuid::new_v4().simple());

    let mut body = String::new();
    let text = request.text.as_deref().unwrap_or("");
    let html = request.html.as_deref();

    if let Some(html) = html {
        body.push_str(&format!(
            "--{boundary}\r\nContent-Type: multipart/alternative; boundary=\"{alt_boundary}\"\r\n\r\n"
        ));
        body.push_str(&format!(
            "--{alt_boundary}\r\nContent-Type: text/plain; charset=utf-8\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{}\r\n",
            base64_block(text.as_bytes())
        ));
        body.push_str(&format!(
            "--{alt_boundary}\r\nContent-Type: text/html; charset=utf-8\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{}\r\n",
            base64_block(html.as_bytes())
        ));
        body.push_str(&format!("--{alt_boundary}--\r\n"));
    } else {
        body.push_str(&format!(
            "--{boundary}\r\nContent-Type: text/plain; charset=utf-8\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{}\r\n",
            base64_block(text.as_bytes())
        ));
    }

    for attachment in &request.attachments {
        body.push_str(&format!(
            "--{boundary}\r\nContent-Type: {}\r\n\
             Content-Disposition: attachment; filename=\"{}\"\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{}\r\n",
            attachment.content_type,
            attachment.filename,
            base64_block(&attachment.data)
        ));
    }
    body.push_str(&format!("--{boundary}--\r\n"));

    RenderedBody {
        content_type_header: format!("Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n"),
        body,
    }
}

fn format_from(request: &SendRequest) -> String {
    match &request.from_alias {
        Some(alias) => format!(
            "{} <{}>",
            encode_header_text(&sanitize_header(alias)),
            request.from
        ),
        None => request.from.clone(),
    }
}

/// Base64 with CRLF every 76 characters (RFC 2045).
fn base64_block(data: &[u8]) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(data);
    let mut out = String::with_capacity(encoded.len() + encoded.len() / 76 * 2);
    for (index, chunk) in encoded.as_bytes().chunks(76).enumerate() {
        if index > 0 {
            out.push_str("\r\n");
        }
        out.push_str(std::str::from_utf8(chunk).expect("base64 is ASCII"));
    }
    if !out.ends_with("\r\n") {
        out.push_str("\r\n");
    }
    out
}

/// RFC 2047 encoded words, chunked so no word exceeds the 75-character limit.
fn encode_header_text(value: &str) -> String {
    if value.is_ascii() && !value.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return value.to_owned();
    }
    let mut words = Vec::new();
    let mut chunk = String::new();
    for ch in value.chars() {
        if !chunk.is_empty() && chunk.len() + ch.len_utf8() > 45 {
            words.push(std::mem::take(&mut chunk));
        }
        chunk.push(ch);
    }
    if !chunk.is_empty() {
        words.push(chunk);
    }
    words
        .into_iter()
        .map(|word| {
            format!(
                "=?UTF-8?B?{}?=",
                base64::engine::general_purpose::STANDARD.encode(word.as_bytes())
            )
        })
        .collect::<Vec<_>>()
        .join("\r\n ")
}

fn sanitize_header(value: &str) -> String {
    value
        .chars()
        .map(|c| if c == '\r' || c == '\n' { ' ' } else { c })
        .take(998)
        .collect()
}

fn sanitize_content_type(value: &str) -> String {
    let cleaned = sanitize_header(value).trim().to_owned();
    if cleaned.is_empty()
        || !cleaned
            .bytes()
            .all(|b| b.is_ascii_graphic() || b == b' ' || b == b'/')
    {
        "application/octet-stream".into()
    } else {
        cleaned
    }
}

fn sanitize_filename(value: &str) -> String {
    let cleaned: String = value
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ' ') {
                c
            } else {
                '_'
            }
        })
        .take(200)
        .collect();
    let cleaned = cleaned.trim().to_owned();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "attachment".into()
    } else {
        cleaned
    }
}

fn validate_address(address: &str) -> Result<(), String> {
    if address.len() > 320 || address.contains(char::is_whitespace) {
        return Err(format!("invalid address {address:?}"));
    }
    if address.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(format!("invalid address {address:?}"));
    }
    let (local, domain) = address
        .rsplit_once('@')
        .ok_or_else(|| format!("{address:?} has no @"))?;
    if local.is_empty() || domain.is_empty() {
        return Err(format!("invalid address {address:?}"));
    }
    if domain.starts_with('.') || domain.ends_with('.') || domain.contains("..") {
        return Err(format!("invalid domain in {address:?}"));
    }
    Ok(())
}

// -------------------------------------------------------------- multipart

/// Parses a bounded `multipart/form-data` body.
///
/// A hand-written parser keeps the dependency surface small and lets the
/// router reject malformed input with the same JSON envelope as every other
/// error.
fn parse_multipart(content_type: &str, body: &[u8]) -> Result<Vec<Part>, String> {
    let boundary =
        boundary_parameter(content_type).ok_or_else(|| "missing boundary parameter".to_owned())?;
    if boundary.is_empty() || boundary.len() > 70 {
        return Err("invalid boundary length".into());
    }
    let first = format!("--{boundary}").into_bytes();
    let separator = format!("\r\n--{boundary}").into_bytes();
    let separator_lf = format!("\n--{boundary}").into_bytes();

    let start =
        find_subslice(body, &first).ok_or_else(|| "opening boundary not found".to_owned())?;
    let mut pos = start + first.len();
    let mut parts = Vec::new();

    loop {
        if pos > body.len() {
            return Err("truncated multipart body".into());
        }
        if body[pos..].starts_with(b"--") {
            break;
        }
        if body[pos..].starts_with(b"\r\n") {
            pos += 2;
        } else if body[pos..].starts_with(b"\n") {
            pos += 1;
        } else {
            return Err("malformed boundary line".into());
        }

        let crlf = find_subslice(&body[pos..], &separator).map(|i| (i, separator.len()));
        let lf = find_subslice(&body[pos..], &separator_lf).map(|i| (i, separator_lf.len()));
        let (offset, sep_len) = match (crlf, lf) {
            (Some(a), Some(b)) => {
                if a.0 <= b.0 {
                    a
                } else {
                    b
                }
            }
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (None, None) => return Err("closing boundary not found".into()),
        };
        let end = pos + offset;
        parts.push(parse_part(&body[pos..end])?);
        if parts.len() > 100 {
            return Err("too many multipart sections".into());
        }
        pos = end + sep_len;
    }
    if parts.is_empty() {
        return Err("multipart body has no sections".into());
    }
    Ok(parts)
}

fn parse_part(raw: &[u8]) -> Result<Part, String> {
    let (header_bytes, data) = if let Some(index) = find_subslice(raw, b"\r\n\r\n") {
        (&raw[..index], &raw[index + 4..])
    } else if let Some(index) = find_subslice(raw, b"\n\n") {
        (&raw[..index], &raw[index + 2..])
    } else {
        return Err("multipart section lacks a header/body separator".into());
    };
    if header_bytes.len() > 16 * 1024 {
        return Err("multipart section headers are too large".into());
    }
    let headers = String::from_utf8_lossy(header_bytes);

    let mut name = None;
    let mut filename = None;
    let mut content_type = "application/octet-stream".to_owned();
    for line in headers.split('\n') {
        let line = line.trim_end_matches('\r');
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim();
        match key.as_str() {
            "content-disposition" => {
                name = header_parameter(value, "name");
                filename = header_parameter(value, "filename");
            }
            "content-type" => content_type = value.to_owned(),
            _ => {}
        }
    }
    let name = name.ok_or_else(|| "multipart section lacks a name".to_owned())?;
    Ok(Part {
        name,
        filename,
        content_type,
        data: data.to_vec(),
    })
}

fn boundary_parameter(content_type: &str) -> Option<String> {
    header_parameter(content_type, "boundary")
}

/// Extracts a `key=value` parameter from a header value, handling quotes.
fn header_parameter(value: &str, key: &str) -> Option<String> {
    for segment in value.split(';').skip(1) {
        let segment = segment.trim();
        let Some((name, raw)) = segment.split_once('=') else {
            continue;
        };
        if !name.trim().eq_ignore_ascii_case(key) {
            continue;
        }
        let raw = raw.trim();
        let unquoted = if raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"') {
            let inner = &raw[1..raw.len() - 1];
            let mut out = String::with_capacity(inner.len());
            let mut escaped = false;
            for ch in inner.chars() {
                if escaped {
                    out.push(ch);
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else {
                    out.push(ch);
                }
            }
            out
        } else {
            raw.to_owned()
        };
        if unquoted.is_empty() {
            return None;
        }
        return Some(unquoted);
    }
    None
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Builds an `ApiState` from a database and API config (used by `serve` and
/// tests).
pub fn state(db: std::sync::Arc<Database>, config: ApiConfig) -> ApiState {
    ApiState::new(db, config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use anymail_core::config::ApiTokenConfig;
    use axum::body::Body;
    use axum::http::Request as HttpRequest;
    use std::sync::Arc;
    use tower::ServiceExt;

    const TOKEN: &str = "test-token-0123456789";

    fn test_state() -> ApiState {
        let db = Arc::new(Database::open_in_memory().unwrap());
        ApiState::new(
            db,
            ApiConfig {
                listen: "127.0.0.1:0".into(),
                max_body_bytes: 1024 * 1024,
                idempotency_ttl_secs: 3600,
                max_event_connections: 128,
                event_heartbeat_secs: 15,
                tokens: vec![ApiTokenConfig {
                    token: TOKEN.into(),
                    scopes: vec![
                        "mail:send".into(),
                        "outbound:read".into(),
                        "events:read".into(),
                        "ops:read".into(),
                        "ops:write".into(),
                    ],
                    rate_limit_per_minute: 1000,
                }],
                ..ApiConfig::default()
            },
        )
    }

    fn boundary() -> &'static str {
        "anymail-test-boundary"
    }

    fn multipart_body(parts: &[(&str, Option<&str>, &[u8])]) -> Vec<u8> {
        let mut body = Vec::new();
        for (name, filename, data) in parts {
            body.extend_from_slice(format!("--{}\r\n", boundary()).as_bytes());
            match filename {
                Some(filename) => body.extend_from_slice(
                    format!(
                        "Content-Disposition: form-data; name=\"{name}\"; filename=\"{filename}\"\r\n\
                         Content-Type: application/octet-stream\r\n\r\n"
                    )
                    .as_bytes(),
                ),
                None => body.extend_from_slice(
                    format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n").as_bytes(),
                ),
            }
            body.extend_from_slice(data);
            body.extend_from_slice(b"\r\n");
        }
        body.extend_from_slice(format!("--{}--\r\n", boundary()).as_bytes());
        body
    }

    fn post_request(body: Vec<u8>, idempotency: Option<&str>) -> HttpRequest<Body> {
        let mut builder = HttpRequest::builder()
            .method("POST")
            .uri("/api/v1/messages")
            .header(
                "content-type",
                format!("multipart/form-data; boundary={}", boundary()),
            )
            .header("authorization", format!("Bearer {TOKEN}"));
        if let Some(key) = idempotency {
            builder = builder.header("idempotency-key", key);
        }
        builder.body(Body::from(body)).unwrap()
    }

    fn basic_parts() -> Vec<(&'static str, Option<&'static str>, &'static [u8])> {
        vec![
            ("from", None, b"you@example.com"),
            ("to", None, b"alice@remote.org,bob@remote.org"),
            ("subject", None, b"hello"),
            ("text", None, b"plain body"),
        ]
    }

    #[test]
    fn parses_binary_multipart() {
        let body = multipart_body(&[
            ("from", None, b"you@example.com"),
            ("to", None, b"a@b.org"),
            ("attachment", Some("data.bin"), &[0, 1, 2, 255, 254]),
        ]);
        let parsed = parse_multipart(
            &format!("multipart/form-data; boundary=\"{}\"", boundary()),
            &body,
        )
        .unwrap();
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].name, "from");
        assert_eq!(parsed[2].filename.as_deref(), Some("data.bin"));
        assert_eq!(parsed[2].data, vec![0, 1, 2, 255, 254]);
    }

    #[test]
    fn rejects_malformed_multipart() {
        assert!(parse_multipart("multipart/form-data", b"nope").is_err());
        assert!(parse_multipart(
            "multipart/form-data; boundary=x",
            b"--x\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\ntruncated"
        )
        .is_err());
        assert!(parse_multipart(
            "multipart/form-data; boundary=x",
            b"--x\r\nContent-Type: text/plain\r\n\r\ndata\r\n--x--"
        )
        .is_err());
    }

    #[test]
    fn header_parameters_handle_quotes_and_escapes() {
        assert_eq!(
            header_parameter("multipart/form-data; boundary=\"a\\\"b\"", "boundary").as_deref(),
            Some("a\"b")
        );
        assert_eq!(
            header_parameter("form-data; name=\"file\"; filename=\"a.txt\"", "filename").as_deref(),
            Some("a.txt")
        );
        assert_eq!(header_parameter("form-data; name=", "name"), None);
    }

    #[test]
    fn rejects_invalid_addresses_and_empty_messages() {
        let parts = vec![
            Part {
                name: "from".into(),
                filename: None,
                content_type: String::new(),
                data: b"not-an-address".to_vec(),
            },
            Part {
                name: "to".into(),
                filename: None,
                content_type: String::new(),
                data: b"a@b.org".to_vec(),
            },
            Part {
                name: "text".into(),
                filename: None,
                content_type: String::new(),
                data: b"x".to_vec(),
            },
        ];
        assert!(SendRequest::from_parts(&parts).is_err());

        let mut valid = parts;
        valid[0].data = b"you@example.com".to_vec();
        valid.pop(); // no body, no attachment
        assert!(SendRequest::from_parts(&valid).is_err());
    }

    #[test]
    fn deduplicates_recipients_case_insensitively() {
        let parts = vec![
            Part {
                name: "from".into(),
                filename: None,
                content_type: String::new(),
                data: b"you@example.com".to_vec(),
            },
            Part {
                name: "to".into(),
                filename: None,
                content_type: String::new(),
                data: b"a@b.org, A@B.org".to_vec(),
            },
            Part {
                name: "text".into(),
                filename: None,
                content_type: String::new(),
                data: b"x".to_vec(),
            },
        ];
        let request = SendRequest::from_parts(&parts).unwrap();
        assert_eq!(request.to, vec!["a@b.org".to_string()]);
    }

    #[test]
    fn composes_mime_with_attachments_and_sanitizes_headers() {
        let request = SendRequest {
            from: "you@example.com".into(),
            from_alias: Some("Evil\r\nBcc: victim@example.com".into()),
            to: vec!["a@remote.org".into()],
            subject: "héllo\r\nX-Evil: 1".into(),
            text: Some("plain".into()),
            html: Some("<p>html</p>".into()),
            attachments: vec![Attachment {
                filename: sanitize_filename("../evil name.txt"),
                content_type: "text/plain".into(),
                data: b"attachment".to_vec(),
            }],
        };
        let message = String::from_utf8(request.compose("trace123").unwrap()).unwrap();
        assert!(message.contains("Content-Type: multipart/mixed"));
        assert!(message.contains("multipart/alternative"));
        assert!(
            message.contains("filename=\".._evil name.txt\""),
            "{message}"
        );
        // CRLF in a header value is flattened, so no injected header exists.
        assert!(!message.contains("\r\nBcc: victim"), "{message}");
        assert!(!message.contains("\r\nX-Evil: 1"), "{message}");
        // Non-ASCII subject is RFC 2047 encoded.
        assert!(message.contains("Subject: =?UTF-8?B?"), "{message}");
        assert!(message.ends_with("--\r\n"));
    }

    #[test]
    fn fingerprint_changes_with_content() {
        let mut parts = vec![
            Part {
                name: "from".into(),
                filename: None,
                content_type: String::new(),
                data: b"you@example.com".to_vec(),
            },
            Part {
                name: "to".into(),
                filename: None,
                content_type: String::new(),
                data: b"a@b.org".to_vec(),
            },
            Part {
                name: "text".into(),
                filename: None,
                content_type: String::new(),
                data: b"one".to_vec(),
            },
        ];
        let first = SendRequest::from_parts(&parts).unwrap().fingerprint();
        parts[2].data = b"two".to_vec();
        let second = SendRequest::from_parts(&parts).unwrap().fingerprint();
        assert_ne!(first, second);
    }

    #[tokio::test]
    async fn post_requires_authentication() {
        let app = router(test_state());
        let body = multipart_body(&basic_parts());
        let request = HttpRequest::builder()
            .method("POST")
            .uri("/api/v1/messages")
            .header(
                "content-type",
                format!("multipart/form-data; boundary={}", boundary()),
            )
            .body(Body::from(body))
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(response.headers().contains_key("x-trace-id"));
    }

    #[tokio::test]
    async fn send_then_query_status_and_replay_idempotently() {
        let state = test_state();
        let app = router(state.clone());
        let body = multipart_body(&basic_parts());

        let response = app
            .clone()
            .oneshot(post_request(body.clone(), Some("key-1")))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: Value = serde_json::from_slice(&bytes).unwrap();
        let batch_id = json["batch_id"].as_str().unwrap().to_owned();
        assert_eq!(json["status"], "queued");

        let response = app
            .clone()
            .oneshot(post_request(body.clone(), Some("key-1")))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        assert_eq!(
            response.headers().get("idempotency-replayed").unwrap(),
            "true"
        );
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let replay: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(replay["batch_id"].as_str().unwrap(), batch_id);

        // Only two queue rows exist despite three POSTs (the replay is free).
        let stats = state.db.stats().await.unwrap();
        assert_eq!(stats.pending, 2);

        let request = HttpRequest::builder()
            .uri(format!("/api/v1/outbound/{batch_id}"))
            .header("authorization", format!("Bearer {TOKEN}"))
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let status: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(status["status"], "pending");
        assert_eq!(status["total"], 2);
        assert_eq!(status["recipients"].as_array().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn idempotency_key_conflict_is_rejected() {
        let app = router(test_state());
        let first = multipart_body(&basic_parts());
        let response = app
            .clone()
            .oneshot(post_request(first, Some("key-1")))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::ACCEPTED);

        let mut parts = basic_parts();
        parts[3].2 = b"different body";
        let second = multipart_body(&parts);
        let response = app
            .oneshot(post_request(second, Some("key-1")))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["error"]["code"], "idempotency_conflict");
    }

    #[tokio::test]
    async fn status_rejects_unknown_batches_and_bad_ids() {
        let app = router(test_state());
        for id in ["00000000-0000-0000-0000-000000000000", "bad%20id"] {
            let request = HttpRequest::builder()
                .uri(format!("/api/v1/outbound/{id}"))
                .header("authorization", format!("Bearer {TOKEN}"))
                .body(Body::empty())
                .unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            let expected = if id.starts_with("bad") {
                StatusCode::BAD_REQUEST
            } else {
                StatusCode::NOT_FOUND
            };
            assert_eq!(response.status(), expected, "id {id}");
        }
    }

    #[tokio::test]
    async fn status_requires_read_scope() {
        let mut state = test_state();
        state.config = Arc::new(ApiConfig {
            tokens: vec![ApiTokenConfig {
                token: TOKEN.into(),
                scopes: vec!["mail:send".into()],
                rate_limit_per_minute: 1000,
            }],
            ..(*state.config).clone()
        });
        let app = router(state);
        let request = HttpRequest::builder()
            .uri("/api/v1/outbound/abc")
            .header("authorization", format!("Bearer {TOKEN}"))
            .body(Body::empty())
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn non_multipart_and_oversized_bodies_are_rejected() {
        let mut state = test_state();
        state.config = Arc::new(ApiConfig {
            max_body_bytes: 16,
            ..(*state.config).clone()
        });
        let app = router(state);

        let request = HttpRequest::builder()
            .method("POST")
            .uri("/api/v1/messages")
            .header("authorization", format!("Bearer {TOKEN}"))
            .header("content-type", "application/json")
            .body(Body::from("{}"))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

        let body = multipart_body(&basic_parts());
        let response = app.oneshot(post_request(body, None)).await.unwrap();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    /// Full-stack integration: bind a real socket, send an HTTP/1.1 request
    /// with a multipart body and read the status line from the wire.
    #[tokio::test]
    async fn serves_http_over_a_real_socket() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let state = test_state();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router(state)).await.unwrap();
        });

        let body = multipart_body(&basic_parts());
        let mut request = format!(
            "POST /api/v1/messages HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {TOKEN}\r\n\
             Content-Type: multipart/form-data; boundary={}\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n",
            boundary(),
            body.len()
        )
        .into_bytes();
        request.extend_from_slice(&body);

        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream.write_all(&request).await.unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        let response = String::from_utf8_lossy(&response);
        assert!(response.starts_with("HTTP/1.1 202"), "{response}");
        assert!(response.contains("\"status\":\"queued\""), "{response}");
    }

    #[test]
    fn event_slots_are_released_on_drop() {
        let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let first = EventSlot::acquire(Arc::clone(&active), 1).expect("first slot");
        assert!(EventSlot::acquire(Arc::clone(&active), 1).is_none());
        drop(first);
        assert!(EventSlot::acquire(Arc::clone(&active), 1).is_some());
    }

    #[tokio::test]
    async fn events_require_authentication() {
        let state = test_state();
        let app = router(state);
        let request = HttpRequest::builder()
            .uri("/api/v1/events")
            .body(Body::empty())
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    /// Live SSE integration test: receive a published inbound event over a
    /// real socket, then verify the connection budget rejects a second
    /// stream while the first is still open.
    #[tokio::test]
    async fn streams_inbound_events_and_enforces_connection_cap() {
        use anymail_smtp::InboundEvent;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (tx, _) = tokio::sync::broadcast::channel(8);
        let mut state = test_state().with_events(tx.clone());
        state.config = Arc::new(ApiConfig {
            max_event_connections: 1,
            event_heartbeat_secs: 30,
            ..(*state.config).clone()
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router(state)).await.unwrap();
        });

        let mut first = tokio::net::TcpStream::connect(addr).await.unwrap();
        first
            .write_all(
                format!(
                    "GET /api/v1/events HTTP/1.1\r\nHost: {addr}\r\n\
                     Authorization: Bearer {TOKEN}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 1024];
        let headers_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !buffer.windows(4).any(|w| w == b"\r\n\r\n") {
            let read = tokio::time::timeout_at(headers_deadline, first.read(&mut chunk))
                .await
                .expect("headers timeout")
                .unwrap();
            assert!(read > 0, "connection closed before headers");
            buffer.extend_from_slice(&chunk[..read]);
        }
        let headers = String::from_utf8_lossy(&buffer);
        assert!(headers.starts_with("HTTP/1.1 200"), "{headers}");
        assert!(headers.contains("text/event-stream"), "{headers}");

        // A second stream exceeds the configured cap of one.
        let mut second = tokio::net::TcpStream::connect(addr).await.unwrap();
        second
            .write_all(
                format!(
                    "GET /api/v1/events HTTP/1.1\r\nHost: {addr}\r\n\
                     Authorization: Bearer {TOKEN}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut second_buffer = [0u8; 1024];
        let read = tokio::time::timeout(Duration::from_secs(5), second.read(&mut second_buffer))
            .await
            .expect("second response timeout")
            .unwrap();
        let response = String::from_utf8_lossy(&second_buffer[..read]);
        assert!(response.starts_with("HTTP/1.1 503"), "{response}");

        // Publishing one event reaches the live stream.
        tx.send(InboundEvent {
            message_id: 42,
            mailbox: "alice@example.com".into(),
            sender: "bob@remote.org".into(),
            subject: "hello".into(),
            size: 10,
            received_at: 1,
        })
        .unwrap();

        let event_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if String::from_utf8_lossy(&buffer).contains("event: message") {
                break;
            }
            let read = tokio::time::timeout_at(event_deadline, first.read(&mut chunk))
                .await
                .expect("event timeout")
                .unwrap();
            assert!(read > 0, "connection closed before the event arrived");
            buffer.extend_from_slice(&chunk[..read]);
        }
        let stream = String::from_utf8_lossy(&buffer);
        assert!(stream.contains("alice@example.com"), "{stream}");
        assert!(stream.contains("\"message_id\":42"), "{stream}");
    }

    fn seed_account(state: &ApiState, account: &str, password: &str) {
        use argon2::password_hash::SaltString;
        use argon2::{Argon2, PasswordHasher};
        let salt = SaltString::from_b64("c2FsdC1mb3ItdGVzdA").unwrap();
        let hash = Argon2::default()
            .hash_password(password.as_bytes(), &salt)
            .unwrap()
            .to_string();
        state.db.upsert_account(account, &hash).unwrap();
    }

    async fn login(
        app: &Router,
        account: &str,
        password: &str,
    ) -> (StatusCode, Option<String>, Option<String>) {
        let body = format!(r#"{{"account":"{account}","password":"{password}"}}"#);
        let request = HttpRequest::builder()
            .method("POST")
            .uri("/api/v1/session")
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let cookie = response
            .headers()
            .get(header::SET_COOKIE)
            .and_then(|value| value.to_str().ok())
            .map(|value| value.split(';').next().unwrap_or_default().to_owned());
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        let csrf = json["csrf_token"].as_str().map(str::to_owned);
        (status, cookie, csrf)
    }

    #[tokio::test]
    async fn session_login_csrf_logout_flow() {
        let state = test_state();
        seed_account(&state, "alice@example.com", "correct-horse");
        let app = router(state.clone());

        let (status, cookie, _csrf) = login(&app, "alice@example.com", "wrong").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(cookie.is_none());

        let (status, cookie, csrf) = login(&app, "alice@example.com", "correct-horse").await;
        assert_eq!(status, StatusCode::OK);
        let cookie = cookie.expect("cookie");
        assert!(cookie.starts_with("anymail_session="));
        let csrf = csrf.expect("csrf token");

        // Safe request with the cookie only.
        let request = HttpRequest::builder()
            .uri("/api/v1/outbound/00000000-0000-0000-0000-000000000000")
            .header("cookie", &cookie)
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);

        // Unsafe request without CSRF is rejected.
        let body = multipart_body(&basic_parts());
        let without_csrf = HttpRequest::builder()
            .method("POST")
            .uri("/api/v1/messages")
            .header("cookie", &cookie)
            .header(
                "content-type",
                format!("multipart/form-data; boundary={}", boundary()),
            )
            .body(Body::from(body.clone()))
            .unwrap();
        let response = app.clone().oneshot(without_csrf).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let with_csrf = HttpRequest::builder()
            .method("POST")
            .uri("/api/v1/messages")
            .header("cookie", &cookie)
            .header("x-csrf-token", &csrf)
            .header(
                "content-type",
                format!("multipart/form-data; boundary={}", boundary()),
            )
            .body(Body::from(body))
            .unwrap();
        let response = app.clone().oneshot(with_csrf).await.unwrap();
        assert_eq!(response.status(), StatusCode::ACCEPTED);

        // Logout invalidates the session server-side.
        let logout = HttpRequest::builder()
            .method("DELETE")
            .uri("/api/v1/session")
            .header("cookie", &cookie)
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(logout).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let request = HttpRequest::builder()
            .uri("/api/v1/outbound/00000000-0000-0000-0000-000000000000")
            .header("cookie", &cookie)
            .body(Body::empty())
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn cors_is_exact_and_security_headers_are_present() {
        let mut state = test_state();
        state.config = Arc::new(ApiConfig {
            cors_origins: vec!["https://app.example.com".into()],
            ..(*state.config).clone()
        });
        let app = router(state);

        let preflight = HttpRequest::builder()
            .method("OPTIONS")
            .uri("/api/v1/messages")
            .header("origin", "https://app.example.com")
            .header("access-control-request-method", "POST")
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(preflight).await.unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            response
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .unwrap(),
            "https://app.example.com"
        );
        assert_eq!(
            response
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_CREDENTIALS)
                .unwrap(),
            "true"
        );
        assert_eq!(
            response.headers().get("x-content-type-options").unwrap(),
            "nosniff"
        );

        let denied = HttpRequest::builder()
            .method("OPTIONS")
            .uri("/api/v1/messages")
            .header("origin", "https://evil.example")
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(denied).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(response
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .is_none());

        // Real responses echo the allowed origin, including auth failures.
        let request = HttpRequest::builder()
            .uri("/api/v1/outbound/abc")
            .header("origin", "https://app.example.com")
            .body(Body::empty())
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            response
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .unwrap(),
            "https://app.example.com"
        );
        assert_eq!(response.headers().get("x-frame-options").unwrap(), "DENY");
        assert!(response.headers().get("content-security-policy").is_some());
    }

    fn ops_request(method: &str, uri: &str, body: Option<Value>) -> HttpRequest<Body> {
        let mut builder = HttpRequest::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {TOKEN}"));
        let body = match body {
            Some(value) => {
                builder = builder.header("content-type", "application/json");
                Body::from(value.to_string())
            }
            None => Body::empty(),
        };
        builder.body(body).unwrap()
    }

    #[tokio::test]
    async fn ops_config_requires_bearer_and_never_leaks_tokens() {
        let state = test_state();
        seed_account(&state, "alice@example.com", "correct-horse");
        let app_config = anymail_core::AnyMailConfig {
            api: (*state.config).clone(),
            ..Default::default()
        };
        let state = state.with_app_config(app_config);
        let app = router(state);

        let response = app
            .clone()
            .oneshot(ops_request("GET", "/_ops/config", None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(!body.contains(TOKEN), "token leaked: {body}");
        assert!(body.contains("\"token_count\":1"), "{body}");
        assert!(body.contains("\"backend\""), "{body}");

        // A browser session is not allowed to reach operator endpoints.
        let (_, cookie, _) = login(&app, "alice@example.com", "correct-horse").await;
        let request = HttpRequest::builder()
            .uri("/_ops/config")
            .header("cookie", cookie.unwrap())
            .body(Body::empty())
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn ops_retry_and_purge_manage_dead_batches() {
        let state = test_state();
        let app = router(state.clone());
        let row = state
            .db
            .enqueue_raw(
                "you@example.com",
                &["a@remote.org".into()],
                b"From: you@example.com\r\n\r\nbody\r\n",
            )
            .await
            .unwrap();
        let batch_id = state.db.batch_id_for_row(row).unwrap().unwrap();
        state
            .db
            .claim_due(10, Duration::from_secs(60))
            .await
            .unwrap();
        state.db.mark_dead(row, "550 no such user").await.unwrap();

        let response = app
            .clone()
            .oneshot(ops_request(
                "POST",
                "/_ops/queue/retry",
                Some(json!({ "batch_id": batch_id })),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["retried"], 1);
        assert_eq!(
            state.db.outbound_batch(&batch_id).unwrap().unwrap().pending,
            1
        );

        // Kill it again, then purge all dead rows.
        state
            .db
            .claim_due(10, Duration::from_secs(60))
            .await
            .unwrap();
        state.db.mark_dead(row, "550 again").await.unwrap();
        let response = app
            .oneshot(ops_request("POST", "/_ops/queue/purge", Some(json!({}))))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["purged"], 1);
    }

    #[tokio::test]
    async fn ops_metrics_renders_the_registry() {
        use crate::metrics::Metrics;
        use anymail_core::{build_sender, AnyMailConfig, QueueWorker};

        let state = test_state();
        let mut config = AnyMailConfig::default();
        config.send.direct.dkim_selector = None;
        #[cfg(feature = "backend-directmail")]
        {
            config.send.backend = anymail_core::SendBackend::DirectMail;
            config.send.directmail.token = Some("test-token".into());
        }
        let sender = build_sender(&config).expect("sender");
        let worker = Arc::new(QueueWorker::new(
            Arc::clone(&state.db),
            Arc::new(sender),
            config.queue.clone(),
        ));
        let state = state.with_runtime(Metrics::new().unwrap(), worker);
        let app = router(state);

        let response = app
            .oneshot(ops_request("GET", "/_ops/metrics", None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body = String::from_utf8_lossy(&bytes);
        assert!(body.contains("anymail_queue_pending"), "{body}");
    }
}
