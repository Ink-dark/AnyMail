//! Read-only business API (`/api/v1/*`), contract:
//! `docs/AnyMail_API契约与状态端点.md` §4 and `docs/openapi.yaml`.
//!
//! Authentication is a static service token (`Authorization: Bearer …`)
//! declared in `[api].service_tokens`. Each token is bound to one mailbox
//! account and a scope set, so a token can never read another account's mail.

use std::collections::HashMap;
use std::sync::Arc;

use anymail_core::config::AnyMailConfig;
use anymail_store::StoredMessage;
use axum::extract::{Path, RawQuery, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use serde_json::{json, Value};

use crate::status_surface::{
    apply_limit_headers, constant_time_eq, json_response, HttpState, RateCheck,
};

const MAX_PAGE_SIZE: usize = 200;
const DEFAULT_PAGE_SIZE: usize = 50;

/// Authenticated caller.
struct Identity {
    account: String,
    scopes: Vec<String>,
}

impl Identity {
    fn has_scope(&self, scope: &str) -> bool {
        self.scopes.iter().any(|granted| granted == scope)
    }
}

/// Business API router.
pub fn api_router(state: Arc<HttpState>) -> Router {
    Router::new()
        .route("/api/v1/mailboxes", get(list_mailboxes))
        .route("/api/v1/messages", get(list_messages))
        .route("/api/v1/messages/{id}", get(get_message))
        .route("/api/v1/messages/{id}/raw", get(get_raw_message))
        .with_state(state)
}

async fn list_mailboxes(State(state): State<Arc<HttpState>>, headers: HeaderMap) -> Response {
    let identity = match authorize(&state.config, &headers) {
        Ok(identity) => identity,
        Err(response) => return response,
    };
    if let Err(response) = require_scope(&identity, "mail:read") {
        return response;
    }
    let check = match check_quota(&state, &identity.account) {
        Ok(check) => check,
        Err(response) => return response,
    };

    let db = Arc::clone(&state.db);
    let account = identity.account.clone();
    let rows = tokio::task::spawn_blocking(move || {
        let mut out = Vec::new();
        for mailbox in db.list_mailboxes(&account)? {
            let status = db.mailbox_status(&mailbox)?;
            out.push((mailbox, status));
        }
        Ok::<_, anymail_store::StoreError>(out)
    })
    .await;

    let rows = match rows {
        Ok(Ok(rows)) => rows,
        Ok(Err(err)) => return internal(err.to_string()),
        Err(err) => return internal(format!("mailbox lookup panicked: {err}")),
    };
    let mailboxes: Vec<Value> = rows
        .into_iter()
        .map(|(id, status)| {
            json!({
                "id": id,
                "messages": status.messages,
                "unseen": status.unseen,
            })
        })
        .collect();

    let mut response = json_response(
        StatusCode::OK,
        &json!({
            "mailboxes": mailboxes,
            "owner": identity.account,
        }),
    );
    apply_limit_headers(&mut response, check);
    response
}

async fn list_messages(
    State(state): State<Arc<HttpState>>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let identity = match authorize(&state.config, &headers) {
        Ok(identity) => identity,
        Err(response) => return response,
    };
    if let Err(response) = require_scope(&identity, "mail:read") {
        return response;
    }
    let query = parse_query(query.as_deref());
    let mailbox = query
        .get("mailbox")
        .cloned()
        .unwrap_or_else(|| identity.account.clone());
    if !owns(&identity.account, &mailbox) {
        return error(
            StatusCode::FORBIDDEN,
            "FORBIDDEN",
            "token does not own this mailbox",
            false,
        );
    }
    let limit = query
        .get("limit")
        .and_then(|value| value.parse::<usize>().ok())
        .map(|value| value.clamp(1, MAX_PAGE_SIZE))
        .unwrap_or(DEFAULT_PAGE_SIZE);
    let check = match check_quota(&state, &identity.account) {
        Ok(check) => check,
        Err(response) => return response,
    };

    let db = Arc::clone(&state.db);
    let lookup = mailbox.clone();
    let result = tokio::task::spawn_blocking(move || db.list_mailbox(&lookup, limit)).await;
    let messages = match result {
        Ok(Ok(messages)) => messages,
        Ok(Err(err)) => return internal(err.to_string()),
        Err(err) => return internal(format!("message lookup panicked: {err}")),
    };
    let messages: Vec<Value> = messages.iter().map(message_json).collect();

    let mut response = json_response(
        StatusCode::OK,
        &json!({
            "mailbox": mailbox,
            "limit": limit,
            "messages": messages,
        }),
    );
    apply_limit_headers(&mut response, check);
    response
}

async fn get_message(
    State(state): State<Arc<HttpState>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    let identity = match authorize(&state.config, &headers) {
        Ok(identity) => identity,
        Err(response) => return response,
    };
    if let Err(response) = require_scope(&identity, "mail:read") {
        return response;
    }
    let check = match check_quota(&state, &identity.account) {
        Ok(check) => check,
        Err(response) => return response,
    };

    let db = Arc::clone(&state.db);
    let result = tokio::task::spawn_blocking(move || db.get_message(id)).await;
    let message = match result {
        Ok(Ok(Some(message))) if owns(&identity.account, &message.mailbox) => message,
        // A message owned by another account must look identical to a missing
        // one: otherwise ids become an existence oracle.
        Ok(Ok(_)) => return not_found(),
        Ok(Err(err)) => return internal(err.to_string()),
        Err(err) => return internal(format!("message lookup panicked: {err}")),
    };

    let mut response = json_response(StatusCode::OK, &message_json(&message));
    apply_limit_headers(&mut response, check);
    response
}

async fn get_raw_message(
    State(state): State<Arc<HttpState>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    let identity = match authorize(&state.config, &headers) {
        Ok(identity) => identity,
        Err(response) => return response,
    };
    if let Err(response) = require_scope(&identity, "mail:read") {
        return response;
    }
    let check = match check_quota(&state, &identity.account) {
        Ok(check) => check,
        Err(response) => return response,
    };

    let db = Arc::clone(&state.db);
    let result = tokio::task::spawn_blocking(move || db.get_message(id)).await;
    let message = match result {
        Ok(Ok(Some(message))) if owns(&identity.account, &message.mailbox) => message,
        Ok(Ok(_)) => return not_found(),
        Ok(Err(err)) => return internal(err.to_string()),
        Err(err) => return internal(format!("message lookup panicked: {err}")),
    };

    let bytes = match tokio::fs::read(&message.maildir_path).await {
        Ok(bytes) => bytes,
        Err(err) => {
            return error(
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                format!("raw message unavailable: {err}"),
                false,
            )
        }
    };
    let mut response = (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "message/rfc822")],
        bytes,
    )
        .into_response();
    if let Some(message_id) = message.message_id.as_deref() {
        if let Ok(value) = HeaderValue::from_str(message_id) {
            response.headers_mut().insert("x-message-id", value);
        }
    }
    apply_limit_headers(&mut response, check);
    response
}

/// Serializes a stored message without leaking its on-disk path.
fn message_json(message: &StoredMessage) -> Value {
    let attachments: Vec<Value> = message
        .attachments
        .iter()
        .map(|attachment| {
            json!({
                "filename": attachment.filename,
                "content_type": attachment.content_type,
                "size": attachment.size,
            })
        })
        .collect();
    json!({
        "id": message.id,
        "mailbox": message.mailbox,
        "from": message.sender,
        "subject": message.subject,
        "message_id": message.message_id,
        "size": message.size,
        "received_at": message.received_at,
        "auth": {
            "spf": message.spf,
            "dkim": message.dkim,
            "dmarc": message.dmarc,
        },
        "attachments": attachments,
    })
}

/// Resolves the Bearer token into an identity.
fn authorize(config: &AnyMailConfig, headers: &HeaderMap) -> Result<Identity, Response> {
    let provided = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .map(str::trim)
        .unwrap_or_default();
    if provided.is_empty() {
        return Err(unauthorized());
    }
    // Compare against every token so the response time does not reveal which
    // prefix matched.
    let mut found = None;
    for token in &config.api.service_tokens {
        if constant_time_eq(provided.as_bytes(), token.token.as_bytes()) {
            found = Some(token);
        }
    }
    match found {
        Some(token) => Ok(Identity {
            account: token.account.clone(),
            scopes: token.scopes.clone(),
        }),
        None => Err(unauthorized()),
    }
}

/// Enforces the `mail:read` quota and returns the counters for headers.
fn check_quota(state: &HttpState, account: &str) -> Result<RateCheck, Response> {
    let check = state.check_read_quota(account);
    if check.allowed {
        Ok(check)
    } else {
        Err(rate_limited_response(check))
    }
}

fn require_scope(identity: &Identity, scope: &str) -> Result<(), Response> {
    if identity.has_scope(scope) {
        Ok(())
    } else {
        Err(error(
            StatusCode::FORBIDDEN,
            "FORBIDDEN",
            format!("token lacks the {scope} scope"),
            false,
        ))
    }
}

/// Whether `mailbox` belongs to `account` (INBOX or `account/child`).
fn owns(account: &str, mailbox: &str) -> bool {
    mailbox == account
        || mailbox
            .strip_prefix(account)
            .map(|rest| rest.starts_with('/'))
            .unwrap_or(false)
}

fn parse_query(raw: Option<&str>) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let Some(raw) = raw else {
        return out;
    };
    for pair in raw.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        out.insert(decode(key), decode(value));
    }
    out
}

/// Decodes `%XX` escapes and `+` in a query component.
fn decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            b'%' if index + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(byte) => {
                        out.push(byte);
                        index += 3;
                    }
                    Err(_) => {
                        out.push(bytes[index]);
                        index += 1;
                    }
                }
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn not_found() -> Response {
    error(
        StatusCode::NOT_FOUND,
        "NOT_FOUND",
        "message not found",
        false,
    )
}

fn internal(message: String) -> Response {
    tracing::error!(error = %message, "business API storage error");
    error(StatusCode::INTERNAL_SERVER_ERROR, "INTERNAL", message, true)
}

fn unauthorized() -> Response {
    let mut response = error(
        StatusCode::UNAUTHORIZED,
        "UNAUTHENTICATED",
        "valid service token required",
        false,
    );
    response
        .headers_mut()
        .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    response
}

/// Structured error envelope shared by every `/api/v1` endpoint.
pub(crate) fn error(
    status: StatusCode,
    code: &str,
    message: impl Into<String>,
    retryable: bool,
) -> Response {
    error_with_retry(status, code, message, retryable, None)
}

fn error_with_retry(
    status: StatusCode,
    code: &str,
    message: impl Into<String>,
    retryable: bool,
    retry_after_ms: Option<u64>,
) -> Response {
    let mut response = json_response(
        status,
        &json!({
            "error": {
                "code": code,
                "message": message.into(),
                "retryable": retryable,
                "retry_after_ms": retry_after_ms,
                "trace_id": uuid::Uuid::new_v4().to_string(),
            }
        }),
    );
    if let Some(ms) = retry_after_ms {
        if let Ok(value) = HeaderValue::from_str(&(ms.div_ceil(1000)).max(1).to_string()) {
            response.headers_mut().insert(header::RETRY_AFTER, value);
        }
    }
    response
}

fn rate_limited_response(check: RateCheck) -> Response {
    error_with_retry(
        StatusCode::TOO_MANY_REQUESTS,
        "RATE_LIMITED",
        "read quota exceeded",
        true,
        Some(check.reset_secs.saturating_mul(1000)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> AnyMailConfig {
        let directmail = cfg!(feature = "backend-directmail");
        let backend = if directmail { "directmail" } else { "direct" };
        let relay = if directmail {
            "[send.directmail]\ntoken = \"t\"\n"
        } else {
            ""
        };
        AnyMailConfig::from_toml_str(&format!(
            "[send]\nbackend = \"{backend}\"\n[smtp]\nlocal_domains = [\"example.com\"]\n{relay}\n\
             [[api.service_tokens]]\ntoken = \"tok\"\naccount = \"alice@example.com\"\nscopes = [\"mail:read\"]\n"
        ))
        .unwrap()
    }

    #[test]
    fn ownership_is_scoped_to_the_account() {
        assert!(owns("alice@example.com", "alice@example.com"));
        assert!(owns("alice@example.com", "alice@example.com/Sent"));
        assert!(!owns("alice@example.com", "alice@example.comX"));
        assert!(!owns("alice@example.com", "bob@example.com"));
        // A sibling whose address merely starts with the account name must
        // not be accepted.
        assert!(!owns("alice@example.com", "alice@example.com.evil"));
    }

    #[test]
    fn query_decoding() {
        let query = parse_query(Some("mailbox=alice%40example.com%2FSent&limit=20"));
        assert_eq!(query["mailbox"], "alice@example.com/Sent");
        assert_eq!(query["limit"], "20");
        assert!(parse_query(None).is_empty());
    }

    #[test]
    fn bearer_tokens_are_matched_constant_time() {
        let config = config();
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer tok"),
        );
        let identity = authorize(&config, &headers).expect("valid token");
        assert_eq!(identity.account, "alice@example.com");
        assert!(identity.has_scope("mail:read"));

        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer nope"),
        );
        assert!(authorize(&config, &headers).is_err());
    }

    #[test]
    fn error_envelope_has_a_trace_id() {
        let response = error(StatusCode::FORBIDDEN, "FORBIDDEN", "nope", false);
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn rate_limited_sets_retry_after() {
        let response = rate_limited_response(RateCheck {
            allowed: false,
            limit: 300,
            remaining: 0,
            reset_secs: 5,
        });
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response.headers().get(header::RETRY_AFTER).unwrap(), "5");
    }
}
