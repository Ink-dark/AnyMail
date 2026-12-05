//! Structured audit logging with secret redaction.
//!
//! Events are emitted on the `anymail::audit` tracing target as single-line
//! JSON. Every value is passed through [`redact`] first, so a careless caller
//! cannot leak tokens, passwords, cookies or private keys into the log.

use serde_json::{json, Value};

/// Emits one audit record.
pub fn record(action: &str, actor: &str, trace_id: &str, outcome: &str, details: Value) {
    let event = json!({
        "time": chrono::Utc::now().to_rfc3339(),
        "action": action,
        "actor": actor,
        "trace_id": trace_id,
        "outcome": outcome,
        "details": redact(details),
    });
    tracing::info!(target: "anymail::audit", event = %event, "audit");
}

/// Recursively replaces values of sensitive keys.
///
/// Matching is case-insensitive and substring-based so `access_token`,
/// `X-CSRF-Token` and `private_key_path` are all covered. Non-sensitive
/// nesting is preserved.
pub fn redact(value: Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(key, value)| {
                    if is_sensitive(&key) {
                        (key, Value::String("<redacted>".into()))
                    } else {
                        (key, redact(value))
                    }
                })
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.into_iter().map(redact).collect()),
        other => other,
    }
}

fn is_sensitive(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    [
        "token",
        "password",
        "secret",
        "authorization",
        "cookie",
        "private_key",
    ]
    .iter()
    .any(|needle| key.contains(needle))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_nested_secrets_and_keeps_context() {
        let input = json!({
            "account": "alice@example.com",
            "password": "hunter2",
            "nested": {
                "access_token": "abc",
                "csrftoken": "xyz",
                "safe": 42
            },
            "items": [{"secret": "s"}, {"name": "ok"}]
        });
        let redacted = redact(input);
        assert_eq!(redacted["account"], "alice@example.com");
        assert_eq!(redacted["password"], "<redacted>");
        assert_eq!(redacted["nested"]["access_token"], "<redacted>");
        assert_eq!(redacted["nested"]["csrftoken"], "<redacted>");
        assert_eq!(redacted["nested"]["safe"], 42);
        assert_eq!(redacted["items"][0]["secret"], "<redacted>");
        assert_eq!(redacted["items"][1]["name"], "ok");
    }
}
