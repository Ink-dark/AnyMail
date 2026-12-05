# AnyMail DirectMail relay

Thin sender sidecar that wraps the official Aliyun DirectMail **Python** SDK.
The Rust workspace no longer compiles the native DirectMail wrapper because
the C/C++ SDK lacks advanced-attachment support.

## Why a separate service

- The Python SDK supports `SingleSendMail` attachments today.
- Keeping the Rust binary on the direct backend removes the OpenSSL / FFI
  build dependency from the mail server.
- The service is deliberately thin: it accepts a complete RFC 5322 message,
  submits it, and returns a three-state result. Queue, storage, retries and
  bounce/DSN handling stay in Rust.

## Wiring to AnyMail

Build the Rust binary with the DirectMail backend:

```bash
cargo build --release --no-default-features --features backend-directmail
```

```toml
[send]
backend = "directmail"

[send.directmail]
service_url = "http://127.0.0.1:8081/v1/send"
token = "change-me"      # required, must equal RELAY_TOKEN
from_alias = "noreply"
region = "cn-hangzhou"
timeout_secs = 30
```

The Rust side refuses to start when `token` is missing, and rejects plain
`http://` URLs unless the host is loopback.

## Security defaults (P0-3)

| Control | Behaviour |
| --- | --- |
| Authentication | `RELAY_TOKEN` required; requests fail closed (503) when unset |
| Bind address | `127.0.0.1` by default; `DM_BIND_HOST=0.0.0.0` only behind TLS/mTLS |
| Sender allowlist | `DM_ALLOWED_SENDERS` required; empty rejects every send |
| From spoofing | the visible `From:` header must equal `envelope_from` |
| Rate limiting | `DM_RATE_LIMIT_PER_MINUTE` per client IP (default 30) |
| Body limits | `DM_MAX_BODY_BYTES` request body, `DM_MAX_RAW_BYTES` decoded MIME |
| Attachments | `DM_MAX_ATTACHMENTS` parts per message |
| Credentials | `ALIBABA_CLOUD_ACCESS_KEY_ID/SECRET` read from env only |

## Configuration

| Variable | Required | Description |
| --- | --- | --- |
| `RELAY_TOKEN` | yes | Bearer token; empty disables sending |
| `DM_ALLOWED_SENDERS` | yes | Comma-separated addresses or domains |
| `ALIBABA_CLOUD_ACCESS_KEY_ID` | yes | AccessKey ID |
| `ALIBABA_CLOUD_ACCESS_KEY_SECRET` | yes | AccessKey secret |
| `DM_ENDPOINT` | no | Defaults to `dm.aliyuncs.com` |
| `DM_REGION` | no | Region id passed to the SDK |
| `DM_FROM_ALIAS` | no | Default display name |
| `DM_MAX_RAW_BYTES` | no | Decoded MIME limit, default 10 MiB |
| `DM_MAX_BODY_BYTES` | no | HTTP request-body limit, default 32 MiB |
| `DM_MAX_ATTACHMENTS` | no | Attachment part limit, default 50 |
| `DM_RATE_LIMIT_PER_MINUTE` | no | Per-IP limit, default 30 |
| `DM_BIND_HOST` | no | Listen address, default `127.0.0.1` |
| `PORT` | no | Listen port, default 8081 |
| `DM_SKIP_REGION_CHECK` | no | `1` disables the `/healthz` TCP probe |

## API

`POST /v1/send` (requires `Authorization: Bearer $RELAY_TOKEN`):

```json
{
  "trace_id": "01J9...",
  "idempotency_key": "<batch_id>:<recipient>",
  "envelope_from": "alice@example.com",
  "recipients": ["bob@remote.org"],
  "raw_mime_b64": "<complete RFC 5322 message, base64>",
  "from_alias": "noreply",
  "region": "cn-hangzhou"
}
```

The service forwards the complete message (attachments included) and answers
with one of three states:

```json
{"status":"ok","code":"OK","retry_after_ms":null,
 "provider_message_id":"env-id","request_id":"request-id","trace_id":"01J9..."}
```

```json
{"status":"retryable","code":"Throttling.User","retry_after_ms":1500,
 "provider_message_id":null,"trace_id":"01J9..."}
```

```json
{"status":"permanent","code":"InvalidMailAddress","retry_after_ms":null,
 "provider_message_id":null,"trace_id":"01J9..."}
```

Results with `status=ok` or `permanent` are cached by `idempotency_key` for
24 hours, so a retried HTTP request cannot send twice. `retryable` results are
not cached. Request-integrity failures use normal HTTP errors instead:

| HTTP | code | Meaning |
| --- | --- | --- |
| 400 | `INVALID_REQUEST` | bad JSON/base64 |
| 401 | `UNAUTHENTICATED` | missing/wrong relay token |
| 413 | `PAYLOAD_TOO_LARGE` | body or raw MIME limit |
| 422 | `FROM_NOT_ALLOWED` / `FROM_MISMATCH` / `ATTACHMENT_LIMIT` | rejected content |
| 429 | `RATE_LIMITED` | per-IP limit, `Retry-After` set |
| 503 | `RELAY_NOT_CONFIGURED` | token or allowlist missing |

`GET /healthz` reports SDK availability, credential presence, token/allowlist
configuration and region reachability. It returns 200 only when all of them
hold; the Rust process mirrors this into `/status/ready` and
`status.send.sidecar_reachable`.

## Run

```bash
cd services/directmail
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
RELAY_TOKEN=... DM_ALLOWED_SENDERS=example.com uvicorn app:app --host 127.0.0.1 --port 8081
```

## Tests

```bash
pip install -r requirements.txt httpx pytest
python -m pytest tests -q
```
