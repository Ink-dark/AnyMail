# AnyMail DirectMail relay

Standalone sender that uses the official Aliyun DirectMail **Python** SDK.
The Rust workspace no longer compiles the native DirectMail wrapper because
the C/C++ SDK lacks advanced-attachment support.

## Why a separate service

- The Python SDK supports `SingleSendMail` attachments today.
- Keeping the Rust binary on the direct backend removes the OpenSSL / FFI
  build dependency from the mail server.
- The native wrapper in `anymail-send/src/directmail.rs` and the
  `aliyun-dm*` crates remain in the repository for a future native port.

## Wiring to AnyMail

Build the Rust binary with the DirectMail backend, which calls this service
over HTTP instead of linking the C SDK:

```bash
cargo build --release --no-default-features --features backend-directmail
```

```toml
[send]
backend = "directmail"

[send.directmail]
service_url = "http://127.0.0.1:8081/send"
# token = "..."        # must equal RELAY_TOKEN
from_alias = "noreply"
timeout_secs = 30
```

## Configuration

| Variable | Required | Description |
| --- | --- | --- |
| `ALIBABA_CLOUD_ACCESS_KEY_ID` | yes | AccessKey ID |
| `ALIBABA_CLOUD_ACCESS_KEY_SECRET` | yes | AccessKey secret |
| `DM_ENDPOINT` | no | Defaults to `dm.aliyuncs.com` |
| `DM_REGION` | no | Region id passed to the SDK |
| `DM_FROM_ALIAS` | no | Default display name |
| `RELAY_TOKEN` | no | When set, callers must send `Authorization: Bearer <token>` |
| `DM_MAX_RAW_BYTES` | no | Raw message limit, default 10 MiB |
| `PORT` | no | Listen port, default 8081 |

Sender addresses must be verified in the DirectMail console. Advanced
attachments may require enabling the feature for the account.

## Run

```bash
cd services/directmail
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
uvicorn app:app --host 0.0.0.0 --port 8081
```

## API

`POST /send`

```json
{
  "from": "noreply@example.com",
  "to": ["alice@example.org"],
  "raw_b64": "<base64 of the RFC 5322 message>"
}
```

Alternatively provide `subject`, `text`, `html` and
`attachments: [{"filename": "a.pdf", "content_b64": "..."}]`.

The raw form is preferred for queued mail: the service extracts text, HTML
and attachment parts, so submitted MIME is preserved without teaching the
Rust server about the DirectMail schema.

`GET /healthz` reports whether the SDK import succeeded.

## Response

```json
{"message_id": "env-id", "request_id": "request-id"}
```

SDK failures return `502`; authentication failures return `401`.
