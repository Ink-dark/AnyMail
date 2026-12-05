"""Standalone Aliyun DirectMail sending sidecar.

AnyMail no longer compiles the native DirectMail wrapper: the upstream C/C++
SDK does not support advanced attachments. This thin service wraps the official
Python SDK and exposes the contract documented in
``docs/AnyMail_架构演进与生产上线.md`` §3:

* ``POST /v1/send`` accepts a complete RFC 5322 message (``raw_mime_b64``) plus
  an idempotency key and answers with a three-state result
  (``ok`` / ``retryable`` / ``permanent``).
* ``GET /healthz`` reports SDK credentials and region reachability so the Rust
  process can drive ``/status/ready`` and ``status.send.sidecar_reachable``.

Security posture (P0-3):

* ``RELAY_TOKEN`` is mandatory; requests fail closed when it is missing.
* The listener binds ``127.0.0.1`` by default (see ``__main__`` / Dockerfile).
* ``DM_ALLOWED_SENDERS`` is a mandatory allowlist of addresses/domains.
* Per-client-IP rate limiting, request-body limits and raw-message limits.
* The visible ``From:`` header must match the envelope sender.

The service never touches the database; the Rust queue owns all state.
"""

from __future__ import annotations

import base64
import binascii
import email
import email.policy
import hmac
import json
import os
import re
import socket
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

try:  # Imported lazily so /healthz works without the SDK in dev containers.
    from alibabacloud_dm20151123 import models as dm_models
    from alibabacloud_dm20151123.client import Client as DmClient
    from alibabacloud_tea_openapi import models as open_api_models
except ImportError:  # pragma: no cover - reported by /healthz
    dm_models = None
    DmClient = None
    open_api_models = None


MIB = 1024 * 1024
IDEMPOTENCY_TTL_SECS = 24 * 60 * 60


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw)
    except ValueError:
        return default


@dataclass(frozen=True)
class RelayConfig:
    """Runtime configuration, read from the environment by default."""

    relay_token: str = ""
    allowed_senders: Tuple[str, ...] = ()
    max_raw_bytes: int = 10 * MIB
    max_body_bytes: int = 32 * MIB
    max_attachments: int = 50
    rate_limit_per_minute: int = 30
    endpoint: str = "dm.aliyuncs.com"
    region: Optional[str] = None
    from_alias: Optional[str] = None
    bind_host: str = "127.0.0.1"
    port: int = 8081
    skip_region_check: bool = False

    @classmethod
    def from_env(cls) -> "RelayConfig":
        senders = tuple(
            part.strip()
            for part in os.environ.get("DM_ALLOWED_SENDERS", "").split(",")
            if part.strip()
        )
        return cls(
            relay_token=os.environ.get("RELAY_TOKEN", "").strip(),
            allowed_senders=senders,
            max_raw_bytes=_env_int("DM_MAX_RAW_BYTES", 10 * MIB),
            max_body_bytes=_env_int("DM_MAX_BODY_BYTES", 32 * MIB),
            max_attachments=_env_int("DM_MAX_ATTACHMENTS", 50),
            rate_limit_per_minute=_env_int("DM_RATE_LIMIT_PER_MINUTE", 30),
            endpoint=os.environ.get("DM_ENDPOINT", "dm.aliyuncs.com"),
            region=os.environ.get("DM_REGION") or None,
            from_alias=os.environ.get("DM_FROM_ALIAS") or None,
            bind_host=os.environ.get("DM_BIND_HOST", "127.0.0.1"),
            port=_env_int("PORT", 8081),
            skip_region_check=os.environ.get("DM_SKIP_REGION_CHECK", "") == "1",
        )

    @property
    def credentials_configured(self) -> bool:
        return bool(
            os.environ.get("ALIBABA_CLOUD_ACCESS_KEY_ID")
            and os.environ.get("ALIBABA_CLOUD_ACCESS_KEY_SECRET")
        )


# ---------------------------------------------------------------------------
# Request / response models
# ---------------------------------------------------------------------------


class SendRequest(BaseModel):
    trace_id: Optional[str] = None
    idempotency_key: str = Field(..., min_length=1, max_length=512)
    envelope_from: str = Field(..., min_length=3, max_length=512)
    recipients: List[str] = Field(..., min_length=1, max_length=100)
    raw_mime_b64: str = Field(..., min_length=1)
    from_alias: Optional[str] = Field(default=None, max_length=128)
    region: Optional[str] = Field(default=None, max_length=64)


def _error(status: int, code: str, message: str, retryable: bool = False,
           retry_after_ms: Optional[int] = None, trace_id: Optional[str] = None) -> JSONResponse:
    payload = {
        "error": {
            "code": code,
            "message": message,
            "retryable": retryable,
            "retry_after_ms": retry_after_ms,
        }
    }
    if trace_id:
        payload["error"]["trace_id"] = trace_id
    headers = {}
    if retry_after_ms is not None:
        headers["Retry-After"] = str(max(1, (retry_after_ms + 999) // 1000))
    return JSONResponse(status_code=status, content=payload, headers=headers)


# ---------------------------------------------------------------------------
# Rate limiting and idempotency
# ---------------------------------------------------------------------------


class RateLimiter:
    """Fixed-window per-key limiter (single process, thread safe)."""

    def __init__(self, limit_per_minute: int, window_secs: float = 60.0) -> None:
        self.limit = max(0, limit_per_minute)
        self.window = window_secs
        self._lock = threading.Lock()
        self._buckets: Dict[str, Tuple[float, int]] = {}

    def check(self, key: str) -> Tuple[bool, int]:
        """Returns ``(allowed, retry_after_ms)``."""
        if self.limit == 0:
            return True, 0
        now = time.monotonic()
        with self._lock:
            started, count = self._buckets.get(key, (now, 0))
            if now - started >= self.window:
                self._buckets[key] = (now, 1)
                return True, 0
            if count >= self.limit:
                retry_after = int((self.window - (now - started)) * 1000)
                return False, max(1, retry_after)
            self._buckets[key] = (started, count + 1)
            return True, 0


class IdempotencyCache:
    """Caches terminal results by ``(idempotency_key)`` for 24 hours."""

    def __init__(self, ttl_secs: int = IDEMPOTENCY_TTL_SECS) -> None:
        self.ttl = ttl_secs
        self._lock = threading.Lock()
        self._entries: Dict[str, Tuple[float, dict]] = {}

    def get(self, key: str) -> Optional[dict]:
        now = time.time()
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                return None
            expires, payload = entry
            if expires <= now:
                self._entries.pop(key, None)
                return None
            return payload

    def put(self, key: str, payload: dict) -> None:
        now = time.time()
        with self._lock:
            if len(self._entries) > 10_000:
                self._entries = {
                    k: v for k, v in self._entries.items() if v[0] > now
                }
            self._entries[key] = (now + self.ttl, payload)


class _BodyTooLarge(Exception):
    pass


class BodySizeLimitMiddleware:
    """Rejects oversized request bodies before they are buffered in memory."""

    def __init__(self, app, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = {k.lower(): v for k, v in scope.get("headers", [])}
        declared = headers.get(b"content-length")
        if declared is not None:
            try:
                if int(declared) > self.max_bytes:
                    await _send_too_large(send)
                    return
            except ValueError:
                pass

        received = 0
        started = False

        async def limited_receive():
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    raise _BodyTooLarge
            return message

        async def tracking_send(message):
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, tracking_send)
        except _BodyTooLarge:
            if not started:
                await _send_too_large(send)


async def _send_too_large(send) -> None:
    body = json.dumps(
        {"error": {"code": "PAYLOAD_TOO_LARGE", "message": "request body too large",
                   "retryable": False, "retry_after_ms": None}}
    ).encode()
    await send({
        "type": "http.response.start",
        "status": 413,
        "headers": [(b"content-type", b"application/json")],
    })
    await send({"type": "http.response.body", "body": body})


# ---------------------------------------------------------------------------
# Message helpers
# ---------------------------------------------------------------------------


def _normalize_address(value: str) -> str:
    match = re.search(r"<([^>]+)>", value)
    return (match.group(1) if match else value).strip()


def _address_allowed(address: str, allowed: Tuple[str, ...]) -> bool:
    address = _normalize_address(address).lower()
    if "@" not in address:
        return False
    domain = address.rsplit("@", 1)[1]
    for rule in allowed:
        rule = rule.strip().lower()
        if not rule:
            continue
        if rule.startswith("@"):
            rule = rule[1:]
        if "@" in rule:
            if address == rule:
                return True
        elif address.rsplit("@", 1)[1] == rule:
            return True
    return False


def _parse_raw(raw: bytes) -> dict:
    message = email.message_from_bytes(raw, policy=email.policy.default)
    text: Optional[str] = None
    html: Optional[str] = None
    attachments: List[dict] = []
    for part in message.walk():
        if part.is_multipart():
            continue
        disposition = part.get_content_disposition()
        filename = part.get_filename()
        payload = part.get_payload(decode=True)
        if payload is None:
            continue
        if disposition == "attachment" or filename:
            attachments.append(
                {
                    "filename": filename or "attachment.bin",
                    "content_b64": base64.b64encode(payload).decode("ascii"),
                }
            )
            continue
        content_type = part.get_content_type()
        try:
            rendered = part.get_content()
        except (LookupError, UnicodeDecodeError):
            rendered = payload.decode("utf-8", errors="replace")
        if content_type == "text/plain" and text is None:
            text = rendered
        elif content_type == "text/html" and html is None:
            html = rendered
    return {
        "subject": str(message.get("Subject", "")),
        "from": _normalize_address(str(message.get("From", ""))),
        "text": text,
        "html": html,
        "attachments": attachments,
    }


# --- Aliyun error mapping ---------------------------------------------------

_RETRYABLE_CODES = {
    "Throttling",
    "Throttling.User",
    "Throttling.Api",
    "ServiceUnavailable",
    "InternalError",
    "RequestTimeout",
    "Timeout",
    "ServiceBusy",
}
_PERMANENT_CODES = {
    "InvalidMailAddress",
    "InvalidMailAddress.NotFound",
    "InvalidAccountName",
    "InvalidSubject",
    "InvalidBody",
    "InvalidAttachment",
    "InvalidParameter",
    "DomainNotVerified",
    "AccountNotVerified",
    "SendMailForbidden",
    "Forbidden",
    "QuotaExhausted",
    "QuotaExhausted.Daily",
    "QuotaExhausted.Monthly",
}


def classify_sdk_error(exc: Exception) -> Tuple[str, str, Optional[int]]:
    """Maps an SDK exception to ``(status, code, retry_after_ms)``."""
    code = str(getattr(exc, "code", "") or "")
    http_status = getattr(exc, "status_code", None)
    message = str(getattr(exc, "message", "") or exc)
    retry_after = getattr(exc, "retry_after_ms", None)
    if not isinstance(retry_after, int):
        retry_after = None

    if code in _RETRYABLE_CODES or "Throttling" in code:
        return "retryable", code or "THROTTLING", retry_after
    if code in _PERMANENT_CODES or code.startswith("Invalid") or code.startswith("Quota"):
        return "permanent", code or "PERMANENT", None
    if isinstance(http_status, int):
        if http_status == 429 or http_status >= 500:
            return "retryable", code or f"HTTP_{http_status}", retry_after
        if 400 <= http_status < 500:
            return "permanent", code or f"HTTP_{http_status}", None
    # Unknown failures (network, SDK bugs) are safer as retryable.
    if "timeout" in message.lower() or "timed out" in message.lower():
        return "retryable", code or "TIMEOUT", retry_after
    return "retryable", code or "UNKNOWN", retry_after


# ---------------------------------------------------------------------------
# SDK submission
# ---------------------------------------------------------------------------


def send_via_directmail(
    config: RelayConfig,
    envelope_from: str,
    recipients: List[str],
    parsed: dict,
    from_alias: Optional[str],
    region: Optional[str],
) -> dict:
    if DmClient is None or dm_models is None or open_api_models is None:
        raise RuntimeError("Aliyun DirectMail SDK is not installed")
    access_key_id = os.environ.get("ALIBABA_CLOUD_ACCESS_KEY_ID")
    access_key_secret = os.environ.get("ALIBABA_CLOUD_ACCESS_KEY_SECRET")
    if not access_key_id or not access_key_secret:
        raise RuntimeError("ALIBABA_CLOUD_ACCESS_KEY_ID / _SECRET are not configured")

    api_config = open_api_models.Config(
        access_key_id=access_key_id,
        access_key_secret=access_key_secret,
        endpoint=config.endpoint,
    )
    chosen_region = region or config.region
    if chosen_region:
        api_config.region_id = chosen_region
    client = DmClient(api_config)

    attachments = [
        dm_models.SingleSendMailRequestAttachments(
            file_name=item["filename"],
            file_content=item["content_b64"],
        )
        for item in parsed["attachments"]
    ]
    request = dm_models.SingleSendMailRequest(
        account_name=_normalize_address(envelope_from),
        address_type=1,
        reply_to_address=bool(from_alias),
        from_alias=from_alias or config.from_alias or None,
        to_address=",".join(_normalize_address(address) for address in recipients),
        subject=parsed["subject"],
        text_body=parsed["text"] or "",
        html_body=parsed["html"] or "",
        attachments=attachments or None,
    )
    response = client.single_send_mail(request)
    body = response.body
    return {
        "provider_message_id": getattr(body, "env_id", None),
        "request_id": getattr(body, "request_id", None),
    }


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------


class _RegionProbe:
    """Caches a TCP reachability check so /healthz is not a DNS amplifier."""

    def __init__(self, ttl_secs: float = 30.0) -> None:
        self.ttl = ttl_secs
        self._lock = threading.Lock()
        self._cached: Tuple[float, bool] = (0.0, False)

    def reachable(self, host: str, port: int = 443, timeout: float = 1.0) -> bool:
        now = time.monotonic()
        with self._lock:
            stamp, value = self._cached
            if now - stamp < self.ttl:
                return value
        try:
            with socket.create_connection((host, port), timeout=timeout):
                value = True
        except OSError:
            value = False
        with self._lock:
            self._cached = (now, value)
        return value


# ---------------------------------------------------------------------------
# Application factory
# ---------------------------------------------------------------------------


SenderFn = Callable[[RelayConfig, str, List[str], dict, Optional[str], Optional[str]], dict]


def create_app(
    config: Optional[RelayConfig] = None,
    sender: Optional[SenderFn] = None,
    region_probe: Optional[_RegionProbe] = None,
) -> FastAPI:
    cfg = config or RelayConfig.from_env()
    send_fn: SenderFn = sender or send_via_directmail

    app = FastAPI(title="AnyMail DirectMail relay", version="1.1")
    app.state.config = cfg
    app.state.sender = send_fn
    app.state.region_probe = region_probe or _RegionProbe()
    app.state.idempotency = IdempotencyCache()
    app.state.limiter = RateLimiter(cfg.rate_limit_per_minute)
    app.add_middleware(BodySizeLimitMiddleware, max_bytes=cfg.max_body_bytes)

    def _authorize(request: Request) -> Optional[JSONResponse]:
        if not cfg.relay_token:
            return _error(503, "RELAY_NOT_CONFIGURED", "RELAY_TOKEN is not configured")
        header = request.headers.get("authorization", "")
        expected = f"Bearer {cfg.relay_token}"
        if not hmac.compare_digest(header, expected):
            return _error(401, "UNAUTHENTICATED", "invalid relay token")
        return None

    @app.get("/healthz")
    def healthz() -> JSONResponse:
        credentials = cfg.credentials_configured
        region_reachable = True
        if credentials and not cfg.skip_region_check:
            region_reachable = app.state.region_probe.reachable(cfg.endpoint)
        ok = (
            DmClient is not None
            and credentials
            and bool(cfg.relay_token)
            and bool(cfg.allowed_senders)
            and region_reachable
        )
        body = {
            "status": "ok" if ok else "degraded",
            "sdk": DmClient is not None,
            "credentials": credentials,
            "token_configured": bool(cfg.relay_token),
            "allowed_senders": len(cfg.allowed_senders),
            "region": cfg.region,
            "region_reachable": region_reachable,
        }
        return JSONResponse(status_code=200 if ok else 503, content=body)

    @app.post("/v1/send")
    async def send(request: Request) -> JSONResponse:
        trace_id = request.headers.get("x-trace-id") or uuid.uuid4().hex
        unauthorized = _authorize(request)
        if unauthorized is not None:
            return unauthorized

        client_ip = request.client.host if request.client else "unknown"
        allowed, retry_after_ms = app.state.limiter.check(client_ip)
        if not allowed:
            return _error(
                429, "RATE_LIMITED", "relay rate limit exceeded", True, retry_after_ms, trace_id
            )

        try:
            payload = await request.json()
        except (json.JSONDecodeError, UnicodeDecodeError):
            return _error(400, "INVALID_REQUEST", "body must be JSON", False, None, trace_id)
        try:
            send_request = SendRequest.model_validate(payload)
        except Exception as exc:  # pydantic ValidationError
            return _error(400, "INVALID_REQUEST", str(exc), False, None, trace_id)

        trace_id = send_request.trace_id or trace_id

        cached = app.state.idempotency.get(send_request.idempotency_key)
        if cached is not None:
            return JSONResponse(status_code=200, content=cached)

        envelope_from = _normalize_address(send_request.envelope_from)
        if not cfg.allowed_senders:
            return _error(
                503, "RELAY_NOT_CONFIGURED", "DM_ALLOWED_SENDERS is empty", False, None, trace_id
            )
        if not _address_allowed(envelope_from, cfg.allowed_senders):
            return _error(
                422, "FROM_NOT_ALLOWED",
                f"sender {envelope_from!r} is not in DM_ALLOWED_SENDERS", False, None, trace_id
            )
        for recipient in send_request.recipients:
            if "@" not in _normalize_address(recipient):
                return _error(
                    422, "INVALID_REQUEST", f"bad recipient {recipient!r}", False, None, trace_id
                )

        try:
            raw = base64.b64decode(send_request.raw_mime_b64, validate=True)
        except (binascii.Error, ValueError):
            return _error(400, "INVALID_REQUEST", "raw_mime_b64 is not valid base64",
                          False, None, trace_id)
        if len(raw) > cfg.max_raw_bytes:
            return _error(413, "PAYLOAD_TOO_LARGE", "raw message exceeds the size limit",
                          False, None, trace_id)

        parsed = _parse_raw(raw)
        if parsed["from"].lower() != envelope_from.lower():
            return _error(
                422, "FROM_MISMATCH",
                "the From header must match envelope_from", False, None, trace_id
            )
        if len(parsed["attachments"]) > cfg.max_attachments:
            return _error(
                422, "ATTACHMENT_LIMIT",
                f"more than {cfg.max_attachments} attachments", False, None, trace_id
            )

        try:
            result = send_fn(
                cfg,
                envelope_from,
                list(send_request.recipients),
                parsed,
                send_request.from_alias,
                send_request.region,
            )
        except Exception as exc:  # noqa: BLE001 - classified below
            status, code, retry_after = classify_sdk_error(exc)
            body = {
                "status": status,
                "code": code,
                "retry_after_ms": retry_after,
                "provider_message_id": None,
                "trace_id": trace_id,
            }
            if status == "permanent":
                app.state.idempotency.put(send_request.idempotency_key, body)
            return JSONResponse(status_code=200, content=body)

        body = {
            "status": "ok",
            "code": "OK",
            "retry_after_ms": None,
            "provider_message_id": result.get("provider_message_id"),
            "request_id": result.get("request_id"),
            "trace_id": trace_id,
        }
        app.state.idempotency.put(send_request.idempotency_key, body)
        return JSONResponse(status_code=200, content=body)

    return app


app = create_app()


if __name__ == "__main__":  # pragma: no cover
    import uvicorn

    runtime = RelayConfig.from_env()
    uvicorn.run(app, host=runtime.bind_host, port=runtime.port)
