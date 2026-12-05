"""Unit and HTTP-level tests for the DirectMail sidecar."""

from __future__ import annotations

import base64
import os
import sys

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import (  # noqa: E402
    RelayConfig,
    _address_allowed,
    classify_sdk_error,
    create_app,
)

TOKEN = "test-token"
RAW = (
    b"From: alice@example.com\r\n"
    b"To: bob@remote.org\r\n"
    b"Subject: hello\r\n"
    b"MIME-Version: 1.0\r\n"
    b"Content-Type: text/plain; charset=utf-8\r\n"
    b"\r\n"
    b"body\r\n"
)


def config(**overrides) -> RelayConfig:
    base = dict(
        relay_token=TOKEN,
        allowed_senders=("example.com",),
        max_raw_bytes=1024 * 1024,
        max_body_bytes=1024 * 1024,
        rate_limit_per_minute=1000,
        skip_region_check=True,
    )
    base.update(overrides)
    return RelayConfig(**base)


class FakeSender:
    def __init__(self, result=None, error: Exception | None = None) -> None:
        self.calls = []
        self.result = result or {"provider_message_id": "env-1", "request_id": "req-1"}
        self.error = error

    def __call__(self, cfg, envelope_from, recipients, parsed, from_alias, region):
        self.calls.append(
            {
                "from": envelope_from,
                "to": recipients,
                "subject": parsed["subject"],
                "attachments": parsed["attachments"],
                "from_alias": from_alias,
                "region": region,
            }
        )
        if self.error is not None:
            raise self.error
        return self.result


def payload(**overrides) -> dict:
    body = {
        "trace_id": "trace-1",
        "idempotency_key": "batch-1:bob@remote.org",
        "envelope_from": "alice@example.com",
        "recipients": ["bob@remote.org"],
        "raw_mime_b64": base64.b64encode(RAW).decode("ascii"),
        "from_alias": "noreply",
        "region": "cn-hangzhou",
    }
    body.update(overrides)
    return body


def client(cfg: RelayConfig, sender: FakeSender | None = None) -> TestClient:
    return TestClient(create_app(cfg, sender=sender or FakeSender()))


def post(test_client: TestClient, body: dict, token: str | None = TOKEN):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    return test_client.post("/v1/send", json=body, headers=headers)


# -- authentication ----------------------------------------------------------


def test_missing_relay_token_fails_closed():
    test_client = client(config(relay_token=""))
    response = post(test_client, payload())
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "RELAY_NOT_CONFIGURED"


def test_wrong_token_is_rejected():
    test_client = client(config())
    response = post(test_client, payload(), token="nope")
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "UNAUTHENTICATED"


# -- allowlist and From validation ------------------------------------------


def test_sender_outside_allowlist_is_rejected():
    sender = FakeSender()
    test_client = client(config(allowed_senders=("allowed.example",)), sender)
    response = post(test_client, payload())
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "FROM_NOT_ALLOWED"
    assert sender.calls == []


def test_empty_allowlist_fails_closed():
    test_client = client(config(allowed_senders=()))
    response = post(test_client, payload())
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "RELAY_NOT_CONFIGURED"


def test_visible_from_must_match_envelope():
    sender = FakeSender()
    test_client = client(config(), sender)
    body = payload(envelope_from="ceo@example.com", idempotency_key="other")
    response = post(test_client, body)
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "FROM_MISMATCH"
    assert sender.calls == []


def test_address_allowlist_matching():
    allowed = ("alice@example.com", "other.example")
    assert _address_allowed("alice@example.com", allowed)
    assert _address_allowed("bob@other.example", allowed)
    assert not _address_allowed("bob@example.com", allowed)
    assert not _address_allowed("not-an-address", allowed)


# -- success and idempotency -------------------------------------------------


def test_success_returns_ok_and_forwards_raw():
    sender = FakeSender()
    test_client = client(config(), sender)
    response = post(test_client, payload())
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["provider_message_id"] == "env-1"
    assert body["trace_id"] == "trace-1"
    assert sender.calls[0]["subject"] == "hello"
    assert sender.calls[0]["region"] == "cn-hangzhou"


def test_idempotent_replay_does_not_resend():
    sender = FakeSender()
    test_client = client(config(), sender)
    first = post(test_client, payload())
    second = post(test_client, payload())
    assert first.status_code == 200 and second.status_code == 200
    assert first.json() == second.json()
    assert len(sender.calls) == 1


def test_retryable_result_is_not_cached():
    sender = FakeSender(error=RuntimeError("Throttling.User"))
    test_client = client(config(), sender)
    first = post(test_client, payload())
    second = post(test_client, payload())
    assert first.json()["status"] == "retryable"
    assert second.json()["status"] == "retryable"
    assert len(sender.calls) == 2


def test_permanent_result_is_cached():
    class PermanentError(Exception):
        code = "InvalidMailAddress"
        status_code = 400
        message = "bad address"

    sender = FakeSender(error=PermanentError())
    test_client = client(config(), sender)
    first = post(test_client, payload())
    second = post(test_client, payload())
    assert first.json()["status"] == "permanent"
    assert second.json() == first.json()
    assert len(sender.calls) == 1


# -- limits ------------------------------------------------------------------


def test_rate_limit_returns_429():
    test_client = client(config(rate_limit_per_minute=1))
    assert post(test_client, payload()).status_code == 200
    response = post(test_client, payload(idempotency_key="batch-2:bob@remote.org"))
    assert response.status_code == 429
    assert response.json()["error"]["code"] == "RATE_LIMITED"
    assert "Retry-After" in response.headers


def test_raw_message_size_limit():
    test_client = client(config(max_raw_bytes=32))
    response = post(test_client, payload())
    assert response.status_code == 413
    assert response.json()["error"]["code"] == "PAYLOAD_TOO_LARGE"


def test_request_body_limit():
    test_client = client(config(max_body_bytes=64))
    response = post(test_client, payload())
    assert response.status_code == 413


def test_invalid_base64_is_rejected():
    test_client = client(config())
    response = post(test_client, payload(raw_mime_b64="not base64!"))
    assert response.status_code == 400


def test_attachment_count_limit():
    # Build a MIME message with two attachment parts.
    parts = (
        b"From: alice@example.com\r\n"
        b"To: bob@remote.org\r\n"
        b'Subject: files\r\nContent-Type: multipart/mixed; boundary="b"\r\n\r\n'
        b'--b\r\nContent-Type: text/plain\r\n\r\nbody\r\n'
        b'--b\r\nContent-Type: application/octet-stream\r\n'
        b'Content-Disposition: attachment; filename="a.bin"\r\n\r\nAA==\r\n'
        b'--b\r\nContent-Type: application/octet-stream\r\n'
        b'Content-Disposition: attachment; filename="b.bin"\r\n\r\nAA==\r\n'
        b"--b--\r\n"
    )
    test_client = client(config(max_attachments=1))
    response = post(test_client, payload(raw_mime_b64=base64.b64encode(parts).decode()))
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "ATTACHMENT_LIMIT"


# -- health ------------------------------------------------------------------


def test_healthz_degraded_without_credentials(monkeypatch):
    monkeypatch.delenv("ALIBABA_CLOUD_ACCESS_KEY_ID", raising=False)
    monkeypatch.delenv("ALIBABA_CLOUD_ACCESS_KEY_SECRET", raising=False)
    test_client = client(config())
    response = test_client.get("/healthz")
    assert response.status_code == 503
    body = response.json()
    assert body["credentials"] is False
    assert body["token_configured"] is True


def test_healthz_ok_with_credentials(monkeypatch):
    monkeypatch.setenv("ALIBABA_CLOUD_ACCESS_KEY_ID", "ak")
    monkeypatch.setenv("ALIBABA_CLOUD_ACCESS_KEY_SECRET", "sk")
    import app as module

    class Probe:
        def reachable(self, host, port=443, timeout=1.0):
            return True

    test_client = TestClient(
        module.create_app(config(), sender=FakeSender(), region_probe=Probe())
    )
    response = test_client.get("/healthz")
    assert response.status_code in (200, 503)
    body = response.json()
    assert body["credentials"] is True
    assert body["region_reachable"] is True


# -- error classification ----------------------------------------------------


@pytest.mark.parametrize(
    "code,http_status,expected",
    [
        ("Throttling.User", 429, "retryable"),
        ("InternalError", 500, "retryable"),
        ("InvalidMailAddress", 400, "permanent"),
        ("QuotaExhausted", 403, "permanent"),
        ("SomethingNew", 502, "retryable"),
        ("SomethingNew", 400, "permanent"),
    ],
)
def test_classify_sdk_error(code, http_status, expected):
    class SdkError(Exception):
        pass

    error = SdkError("boom")
    error.code = code
    error.status_code = http_status
    error.message = "boom"
    status, mapped_code, _ = classify_sdk_error(error)
    assert status == expected
    assert mapped_code == code


def test_classify_unknown_network_error_is_retryable():
    status, code, _ = classify_sdk_error(TimeoutError("timed out"))
    assert status == "retryable"
    assert code
