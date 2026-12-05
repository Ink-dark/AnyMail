"""Standalone Aliyun DirectMail sending service.

AnyMail no longer compiles the native DirectMail wrapper: the upstream C/C++
SDK does not support advanced attachments. This service uses the official
Python SDK and accepts either a raw RFC 5322 message or structured fields,
including attachments, then submits one `SingleSendMail` request.

Run with:  uvicorn app:app --host 0.0.0.0 --port 8081
"""

from __future__ import annotations

import base64
import binascii
import email
import email.policy
import os
import re
from typing import List, Optional

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

try:  # Imported lazily so /healthz works without the SDK in dev containers.
    from alibabacloud_dm20151123 import models as dm_models
    from alibabacloud_dm20151123.client import Client as DmClient
    from alibabacloud_tea_openapi import models as open_api_models
except ImportError:  # pragma: no cover - reported by /healthz
    dm_models = None
    DmClient = None
    open_api_models = None


MAX_RAW_BYTES = int(os.environ.get("DM_MAX_RAW_BYTES", str(10 * 1024 * 1024)))
RELAY_TOKEN = os.environ.get("RELAY_TOKEN", "")
FROM_ALIAS = os.environ.get("DM_FROM_ALIAS", "")

app = FastAPI(title="AnyMail DirectMail relay", version="1.0")


class Attachment(BaseModel):
    filename: str = Field(..., min_length=1)
    content_b64: str


class SendRequest(BaseModel):
    # Envelope/From address. Must be a verified sender in DirectMail.
    sender: str = Field(..., alias="from", min_length=3)
    to: List[str] = Field(..., min_items=1)
    # Either provide the raw MIME message or structured fields.
    raw_b64: Optional[str] = None
    subject: Optional[str] = None
    text: Optional[str] = None
    html: Optional[str] = None
    attachments: List[Attachment] = Field(default_factory=list)
    from_alias: Optional[str] = None


def _authorize(authorization: Optional[str]) -> None:
    if not RELAY_TOKEN:
        return
    expected = f"Bearer {RELAY_TOKEN}"
    if authorization != expected:
        raise HTTPException(status_code=401, detail="invalid relay token")


def _decode_b64(value: str, field: str) -> bytes:
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise HTTPException(status_code=400, detail=f"{field} is not valid base64") from exc


def _parse_raw(raw: bytes) -> dict:
    message = email.message_from_bytes(raw, policy=email.policy.default)
    text: Optional[str] = None
    html: Optional[str] = None
    attachments: List[Attachment] = []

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
                Attachment(
                    filename=filename or "attachment.bin",
                    content_b64=base64.b64encode(payload).decode("ascii"),
                )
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
        "text": text,
        "html": html,
        "attachments": attachments,
    }


def _normalize_address(value: str) -> str:
    # Strip an optional display name: "Alice <a@b.com>" -> "a@b.com".
    match = re.search(r"<([^>]+)>", value)
    return (match.group(1) if match else value).strip()


def _send_via_directmail(
    sender: str,
    recipients: List[str],
    subject: str,
    text: Optional[str],
    html: Optional[str],
    attachments: List[Attachment],
    from_alias: Optional[str],
) -> dict:
    if DmClient is None:
        raise HTTPException(status_code=503, detail="Aliyun DirectMail SDK is not installed")

    access_key_id = os.environ.get("ALIBABA_CLOUD_ACCESS_KEY_ID")
    access_key_secret = os.environ.get("ALIBABA_CLOUD_ACCESS_KEY_SECRET")
    if not access_key_id or not access_key_secret:
        raise HTTPException(
            status_code=503,
            detail="ALIBABA_CLOUD_ACCESS_KEY_ID / _SECRET are not configured",
        )

    config = open_api_models.Config(
        access_key_id=access_key_id,
        access_key_secret=access_key_secret,
        endpoint=os.environ.get("DM_ENDPOINT", "dm.aliyuncs.com"),
    )
    if os.environ.get("DM_REGION"):
        config.region_id = os.environ["DM_REGION"]
    client = DmClient(config)

    sdk_attachments = [
        dm_models.SingleSendMailRequestAttachments(
            file_name=item.filename,
            file_content=item.content_b64,
        )
        for item in attachments
    ]
    request = dm_models.SingleSendMailRequest(
        account_name=_normalize_address(sender),
        address_type=1,
        reply_to_address=bool(from_alias),
        from_alias=from_alias or FROM_ALIAS or None,
        to_address=",".join(_normalize_address(address) for address in recipients),
        subject=subject,
        text_body=text or "",
        html_body=html or "",
        attachments=sdk_attachments or None,
    )
    response = client.single_send_mail(request)
    body = response.body
    return {
        "message_id": getattr(body, "env_id", None),
        "request_id": getattr(body, "request_id", None),
    }


@app.get("/healthz")
def healthz() -> dict:
    return {"status": "ok", "sdk": DmClient is not None}


@app.post("/send")
def send(request: SendRequest, authorization: Optional[str] = Header(default=None)) -> dict:
    _authorize(authorization)

    subject = request.subject or ""
    text = request.text
    html = request.html
    attachments = list(request.attachments)

    if request.raw_b64:
        raw = _decode_b64(request.raw_b64, "raw_b64")
        if len(raw) > MAX_RAW_BYTES:
            raise HTTPException(status_code=413, detail="raw message exceeds the size limit")
        parsed = _parse_raw(raw)
        subject = subject or parsed["subject"]
        text = text if text is not None else parsed["text"]
        html = html if html is not None else parsed["html"]
        attachments.extend(parsed["attachments"])

    if not subject:
        raise HTTPException(status_code=400, detail="subject is required")
    if text is None and html is None:
        raise HTTPException(status_code=400, detail="text or html body is required")

    try:
        return _send_via_directmail(
            sender=request.sender,
            recipients=request.to,
            subject=subject,
            text=text,
            html=html,
            attachments=attachments,
            from_alias=request.from_alias,
        )
    except HTTPException:
        raise
    except Exception as exc:  # SDK errors are surfaced as 502 for the caller.
        raise HTTPException(status_code=502, detail=f"DirectMail send failed: {exc}") from exc


if __name__ == "__main__":  # pragma: no cover
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", "8081")))
