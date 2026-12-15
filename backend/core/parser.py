"""Safe in-memory email (.eml / raw text) parser for Aegis."""

from __future__ import annotations

import email
import email.policy
import hashlib
from datetime import datetime, timezone
from typing import Any


def _decode_part(part: email.message.Message) -> str:
    """Safely decode a text MIME part without executing anything."""
    try:
        content = part.get_content()
        if isinstance(content, str):
            return content
        if isinstance(content, bytes):
            charset = part.get_content_charset() or "utf-8"
            return content.decode(charset, errors="replace")
    except Exception:
        payload = part.get_payload(decode=True)
        if isinstance(payload, bytes):
            charset = part.get_content_charset() or "utf-8"
            return payload.decode(charset, errors="replace")
        if isinstance(payload, str):
            return payload
    return ""


def parse_email(raw_input: bytes | str) -> dict[str, Any]:
    """
    Parse .eml bytes or raw email text in memory.

    Returns SHA-256 hash, UTC timestamp, normalized headers,
    plain_text, raw_html, and in-memory attachment descriptors.
    """
    if isinstance(raw_input, str):
        raw_bytes = raw_input.encode("utf-8", errors="replace")
    else:
        raw_bytes = raw_input

    sha256_hash = hashlib.sha256(raw_bytes).hexdigest()
    analyzed_at = datetime.now(timezone.utc).isoformat()

    msg = email.parser.BytesParser(policy=email.policy.default).parsebytes(raw_bytes)

    all_headers = [(k, str(v)) for k, v in msg.items()]
    received_headers = [str(v) for v in msg.get_all("Received", [])]
    auth_results = [str(v) for v in msg.get_all("Authentication-Results", [])]

    headers: dict[str, Any] = {
        "from": str(msg.get("From", "") or ""),
        "to": str(msg.get("To", "") or ""),
        "subject": str(msg.get("Subject", "") or ""),
        "date": str(msg.get("Date", "") or ""),
        "reply_to": str(msg.get("Reply-To", "") or ""),
        "return_path": str(msg.get("Return-Path", "") or ""),
        "message_id": str(msg.get("Message-ID", "") or ""),
        "authentication_results": auth_results,
        "received": received_headers,
        "all": all_headers,
    }

    plain_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[dict[str, Any]] = []

    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            ctype = (part.get_content_type() or "application/octet-stream").lower()
            disp = (part.get_content_disposition() or "").lower()
            filename = part.get_filename() or ""
            cid = str(part.get("Content-ID", "") or "").strip("<>")

            is_attachment = (
                disp in ("attachment", "inline")
                and (bool(filename) or not ctype.startswith("text/"))
            ) or (not ctype.startswith("text/"))

            if ctype == "text/plain" and disp != "attachment":
                plain_parts.append(_decode_part(part))
            elif ctype == "text/html" and disp != "attachment":
                html_parts.append(_decode_part(part))

            if is_attachment or (filename and ctype in ("text/html", "image/svg+xml")):
                payload = part.get_payload(decode=True) or b""
                if isinstance(payload, str):
                    payload = payload.encode("utf-8", errors="replace")
                attachments.append(
                    {
                        "filename": filename or f"unnamed_{len(attachments) + 1}",
                        "content_type": ctype,
                        "size": len(payload),
                        "sha256": hashlib.sha256(payload).hexdigest(),
                        "content_id": cid,
                        "is_inline": disp == "inline" or bool(cid),
                        "data": payload,
                    }
                )
    else:
        ctype = (msg.get_content_type() or "text/plain").lower()
        if ctype == "text/html":
            html_parts.append(_decode_part(msg))
        else:
            plain_parts.append(_decode_part(msg))

    return {
        "sha256": sha256_hash,
        "analyzed_at": analyzed_at,
        "size_bytes": len(raw_bytes),
        "headers": headers,
        "plain_text": "\n".join(p for p in plain_parts if p).strip(),
        "raw_html": "\n".join(h for h in html_parts if h).strip(),
        "attachments": attachments,
    }
