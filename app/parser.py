from __future__ import annotations

from dataclasses import dataclass, field
from email import policy
from email.header import decode_header
from email.parser import BytesParser
from email.utils import parseaddr
from typing import Any


@dataclass
class ParsedEmail:
    headers: dict[str, str]
    subject: str
    from_addr: str
    from_display: str
    reply_to: str
    return_path: str
    body_text: str
    body_html: str
    attachments: list[dict[str, Any]] = field(default_factory=list)


def _decode_header_value(value: str | None) -> str:
    if not value:
        return ""
    decoded = []
    for chunk, encoding in decode_header(value):
        if isinstance(chunk, bytes):
            decoded.append(chunk.decode(encoding or "utf-8", errors="replace"))
        else:
            decoded.append(chunk)
    return "".join(decoded)


def _parse_address(header_value: str | None) -> tuple[str, str]:
    if not header_value:
        return "", ""
    clean = _decode_header_value(header_value)
    display, addr = parseaddr(clean)
    if not addr and clean:
        addr = clean.strip("<>")
    return addr, display or ""


def parse_eml(raw: bytes) -> ParsedEmail:
    message = BytesParser(policy=policy.default).parsebytes(raw)
    headers = {key.lower(): _decode_header_value(value) for key, value in message.items()}

    from_addr, from_display = _parse_address(headers.get("from"))
    reply_to, _ = _parse_address(headers.get("reply-to"))
    return_path = _decode_header_value(headers.get("return-path", "")).strip("<>")

    body_text_parts: list[str] = []
    body_html_parts: list[str] = []
    attachments: list[dict[str, Any]] = []

    if message.is_multipart():
        for part in message.walk():
            filename = part.get_filename()
            content_type = part.get_content_type()
            payload = part.get_payload(decode=True)
            if filename:
                attachments.append({
                    "filename": filename,
                    "content_type": content_type,
                    "data": payload or b"",
                })
                continue
            if content_type == "text/plain" and payload is not None:
                body_text_parts.append(payload.decode(part.get_content_charset() or "utf-8", errors="replace"))
            elif content_type == "text/html" and payload is not None:
                body_html_parts.append(payload.decode(part.get_content_charset() or "utf-8", errors="replace"))
    else:
        payload = message.get_payload(decode=True)
        if payload is not None:
            body = payload.decode(message.get_content_charset() or "utf-8", errors="replace")
            if message.get_content_type() == "text/plain":
                body_text_parts.append(body)
            elif message.get_content_type() == "text/html":
                body_html_parts.append(body)

    return ParsedEmail(
        headers=headers,
        subject=_decode_header_value(message.get("Subject", "")),
        from_addr=from_addr,
        from_display=from_display,
        reply_to=reply_to,
        return_path=return_path,
        body_text="\n".join(body_text_parts),
        body_html="\n".join(body_html_parts),
        attachments=attachments,
    )
