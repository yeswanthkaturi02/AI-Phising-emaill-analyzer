from __future__ import annotations

from .parser import ParsedEmail


def extract_iocs(email: ParsedEmail, links: list[str]) -> list[str]:
    iocs: set[str] = set()
    for link in links:
        iocs.add(link)
    for field in ("from_addr", "reply_to", "return_path"):
        value = getattr(email, field, "")
        if value:
            iocs.add(value)
    for key, value in email.headers.items():
        if value and ("@" in value or "." in value):
            iocs.add(value)
    return sorted(iocs)
