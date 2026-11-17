from __future__ import annotations

import re

from ..models import Collector
from ..parser import ParsedEmail


def _contains_any(text: str, terms: list[str]) -> bool:
    normalized = text.lower()
    return any(term.lower() in normalized for term in terms)


def analyze_language(email: ParsedEmail, c: Collector) -> None:
    text = "\n".join([email.body_text, email.body_html]).lower()

    urgency_terms = ["urgent", "immediately", "within 24 hours", "today", "asap", "locked", "suspended", "verify now", "action required"]
    credential_terms = ["password", "credentials", "verify your account", "log in", "login", "bank details", "security code", "otp"]
    payment_terms = ["wire transfer", "gift card", "bank details", "payment change", "update payment", "send funds"]
    threat_terms = ["legal action", "penalties", "suspend account", "terminate", "deactivate", "fines"]
    secrecy_terms = ["keep this confidential", "do not share", "between us", "strictly confidential"]
    authority_terms = ["executive", "ceo", "director", "manager", "team", "help desk", "finance"]
    generic_terms = ["dear customer", "dear sir", "dear madam", "dear user"]

    if _contains_any(text, urgency_terms):
        c.hit("LANG_URGENCY", "body:text", text[:220], "urgency indicators were detected")
    if _contains_any(text, credential_terms):
        c.hit("LANG_CREDENTIAL_REQUEST", "body:text", text[:220], "credential or verification request was detected")
    if _contains_any(text, payment_terms):
        c.hit("LANG_PAYMENT_CHANGE", "body:text", text[:220], "payment change request was detected")
    if _contains_any(text, threat_terms):
        c.hit("LANG_THREAT", "body:text", text[:220], "threat or penalty language was detected")
    if _contains_any(text, secrecy_terms):
        c.hit("LANG_SECRECY", "body:text", text[:220], "secrecy request was detected")
    if _contains_any(text, authority_terms):
        c.hit("LANG_AUTHORITY_IMPERSONATION", "body:text", text[:220], "authority impersonation language was detected")
    if _contains_any(text, generic_terms):
        c.hit("LANG_GENERIC_GREETING", "body:text", text[:220], "generic greeting was detected")

    if _contains_any(text, urgency_terms) and _contains_any(text, credential_terms):
        c.hit("LANG_LURE_COMBO", "body:text", text[:220], "urgency and credential request were both detected")
