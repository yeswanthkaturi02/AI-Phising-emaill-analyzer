from __future__ import annotations

import re

from ..models import Collector
from ..parser import ParsedEmail
from ..reference import BRAND_DOMAINS, registered_domain

AUTH_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.IGNORECASE)

RESULT_RULES = {
    ("spf", "fail"): "AUTH_SPF_FAIL",
    ("spf", "softfail"): "AUTH_SPF_SOFTFAIL",
    ("dkim", "fail"): "AUTH_DKIM_FAIL",
    ("dmarc", "fail"): "AUTH_DMARC_FAIL",
}


def _domain(addr: str) -> str:
    return addr.rsplit("@", 1)[1] if "@" in addr else ""


def analyze_headers(email: ParsedEmail, c: Collector) -> None:
    auth = email.headers.get("authentication-results", "")
    results = {m.group(1).lower(): m.group(2).lower() for m in AUTH_RE.finditer(auth)}

    spf_word = email.headers.get("received-spf", "").strip().split(" ", 1)[0].lower()
    if spf_word:
        results.setdefault("spf", spf_word)

    if not results:
        c.hit("AUTH_MISSING", "header:Authentication-Results", "(absent)")
    for mechanism, verdict in results.items():
        rule_id = RESULT_RULES.get((mechanism, verdict))
        if rule_id:
            c.hit(rule_id, "header:Authentication-Results", f"{mechanism}={verdict}")

    from_dom = _domain(email.from_addr)
    reply_dom = _domain(email.reply_to)
    if from_dom and reply_dom and registered_domain(reply_dom) != registered_domain(from_dom):
        c.hit("REPLYTO_MISMATCH", "header:Reply-To", email.reply_to, f"From: {email.from_addr}")

    rp_dom = _domain(email.return_path)
    if from_dom and rp_dom and registered_domain(rp_dom) != registered_domain(from_dom):
        c.hit("RETURNPATH_MISMATCH", "header:Return-Path", email.return_path, f"From: {email.from_addr}")

    if from_dom:
        from_reg = registered_domain(from_dom)
        for brand, legit_domains in BRAND_DOMAINS.items():
            named = re.search(rf"\b{brand}\b", email.from_display, re.IGNORECASE)
            if named and from_reg not in legit_domains:
                c.hit("DISPLAY_NAME_SPOOF", "header:From", email.from_display, f"address domain: {from_reg}")
                break
