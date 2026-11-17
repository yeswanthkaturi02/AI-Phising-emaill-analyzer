from __future__ import annotations

import ipaddress
import re
from difflib import SequenceMatcher
from urllib.parse import urlsplit

import tldextract
from bs4 import BeautifulSoup

from ..models import Collector
from ..parser import ParsedEmail
from ..reference import BRAND_DOMAINS, SHORTENERS, SUSPICIOUS_TLDS, skeleton, to_unicode

URL_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
DOMAIN_IN_TEXT_RE = re.compile(r"\b((?:[a-z0-9-]+\.)+[a-z]{2,})\b", re.IGNORECASE)
TYPOSQUAT_THRESHOLD = 0.85
MIN_BRAND_LENGTH = 5


def extract_links(email: ParsedEmail) -> list[dict]:
    links: dict[str, dict] = {}
    for match in URL_RE.finditer(email.body_text):
        url = match.group(0).rstrip(".,;:)")
        links.setdefault(url, {"url": url, "anchor": None})
    if email.body_html:
        for anchor in BeautifulSoup(email.body_html, "html.parser").find_all("a", href=True):
            href = anchor["href"].strip()
            if href.lower().startswith(("http://", "https://")):
                links[href] = {"url": href, "anchor": anchor.get_text(" ", strip=True) or None}
    return list(links.values())


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _brand_token(host: str) -> str | None:
    for brand in BRAND_DOMAINS:
        if re.search(rf"(^|[.-]){brand}($|[.-])", host):
            return brand
    return None


def _impersonation(uni_host: str, ext: tldextract.ExtractResult) -> tuple[str, str] | None:
    reg = ext.registered_domain
    if any(reg in legit for legit in BRAND_DOMAINS.values()):
        return None

    if any(ord(ch) > 127 for ch in uni_host):
        for brand in BRAND_DOMAINS:
            if skeleton(ext.domain) == brand:
                return "URL_HOMOGRAPH", f"'{uni_host}' spells '{brand}' with look-alike characters"

    token = _brand_token(uni_host)
    if token:
        return "URL_BRAND_IN_HOST", f"'{token}' appears in the host, but the domain belongs to '{reg}'"

    for brand in BRAND_DOMAINS:
        if len(brand) < MIN_BRAND_LENGTH or ext.domain == brand:
            continue
        norm = skeleton(ext.domain)
        ratio = SequenceMatcher(None, norm, brand).ratio()
        if norm == brand or ratio >= TYPOSQUAT_THRESHOLD:
            return "URL_TYPOSQUAT", f"'{ext.domain}' closely resembles '{brand}' (similarity {ratio:.2f})"
    return None


def _analyze_link(link: dict, loc: str, c: Collector) -> None:
    url, anchor = link["url"], link["anchor"]
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    if not host:
        return

    uni_host = to_unicode(host)
    ext = tldextract.extract(uni_host)
    reg = ext.registered_domain

    if "@" in parts.netloc:
        c.hit("URL_USERINFO", loc, url, "the text after '@' is the real destination")
    if _is_ip(host):
        c.hit("URL_IP_HOST", loc, url, f"host {host}")
    else:
        impersonation = _impersonation(uni_host, ext)
        if impersonation:
            c.hit(impersonation[0], loc, url, impersonation[1])

    if anchor:
        match = DOMAIN_IN_TEXT_RE.search(anchor)
        if match:
            shown = tldextract.extract(match.group(1)).registered_domain
            if shown and reg and shown != reg:
                c.hit("URL_LINK_TEXT_MISMATCH", loc, anchor, f"text shows {shown}, link goes to {reg}")

    if reg in SHORTENERS:
        c.hit("URL_SHORTENER", loc, url, f"shortener {reg}")
    tld = ext.suffix.rsplit(".", 1)[-1] if ext.suffix else ""
    if tld in SUSPICIOUS_TLDS:
        c.hit("URL_SUSPICIOUS_TLD", loc, url, f"TLD .{tld}")


def analyze_urls(email: ParsedEmail, c: Collector) -> None:
    for i, link in enumerate(extract_links(email)):
        try:
            _analyze_link(link, f"link[{i}]", c)
        except ValueError:
            pass
