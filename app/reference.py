from __future__ import annotations

import re
import unicodedata

import tldextract

BRAND_DOMAINS = {
    "paypal": {"paypal.com", "paypal.com.sg", "paypal.co.uk"},
    "microsoft": {"microsoft.com", "outlook.com", "live.com", "office.com"},
    "apple": {"apple.com"},
    "amazon": {"amazon.com"},
    "google": {"google.com", "google.co.in", "gmail.com"},
    "dropbox": {"dropbox.com"},
    "github": {"github.com"},
    "netflix": {"netflix.com"},
    "bankofamerica": {"bankofamerica.com"},
    "chase": {"chase.com"},
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "tiny.cc", "adf.ly", "rebrand.ly", "shorturl.at", "t.ly", "linktr.ee"
}

SUSPICIOUS_TLDS = {"tk", "ml", "ga", "cf", "gq", "xyz", "top", "club", "bid", "loan"}


_CYRILLIC_TO_LATIN = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y",
    "к": "k", "м": "m", "н": "h", "в": "b", "г": "g", "д": "d", "т": "t",
    "i": "i", "l": "l", "j": "j"
}


def skeleton(value: str) -> str:
    text = unicodedata.normalize("NFKD", value.lower())
    chars = []
    for ch in text:
        if ch.isascii() and ch.isalpha():
            chars.append(ch)
        else:
            chars.append(_CYRILLIC_TO_LATIN.get(ch, ch))
    normalized = "".join(chars)
    normalized = re.sub(r"[^a-z]", "", normalized)
    return normalized


def to_unicode(host: str) -> str:
    if not host:
        return host
    try:
        return host.encode("ascii").decode("idna")
    except (UnicodeError, ValueError):
        try:
            return host.encode("utf-8").decode("utf-8")
        except Exception:
            return host


def registered_domain(value: str) -> str:
    if not value:
        return ""
    value = value.strip().strip("<>")
    if "@" in value:
        value = value.rsplit("@", 1)[1]
    if value.startswith("[") and "]" in value:
        value = value.split("]", 1)[1]
    if value.startswith("http://") or value.startswith("https://"):
        value = value.split("//", 1)[1].split("/", 1)[0]
    return tldextract.extract(value).registered_domain.lower()
