from __future__ import annotations

from dataclasses import asdict

from .analyzers.attachments import analyze_attachments
from .analyzers.headers import analyze_headers
from .analyzers.language import analyze_language
from .analyzers.urls import analyze_urls, extract_links
from .iocs import extract_iocs
from .models import Collector, Finding
from .parser import ParsedEmail, parse_eml
from .rules import RULES
from .scoring import recommended_actions, score_findings


def _serialise(finding: Finding) -> dict:
    data = finding.as_dict()
    return data


def analyze_eml(raw: bytes) -> dict:
    email = parse_eml(raw)

    collector = Collector(RULES)
    analyze_headers(email, collector)
    analyze_urls(email, collector)
    analyze_language(email, collector)
    analyze_attachments(email, collector)

    findings = collector.findings()
    score, verdict = score_findings(findings)
    findings.sort(key=lambda f: f.contribution, reverse=True)

    extracted_links = extract_links(email)

    return {
        "verdict": verdict,
        "risk_score": score,
        "top_reasons": [f.title for f in findings[:3]],
        "subject": email.subject,
        "sender": {
            "from": email.from_addr,
            "display_name": email.from_display,
            "reply_to": email.reply_to or None,
        },
        "recipient": email.headers.get("to", ""),
        "date": email.headers.get("date", ""),
        "body_preview": (email.body_text or email.body_html or "")[:500],
        "findings": [_serialise(f) for f in findings],
        "recommended_actions": recommended_actions(findings, verdict),
        "iocs": extract_iocs(email, [link["url"] for link in extracted_links]),
        "links": extracted_links,
        "attachments": [
            {
                "filename": a.get("filename", "unknown"),
                "content_type": a.get("content_type", "application/octet-stream"),
                "size_bytes": len(a.get("data", b"")),
            }
            for a in email.attachments
        ],
        "category_stats": {
            "headers": len([f for f in findings if f.category == "headers"]),
            "urls": len([f for f in findings if f.category == "urls"]),
            "language": len([f for f in findings if f.category == "language"]),
            "attachments": len([f for f in findings if f.category == "attachments"]),
        },
    }


def analyze_document_text(text: str, filename: str, size_bytes: int) -> dict:
    email = ParsedEmail(
        headers={},
        subject=filename,
        from_addr="",
        from_display="",
        reply_to="",
        return_path="",
        body_text=text,
        body_html="",
    )

    collector = Collector(RULES)
    analyze_urls(email, collector)
    analyze_language(email, collector)

    findings = collector.findings()
    score, verdict = score_findings(findings)
    findings.sort(key=lambda f: f.contribution, reverse=True)
    extracted_links = extract_links(email)

    return {
        "analysis_type": "document",
        "verdict": verdict,
        "risk_score": score,
        "top_reasons": [f.title for f in findings[:3]],
        "subject": filename,
        "sender": {"from": "", "display_name": "", "reply_to": None},
        "recipient": "",
        "date": "",
        "body_preview": text[:500],
        "findings": [_serialise(f) for f in findings],
        "recommended_actions": recommended_actions(findings, verdict),
        "iocs": extract_iocs(email, [link["url"] for link in extracted_links]),
        "links": extracted_links,
        "attachments": [{
            "filename": filename,
            "content_type": "document",
            "size_bytes": size_bytes,
        }],
        "category_stats": {
            "headers": 0,
            "urls": len([f for f in findings if f.category == "urls"]),
            "language": len([f for f in findings if f.category == "language"]),
            "attachments": 0,
        },
    }
