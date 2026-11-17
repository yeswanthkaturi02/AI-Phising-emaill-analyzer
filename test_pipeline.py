from app.pipeline import analyze_eml

PHISHING = b"""\
From: "PayPal Support" <security@paypa1-verify.xyz>
To: victim@example.com
Subject: URGENT: Your account will be suspended
Reply-To: collect@example.net
Authentication-Results: mx.example.com; spf=fail smtp.mailfrom=paypa1-verify.xyz; dmarc=fail
Content-Type: text/plain; charset=utf-8

Dear customer,
Your account has been locked. Verify your password within 24 hours:
https://paypal.com@203.0.113.9/login
"""

BENIGN = b"""\
From: Alice Smith <alice@example.com>
To: bob@example.com
Subject: Lunch tomorrow?
Authentication-Results: mx.example.com; spf=pass; dkim=pass; dmarc=pass
Content-Type: text/plain; charset=utf-8

Are we still on for lunch at noon?
"""


def _rule_ids(report: dict) -> set[str]:
    return {f["rule_id"] for f in report["findings"]}


def test_phishing_is_flagged_with_evidence():
    report = analyze_eml(PHISHING)

    assert report["verdict"] == "likely_phishing"
    expected = {"AUTH_SPF_FAIL", "AUTH_DMARC_FAIL", "DISPLAY_NAME_SPOOF",
                "REPLYTO_MISMATCH", "URL_USERINFO", "URL_IP_HOST", "LANG_LURE_COMBO"}
    assert expected <= _rule_ids(report)
    # Every finding must carry evidence, otherwise the score cannot be explained.
    assert all(f["evidence"] for f in report["findings"])
    assert report["recommended_actions"][0].startswith("Quarantine")


def test_benign_message_is_low_risk():
    report = analyze_eml(BENIGN)

    assert report["verdict"] == "low_risk"
    assert report["findings"] == []


def test_homograph_domain_is_detected():
    # Cyrillic а, р and у disguised as Latin letters to spell "paypal".
    punycode = "раураl.com".encode("idna").decode("ascii")
    raw = (
        "From: billing@example.com\n"
        "Subject: Receipt\n"
        "\n"
        f"Review it here: https://{punycode}/receipt\n"
    ).encode()

    report = analyze_eml(raw)
    assert "URL_HOMOGRAPH" in _rule_ids(report)


def test_api_endpoints_and_samples():
    from app.main import AnalyzeTextRequest, analyze_text, health, list_rules, list_samples
    from app.samples import SAMPLES

    # Health check
    h = health()
    assert h["status"] == "ok"
    assert h["active_rules"] >= 20

    # Rules catalog
    rules = list_rules()
    assert len(rules) >= 20
    assert any(r["id"] == "URL_HOMOGRAPH" for r in rules)

    # Samples catalog
    samples = list_samples()
    assert "paypal_phishing" in samples
    assert "benign_corporate_meeting" in samples

    # Direct text analysis endpoint
    req = AnalyzeTextRequest(content=SAMPLES["paypal_phishing"]["eml"])
    rep = analyze_text(req)
    assert rep["verdict"] == "likely_phishing"
    assert rep["risk_score"] >= 70

    # Benign sample through direct text analysis
    req_benign = AnalyzeTextRequest(content=SAMPLES["benign_corporate_meeting"]["eml"])
    rep_benign = analyze_text(req_benign)
    assert rep_benign["verdict"] == "low_risk"
    assert rep_benign["findings"] == []


def test_index_template_rendering():
    from app.main import index
    resp = index()
    content = resp.body.decode("utf-8")
    assert "PhishGuard" in content
    assert 'href="/static/logo.svg"' in content
    assert "Explainable Heuristic" in content
    assert "Fast-Track Threat Demos" in content


def test_document_analysis_checks_content_without_email_header_findings():
    from app.pipeline import analyze_document_text

    report = analyze_document_text(
        "Urgent: verify your password now at https://paypa1-login.example.xyz/",
        "notice.pdf",
        2048,
    )

    assert report["analysis_type"] == "document"
    assert report["subject"] == "notice.pdf"
    assert report["category_stats"]["headers"] == 0
    assert "AUTH_MISSING" not in _rule_ids(report)
    assert {"LANG_URGENCY", "LANG_CREDENTIAL_REQUEST"} <= _rule_ids(report)
    assert report["links"][0]["url"].startswith("https://")


def test_docx_extraction_includes_text_and_external_links():
    from io import BytesIO
    from zipfile import ZIP_DEFLATED, ZipFile

    from app.document_parser import extract_document_text

    content = BytesIO()
    with ZipFile(content, "w", ZIP_DEFLATED) as archive:
        archive.writestr(
            "word/document.xml",
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            '<w:body><w:p><w:r><w:t>Verify your account urgently</w:t></w:r>'
            '<w:hyperlink r:id="rId1"><w:r><w:t>Open document</w:t></w:r></w:hyperlink>'
            '</w:p></w:body></w:document>',
        )
        archive.writestr(
            "word/_rels/document.xml.rels",
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="hyperlink" Target="https://example.com/login" '
            'TargetMode="External"/></Relationships>',
        )

    extracted = extract_document_text(content.getvalue(), "notice.docx")
    assert "Verify your account urgently" in extracted
    assert "https://example.com/login" in extracted


def test_pdf_upload_route_extracts_and_analyzes_text():
    import asyncio
    from io import BytesIO

    from fastapi import UploadFile
    from pypdf import PdfWriter
    from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject

    from app.main import analyze_file

    writer = PdfWriter()
    page = writer.add_blank_page(width=612, height=792)
    font = DictionaryObject({
        NameObject("/Type"): NameObject("/Font"),
        NameObject("/Subtype"): NameObject("/Type1"),
        NameObject("/BaseFont"): NameObject("/Helvetica"),
    })
    page[NameObject("/Resources")] = DictionaryObject({
        NameObject("/Font"): DictionaryObject({NameObject("/F1"): writer._add_object(font)})
    })
    stream = DecodedStreamObject()
    stream.set_data(b"BT /F1 12 Tf 72 720 Td (Urgent verify your password) Tj ET")
    page[NameObject("/Contents")] = writer._add_object(stream)
    pdf = BytesIO()
    writer.write(pdf)

    report = asyncio.run(analyze_file(
        UploadFile(filename="notice.pdf", file=BytesIO(pdf.getvalue()))
    ))

    assert report["analysis_type"] == "document"
    assert report["subject"] == "notice.pdf"
    assert {"LANG_URGENCY", "LANG_CREDENTIAL_REQUEST"} <= _rule_ids(report)


def test_image_ocr_text_endpoint_returns_document_analysis():
    from app.main import AnalyzeDocumentTextRequest, analyze_document_ocr

    report = analyze_document_ocr(AnalyzeDocumentTextRequest(
        content="Urgent, verify your account at https://example.com/login",
        filename="screenshot.jpg",
        size_bytes=1234,
    ))

    assert report["analysis_type"] == "document"
    assert report["subject"] == "screenshot.jpg"
    assert report["links"][0]["url"] == "https://example.com/login"


