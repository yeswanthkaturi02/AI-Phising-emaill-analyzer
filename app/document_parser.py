from __future__ import annotations

from io import BytesIO
from pathlib import PurePosixPath
from xml.etree import ElementTree
from zipfile import BadZipFile, ZipFile

from pypdf import PdfReader

MAX_DOCUMENT_TEXT_CHARS = 1_000_000
MAX_DOCX_UNCOMPRESSED_BYTES = 30 * 1024 * 1024
MAX_DOCX_ENTRIES = 1_000
MAX_PDF_PAGES = 50

WORD_NS = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
REL_NS = "{http://schemas.openxmlformats.org/package/2006/relationships}"


def _check_text_size(text: str) -> str:
    if len(text) > MAX_DOCUMENT_TEXT_CHARS:
        raise ValueError("Extracted text exceeds the 1 MB analysis limit.")
    return text


def _extract_pdf(raw: bytes) -> str:
    reader = PdfReader(BytesIO(raw), strict=False)
    if reader.is_encrypted:
        raise ValueError("Encrypted PDFs are not supported.")
    if len(reader.pages) > MAX_PDF_PAGES:
        raise ValueError(f"PDFs are limited to {MAX_PDF_PAGES} pages.")

    text_parts: list[str] = []
    for page in reader.pages:
        text_parts.append(page.extract_text() or "")
        for annotation_ref in page.get("/Annots", []):
            annotation = annotation_ref.get_object()
            action = annotation.get("/A")
            if action:
                uri = action.get_object().get("/URI")
                if uri:
                    text_parts.append(str(uri))
        _check_text_size("\n".join(text_parts))
    return "\n".join(text_parts).strip()


def _extract_docx(raw: bytes) -> str:
    try:
        with ZipFile(BytesIO(raw)) as archive:
            entries = archive.infolist()
            if len(entries) > MAX_DOCX_ENTRIES:
                raise ValueError("Word document contains too many files.")
            if sum(entry.file_size for entry in entries) > MAX_DOCX_UNCOMPRESSED_BYTES:
                raise ValueError("Word document expands beyond the 30 MB limit.")

            names = {entry.filename for entry in entries}
            if "word/document.xml" not in names:
                raise ValueError("This is not a supported Word DOCX document.")
            document = ElementTree.fromstring(archive.read("word/document.xml"))
            paragraphs = [
                "".join(node.text or "" for node in paragraph.iter(f"{WORD_NS}t"))
                for paragraph in document.iter(f"{WORD_NS}p")
            ]

            text_parts = [text for text in paragraphs if text]
            if "word/_rels/document.xml.rels" in names:
                relationships = ElementTree.fromstring(
                    archive.read("word/_rels/document.xml.rels")
                )
                text_parts.extend(
                    relation.attrib["Target"]
                    for relation in relationships.iter(f"{REL_NS}Relationship")
                    if relation.attrib.get("TargetMode") == "External"
                    and relation.attrib.get("Target", "").startswith(("http://", "https://"))
                )
            return _check_text_size("\n".join(text_parts)).strip()
    except BadZipFile as exc:
        raise ValueError("Could not read the Word document.") from exc


def extract_document_text(raw: bytes, filename: str) -> str:
    extension = PurePosixPath(filename.replace("\\", "/")).suffix.lower()
    if extension == ".pdf":
        text = _extract_pdf(raw)
    elif extension == ".docx":
        text = _extract_docx(raw)
    else:
        raise ValueError("Supported document formats are PDF and DOCX.")

    if not text:
        raise ValueError(
            "No readable text was found. Scanned PDFs and image-only documents are not supported."
        )
    return text
