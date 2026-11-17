from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from .document_parser import MAX_DOCUMENT_TEXT_CHARS, extract_document_text
from .pipeline import analyze_document_text, analyze_eml
from .rules import RULES
from .samples import SAMPLES

MAX_UPLOAD_BYTES = 10 * 1024 * 1024
BASE_DIR = Path(__file__).resolve().parent.parent

app = FastAPI(
    title="PhishGuard Security Intelligence API",
    description="Explainable heuristic and probabilistic phishing analysis service.",
    version="0.2.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

static_dir = BASE_DIR / "static"
if static_dir.exists():
    app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")


class AnalyzeTextRequest(BaseModel):
    content: str


class AnalyzeDocumentTextRequest(BaseModel):
    content: str
    filename: str
    size_bytes: int


@app.get("/", response_class=HTMLResponse)
def index() -> HTMLResponse:
    template_path = BASE_DIR / "templates" / "index.html"
    if not template_path.exists():
        raise HTTPException(status_code=404, detail="Template not found")
    html = template_path.read_text(encoding="utf-8")
    return HTMLResponse(html)


@app.get("/health")
def health() -> dict:
    return {
        "status": "ok",
        "service": "PhishGuard",
        "version": "0.2.0",
        "active_rules": len(RULES),
        "available_samples": len(SAMPLES),
    }


@app.get("/api/rules")
def list_rules() -> list[dict]:
    """Return the indicator catalog for user inspection."""
    return [
        {
            "id": r.id,
            "category": r.category,
            "title": r.title,
            "description": r.description,
            "severity": r.severity.value,
            "weight": r.weight,
            "action": r.action,
        }
        for r in RULES.values()
    ]


@app.get("/api/samples")
def list_samples() -> dict:
    """Return curated sample emails for testing without requiring local .eml files."""
    return SAMPLES


@app.post("/api/analyze")
async def analyze_file(file: UploadFile = File(...)) -> dict:
    """Analyze an uploaded email (.eml/.txt) or text-based document (.pdf/.docx)."""
    filename = file.filename or ""
    extension = Path(filename.replace("\\", "/")).suffix.lower()
    supported_email_extensions = {".eml", ".txt"}
    supported_document_extensions = {".pdf", ".docx"}
    if extension not in supported_email_extensions | supported_document_extensions:
        raise HTTPException(
            status_code=415,
            detail="Supported uploads are .eml, .txt, .pdf, and .docx. Image files use browser OCR.",
        )

    raw = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(raw) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="File exceeds the 10 MB limit.")
    try:
        if extension in supported_document_extensions:
            text = extract_document_text(raw, filename)
            return analyze_document_text(text, Path(filename.replace("\\", "/")).name, len(raw))
        return analyze_eml(raw)
    except Exception as exc:  # pragma: no cover - API boundary
        raise HTTPException(status_code=422, detail=f"Could not analyse file: {exc}") from exc


@app.post("/api/analyze-document-text")
def analyze_document_ocr(payload: AnalyzeDocumentTextRequest) -> dict:
    """Analyze OCR text extracted in the browser from a local image."""
    filename = Path(payload.filename.replace("\\", "/")).name[:255]
    if Path(filename).suffix.lower() not in {".jpg", ".jpeg", ".png"}:
        raise HTTPException(status_code=415, detail="OCR text must come from a JPG, JPEG, or PNG image.")
    content = payload.content.strip()
    if not content:
        raise HTTPException(status_code=400, detail="No readable text was found in the image.")
    if len(content.encode("utf-8")) > MAX_DOCUMENT_TEXT_CHARS:
        raise HTTPException(status_code=413, detail="Extracted text exceeds the 1 MB limit.")
    if payload.size_bytes < 0 or payload.size_bytes > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Image exceeds the 10 MB limit.")
    return analyze_document_text(content, filename or "image", payload.size_bytes)


@app.post("/api/analyze-text")
def analyze_text(payload: AnalyzeTextRequest) -> dict:
    """Analyze raw email text or headers/body provided directly."""
    if not payload.content or not payload.content.strip():
        raise HTTPException(status_code=400, detail="Email content cannot be empty.")
    raw = payload.content.encode("utf-8")
    if len(raw) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Message exceeds the 10 MB limit.")
    try:
        return analyze_eml(raw)
    except Exception as exc:  # pragma: no cover - API boundary
        raise HTTPException(status_code=422, detail=f"Could not analyse message: {exc}") from exc
