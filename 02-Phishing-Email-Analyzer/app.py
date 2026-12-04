"""FastAPI backend for the Phishing Email Analyzer SOC Workbench."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from src.analyzer import analyze_email_bytes
from src.parser import MAX_EMAIL_BYTES
from src.report import render_markdown_report

BASE_DIR = Path(__file__).resolve().parent
SAMPLES_DIR = BASE_DIR / "samples"
STATIC_DIR = BASE_DIR / "static"

SAMPLE_CATALOG: dict[str, dict[str, str]] = {
    "01_legit_newsletter.eml": {
        "title": "Legitimate Security Digest",
        "tag": "Benign Baseline",
        "description": "GitHub dependency summary with passing SPF, DKIM, and DMARC.",
    },
    "02_credential_harvest.eml": {
        "title": "M365 Credential Harvest",
        "tag": "Critical Phish",
        "description": "SPF/DKIM/DMARC fail, deceptive anchor link to raw IP, embedded password form.",
    },
    "03_bec_invoice_fraud.eml": {
        "title": "BEC Wire Fraud & Spoof",
        "tag": "BEC / Lookalike",
        "description": "Homoglyph domain (paypa1), Reply-To redirect, '@' URL trick, wire urgency.",
    },
    "04_malicious_attachment.eml": {
        "title": "HTML Smuggling Attachment",
        "tag": "Malware Delivery",
        "description": "Double-extension .pdf.html attachment, punycode sender, and URL shortener.",
    },
}

app = FastAPI(
    title="Phishing Email Analyzer API",
    description="Defensive SOC phishing triage API for RFC-5322 / .eml forensic inspection.",
    version="1.0.0",
)


@app.middleware("http")
async def add_security_headers(request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'none'"
    )
    return response


if STATIC_DIR.is_dir():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


class RawEmailRequest(BaseModel):
    raw_email: str = Field(..., min_length=1, description="Raw RFC-5322 email headers and body")
    filename: str = Field(default="pasted_email.eml", max_length=255)
    org_domain: str | None = Field(default=None, max_length=255)


class ReportRequest(BaseModel):
    analysis: dict[str, Any]


@app.get("/", include_in_schema=False)
def serve_index() -> FileResponse:
    index_file = STATIC_DIR / "index.html"
    if not index_file.is_file():
        raise HTTPException(status_code=404, detail="Frontend assets not found.")
    return FileResponse(index_file)


@app.get("/api/health")
def health_check() -> dict[str, str]:
    return {"status": "ok", "service": "phishing-email-analyzer"}


@app.get("/api/samples")
def list_samples() -> list[dict[str, str]]:
    items: list[dict[str, str]] = []
    for filename, meta in SAMPLE_CATALOG.items():
        if (SAMPLES_DIR / filename).is_file():
            items.append({"id": filename, **meta})
    return items


@app.get("/api/samples/{sample_id}")
def analyze_sample(
    sample_id: str,
    org_domain: str | None = Query(default=None, max_length=255),
) -> dict[str, Any]:
    if sample_id not in SAMPLE_CATALOG:
        raise HTTPException(status_code=404, detail="Unknown sample ID.")
    sample_path = SAMPLES_DIR / sample_id
    if not sample_path.is_file():
        raise HTTPException(status_code=404, detail="Sample file missing on disk.")
    return analyze_email_bytes(
        sample_path.read_bytes(),
        filename=sample_id,
        org_domain=org_domain or None,
    )


@app.post("/api/analyze/upload")
async def analyze_upload(
    file: UploadFile = File(...),
    org_domain: str | None = Form(default=None),
) -> dict[str, Any]:
    raw_bytes = await file.read(MAX_EMAIL_BYTES + 1)
    if len(raw_bytes) > MAX_EMAIL_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"File exceeds {MAX_EMAIL_BYTES // (1024 * 1024)} MB limit.",
        )
    safe_name = Path(file.filename or "uploaded.eml").name
    try:
        return analyze_email_bytes(
            raw_bytes,
            filename=safe_name,
            org_domain=org_domain or None,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/analyze/raw")
def analyze_raw(payload: RawEmailRequest) -> dict[str, Any]:
    raw_bytes = payload.raw_email.encode("utf-8", errors="replace")
    if len(raw_bytes) > MAX_EMAIL_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"Input exceeds {MAX_EMAIL_BYTES // (1024 * 1024)} MB limit.",
        )
    safe_name = Path(payload.filename or "pasted_email.eml").name
    try:
        return analyze_email_bytes(
            raw_bytes,
            filename=safe_name,
            org_domain=payload.org_domain or None,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/report/markdown", response_class=PlainTextResponse)
def export_markdown_report(payload: ReportRequest) -> PlainTextResponse:
    try:
        md_content = render_markdown_report(payload.analysis)
    except (KeyError, TypeError) as exc:
        raise HTTPException(status_code=400, detail="Invalid analysis payload.") from exc
    return PlainTextResponse(
        content=md_content,
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="phishing_triage_report.md"'},
    )
