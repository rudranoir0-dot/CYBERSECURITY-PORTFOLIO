"""FastAPI backend for the Network Packet & PCAP Forensic Analyzer."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from src.analyzer import analyze_pcap_bytes
from src.pcap_parser import MAX_PCAP_BYTES
from src.report import render_markdown_report

BASE_DIR = Path(__file__).resolve().parent
SAMPLES_DIR = BASE_DIR / "samples"
STATIC_DIR = BASE_DIR / "static"

SAMPLE_CATALOG: dict[str, dict[str, str]] = {
    "01_normal_browsing.pcap": {
        "title": "Normal Baseline Traffic",
        "tag": "Baseline",
        "description": "Routine DNS lookups, completed TLS handshake, and ICMP ping.",
    },
    "02_port_scan_and_syn_burst.pcap": {
        "title": "Port Scan & SYN Burst",
        "tag": "Recon + DoS",
        "description": "17-port TCP SYN scan plus unbalanced half-open SYN burst against port 80.",
    },
    "03_dns_tunnel_and_cleartext_http.pcap": {
        "title": "DNS Tunnel & Cleartext HTTP",
        "tag": "Exfil + Creds",
        "description": "High-entropy TXT DNS tunneling queries, Nikto/sqlmap probes, and cleartext HTTP auth.",
    },
}

app = FastAPI(
    title="PacketScope — Network Packet Analyzer API",
    description="Defensive libpcap (.pcap) forensics parser and traffic anomaly detector.",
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
    return {"status": "ok", "service": "packet-analyzer"}


@app.get("/api/samples")
def list_samples() -> list[dict[str, str]]:
    items: list[dict[str, str]] = []
    for filename, meta in SAMPLE_CATALOG.items():
        if (SAMPLES_DIR / filename).is_file():
            items.append({"id": filename, **meta})
    return items


@app.get("/api/samples/{sample_id}")
def analyze_sample(sample_id: str) -> dict[str, Any]:
    if sample_id not in SAMPLE_CATALOG:
        raise HTTPException(status_code=404, detail="Unknown sample ID.")
    sample_path = SAMPLES_DIR / sample_id
    if not sample_path.is_file():
        raise HTTPException(status_code=404, detail="Sample PCAP missing on disk.")
    return analyze_pcap_bytes(sample_path.read_bytes(), filename=sample_id)


@app.post("/api/analyze/upload")
async def analyze_upload(file: UploadFile = File(...)) -> dict[str, Any]:
    raw_bytes = await file.read(MAX_PCAP_BYTES + 1)
    if len(raw_bytes) > MAX_PCAP_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"File exceeds {MAX_PCAP_BYTES // (1024 * 1024)} MB limit.",
        )
    safe_name = Path(file.filename or "capture.pcap").name
    try:
        return analyze_pcap_bytes(raw_bytes, filename=safe_name)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/report/markdown", response_class=PlainTextResponse)
def export_markdown_report(payload: ReportRequest) -> PlainTextResponse:
    try:
        md = render_markdown_report(payload.analysis)
    except (KeyError, TypeError) as exc:
        raise HTTPException(status_code=400, detail="Invalid analysis payload.") from exc
    return PlainTextResponse(
        content=md,
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="pcap_forensics_report.md"'},
    )
