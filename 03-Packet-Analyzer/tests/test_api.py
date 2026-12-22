"""Integration tests for the PacketScope FastAPI backend."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from app import SAMPLES_DIR, app
from generate_samples import generate_all_samples

generate_all_samples(SAMPLES_DIR)
client = TestClient(app)


def test_health_and_index() -> None:
    r = client.get("/api/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"
    assert r.headers["X-Frame-Options"] == "DENY"

    idx = client.get("/")
    assert idx.status_code == 200
    assert "PacketScope" in idx.text


def test_samples_endpoints_and_traversal_block() -> None:
    res = client.get("/api/samples")
    assert res.status_code == 200
    assert len(res.json()) == 3

    detail = client.get("/api/samples/02_port_scan_and_syn_burst.pcap")
    assert detail.status_code == 200
    assert detail.json()["risk_score"] >= 60

    blocked = client.get("/api/samples/..%2Fapp.py")
    assert blocked.status_code == 404


def test_upload_and_markdown_export() -> None:
    pcap_bytes = (SAMPLES_DIR / "01_normal_browsing.pcap").read_bytes()
    res = client.post(
        "/api/analyze/upload",
        files={"file": ("uploaded.pcap", pcap_bytes, "application/vnd.tcpdump.pcap")},
    )
    assert res.status_code == 200
    analysis = res.json()
    assert analysis["verdict"]["level"] == "low"

    md = client.post("/api/report/markdown", json={"analysis": analysis})
    assert md.status_code == 200
    assert "# Network Packet Forensics Report" in md.text
