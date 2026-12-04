"""Integration tests for the FastAPI phishing triage backend."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app import app

client = TestClient(app)


def test_health_and_index_endpoints() -> None:
    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"
    assert health.headers["X-Content-Type-Options"] == "nosniff"
    assert health.headers["X-Frame-Options"] == "DENY"

    index = client.get("/")
    assert index.status_code == 200
    assert "PhishTriage" in index.text


def test_samples_listing_and_analysis() -> None:
    res = client.get("/api/samples")
    assert res.status_code == 200
    samples = res.json()
    assert len(samples) == 4

    detail = client.get("/api/samples/02_credential_harvest.eml")
    assert detail.status_code == 200
    payload = detail.json()
    assert payload["verdict"]["level"] == "critical"
    assert payload["risk_score"] >= 80


def test_sample_path_traversal_is_blocked() -> None:
    res = client.get("/api/samples/..%2Fapp.py")
    assert res.status_code == 404


def test_raw_analysis_and_markdown_export() -> None:
    raw_email = (
        "Authentication-Results: mx.local; spf=fail; dmarc=fail\n"
        "From: \"IT Helpdesk\" <admin@micros0ft.xyz>\n"
        "Reply-To: drop@evil-collect.top\n"
        "Subject: Urgent: Verify your password immediately\n\n"
        "Click here: http://203.0.113.55/login\n"
    )
    res = client.post(
        "/api/analyze/raw",
        json={"raw_email": raw_email, "filename": "raw_test.eml"},
    )
    assert res.status_code == 200
    analysis = res.json()
    assert analysis["risk_score"] >= 55

    md_res = client.post("/api/report/markdown", json={"analysis": analysis})
    assert md_res.status_code == 200
    assert "text/markdown" in md_res.headers["content-type"]
    assert "# Phishing Email Triage Report" in md_res.text


def test_upload_eml_endpoint() -> None:
    eml_bytes = (
        b"From: alerts@github.com\r\n"
        b"Authentication-Results: mx.local; spf=pass; dkim=pass; dmarc=pass\r\n"
        b"Subject: Weekly digest\r\n\r\n"
        b"All checks passed.\r\n"
    )
    res = client.post(
        "/api/analyze/upload",
        files={"file": ("clean.eml", eml_bytes, "message/rfc822")},
    )
    assert res.status_code == 200
    assert res.json()["verdict"]["level"] == "low"
