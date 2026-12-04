"""Unit tests for the phishing email parser, detection engine, and report generator."""

from __future__ import annotations

from pathlib import Path

import pytest

from src.analyzer import (
    analyze_email_bytes,
    analyze_email_file,
    defang_domain,
    defang_email,
    defang_ip,
    defang_url,
)
from src.parser import MAX_EMAIL_BYTES, get_registrable_domain, parse_email_bytes
from src.report import render_markdown_report

SAMPLES_DIR = Path(__file__).resolve().parent.parent / "samples"


def test_defanging_helpers() -> None:
    assert defang_url("https://evil.com/login?a=1") == "hxxps://evil[.]com/login?a=1"
    assert defang_url("http://198.51.100.42/test") == "hxxp://198[.]51[.]100[.]42/test"
    assert defang_domain("sub.evil.xyz") == "sub[.]evil[.]xyz"
    assert defang_ip("198.51.100.42") == "198[.]51[.]100[.]42"
    assert defang_email("attacker@evil.com") == "attacker[@]evil[.]com"


def test_registrable_domain_handles_subdomains_and_multipart_tlds() -> None:
    assert get_registrable_domain("mail.github.com") == "github.com"
    assert get_registrable_domain("alerts.bank.co.uk") == "bank.co.uk"
    assert get_registrable_domain("198.51.100.10") == "198.51.100.10"


def test_legitimate_sample_scores_low() -> None:
    result = analyze_email_file(str(SAMPLES_DIR / "01_legit_newsletter.eml"))
    assert result["risk_score"] < 25
    assert result["verdict"]["level"] == "low"
    assert result["authentication"]["spf"]["status"] == "pass"
    assert result["authentication"]["dkim"]["status"] == "pass"
    assert result["authentication"]["dmarc"]["status"] == "pass"
    assert len(result["hops"]) == 2
    # Internal LAN IP 10.12.4.18 should not be listed as a public IOC IP
    assert "10[.]12[.]4[.]18" not in result["iocs"]["public_ips"]
    assert "192[.]0[.]2[.]25" in result["iocs"]["public_ips"]


def test_credential_harvest_sample_scores_critical() -> None:
    result = analyze_email_file(str(SAMPLES_DIR / "02_credential_harvest.eml"))
    rule_ids = {f["rule_id"] for f in result["findings"]}

    assert result["risk_score"] >= 80
    assert result["verdict"]["level"] == "critical"
    assert {"AUTH-001", "AUTH-002", "AUTH-003"}.issubset(rule_ids)
    assert "URL-001" in rule_ids  # Deceptive anchor domain mismatch
    assert "URL-002" in rule_ids  # Raw IP URL
    assert "SE-003" in rule_ids   # Embedded HTML form & password input


def test_bec_sample_detects_lookalike_reply_to_and_userinfo_url() -> None:
    result = analyze_email_file(str(SAMPLES_DIR / "03_bec_invoice_fraud.eml"))
    rule_ids = {f["rule_id"] for f in result["findings"]}

    assert result["risk_score"] >= 80
    assert "ID-002" in rule_ids   # Reply-To mismatch
    assert "ID-003" in rule_ids   # Display name embedded foreign email
    assert "ID-005" in rule_ids   # paypa1.com homoglyph lookalike
    assert "URL-003" in rule_ids  # '@' userinfo URL trick
    assert "SE-001" in rule_ids   # Financial/wire urgency


def test_attachment_sample_detects_double_extension_punycode_and_shortener() -> None:
    result = analyze_email_file(str(SAMPLES_DIR / "04_malicious_attachment.eml"))
    rule_ids = {f["rule_id"] for f in result["findings"]}

    assert result["risk_score"] >= 80
    assert "ATT-001" in rule_ids  # .pdf.html double extension
    assert "ID-004" in rule_ids   # Punycode sender
    assert "URL-006" in rule_ids  # bit.ly shortener
    assert len(result["attachments"]) == 1
    assert result["attachments"][0]["filename"] == "Q4_Wire_Statement.pdf.html"
    assert len(result["attachments"][0]["sha256"]) == 64


def test_custom_org_domain_detects_targeted_typosquatting() -> None:
    raw = (
        b"From: CEO Office <ceo@acme-c0rp.com>\r\n"
        b"To: finance@acme-corp.com\r\n"
        b"Subject: Quick favor\r\n\r\n"
        b"Please review this request.\r\n"
    )
    without_org = analyze_email_bytes(raw, filename="targeted.eml")
    with_org = analyze_email_bytes(raw, filename="targeted.eml", org_domain="acme-corp.com")

    assert "ID-005" not in {f["rule_id"] for f in without_org["findings"]}
    assert "ID-005" in {f["rule_id"] for f in with_org["findings"]}
    assert with_org["risk_score"] > without_org["risk_score"]


def test_parser_rejects_empty_and_oversized_input() -> None:
    with pytest.raises(ValueError, match="empty"):
        parse_email_bytes(b"   \n ")

    with pytest.raises(ValueError, match="maximum supported size"):
        parse_email_bytes(b"A" * (MAX_EMAIL_BYTES + 1))


def test_markdown_report_renders_core_sections() -> None:
    result = analyze_email_file(str(SAMPLES_DIR / "02_credential_harvest.eml"))
    md = render_markdown_report(result)
    assert "# Phishing Email Triage Report" in md
    assert "## 1. Email Metadata & Authentication" in md
    assert "## 2. Detection Findings" in md
    assert "## 5. Defanged Indicators of Compromise (IOCs)" in md
    assert "hxxp://198[.]51[.]100[.]42" in md
