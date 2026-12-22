"""Unit tests for the pure-Python PCAP parser, anomaly detector, and report generator."""

from __future__ import annotations

from pathlib import Path

import pytest

from generate_samples import generate_all_samples
from src.analyzer import analyze_pcap_file
from src.pcap_parser import parse_pcap_bytes
from src.report import render_markdown_report


@pytest.fixture(scope="module")
def sample_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    d = tmp_path_factory.mktemp("pcap_samples")
    generate_all_samples(d)
    return d


def test_normal_browsing_scores_low(sample_dir: Path) -> None:
    result = analyze_pcap_file(str(sample_dir / "01_normal_browsing.pcap"))
    assert result["risk_score"] < 20
    assert result["verdict"]["level"] == "low"
    protos = result["summary"]["protocol_distribution"]
    assert "DNS" in protos
    assert "ICMP" in protos
    assert "TLS" in protos


def test_port_scan_and_syn_burst_detected(sample_dir: Path) -> None:
    result = analyze_pcap_file(str(sample_dir / "02_port_scan_and_syn_burst.pcap"))
    rule_ids = {f["rule_id"] for f in result["findings"]}
    assert "NET-001" in rule_ids  # TCP SYN port scan
    assert "NET-002" in rule_ids  # Unbalanced SYN burst
    assert result["risk_score"] >= 60


def test_dns_tunnel_and_cleartext_http_detected(sample_dir: Path) -> None:
    result = analyze_pcap_file(str(sample_dir / "03_dns_tunnel_and_cleartext_http.pcap"))
    rule_ids = {f["rule_id"] for f in result["findings"]}
    assert "NET-003" in rule_ids  # High-entropy DNS tunneling
    assert "NET-004" in rule_ids  # Cleartext HTTP credentials
    assert "NET-005" in rule_ids  # Scanner User-Agent (Nikto/sqlmap)
    assert "NET-006" in rule_ids  # Sensitive path probe (/.env, /wp-login.php)
    assert result["verdict"]["level"] == "critical"


def test_invalid_and_pcapng_rejected() -> None:
    with pytest.raises(ValueError, match="empty"):
        parse_pcap_bytes(b"short")
    with pytest.raises(ValueError, match="PCAPNG"):
        parse_pcap_bytes(b"\x0a\x0d\x0d\x0a" + b"\x00" * 40)


def test_markdown_report_contains_core_sections(sample_dir: Path) -> None:
    result = analyze_pcap_file(str(sample_dir / "03_dns_tunnel_and_cleartext_http.pcap"))
    md = render_markdown_report(result)
    assert "# Network Packet Forensics Report" in md
    assert "## 1. Protocol Distribution" in md
    assert "## 2. Security Findings" in md
    assert "NET-003" in md
