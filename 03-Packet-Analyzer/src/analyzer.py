"""Defensive network traffic analytics and anomaly detection engine."""

from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from typing import Any

from src.pcap_parser import parse_pcap_bytes, parse_pcap_file

SUSPICIOUS_UA_PATTERN = re.compile(
    r"\b(?:sqlmap|nikto|nmap|masscan|gobuster|dirbuster|hydra|curl|python-requests|wpscan|acunetix|zgrab)\b",
    re.IGNORECASE,
)
SENSITIVE_HTTP_PATH_PATTERN = re.compile(
    r"(?:/\.env|/wp-login|/admin|/phpmyadmin|/login|/auth|/etc/passwd|\.\./|union\s+select)",
    re.IGNORECASE,
)

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class NetworkFinding:
    """Single evidence-backed network anomaly detection finding."""

    rule_id: str
    title: str
    severity: str
    score_impact: int
    category: str
    mitre_attack: str
    summary: str
    evidence: list[str]


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _base_domain(fqdn: str) -> str:
    parts = [p for p in fqdn.lower().strip(".").split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    return ".".join(parts[-2:])


def _detect_port_scans(packets: list[dict[str, Any]], findings: list[NetworkFinding]) -> None:
    """Detect horizontal/vertical TCP SYN scans (many unique destination ports from one source)."""
    syn_ports_by_pair: dict[tuple[str, str], set[int]] = defaultdict(set)
    for pkt in packets:
        if (
            pkt["src_ip"]
            and pkt["dst_ip"]
            and pkt["dst_port"] is not None
            and "SYN" in pkt["tcp_flags"]
            and "ACK" not in pkt["tcp_flags"]
        ):
            syn_ports_by_pair[(pkt["src_ip"], pkt["dst_ip"])].add(pkt["dst_port"])

    scan_evidence: list[str] = []
    for (src_ip, dst_ip), ports in syn_ports_by_pair.items():
        if len(ports) >= 10:
            sample_ports = ", ".join(str(p) for p in sorted(ports)[:12])
            scan_evidence.append(
                f"{src_ip} -> {dst_ip}: {len(ports)} distinct TCP destination ports probed (e.g., {sample_ports})"
            )

    if scan_evidence:
        findings.append(
            NetworkFinding(
                rule_id="NET-001",
                title="TCP SYN port scan activity detected",
                severity="high",
                score_impact=30,
                category="Reconnaissance",
                mitre_attack="T1046",
                summary="A single source IP sent TCP SYN probes to many distinct ports on a target host, consistent with active port scanning.",
                evidence=scan_evidence[:5],
            )
        )


def _detect_syn_burst(packets: list[dict[str, Any]], findings: list[NetworkFinding]) -> None:
    """Detect defensive indicators of a TCP SYN flood / half-open connection burst."""
    syn_by_target: Counter[tuple[str, int]] = Counter()
    synack_by_target: Counter[tuple[str, int]] = Counter()
    ack_by_target: Counter[tuple[str, int]] = Counter()

    for pkt in packets:
        flags = set(pkt["tcp_flags"])
        if flags == {"SYN"} and pkt["dst_ip"] and pkt["dst_port"] is not None:
            syn_by_target[(pkt["dst_ip"], pkt["dst_port"])] += 1
        elif {"SYN", "ACK"}.issubset(flags) and pkt["src_ip"] and pkt["src_port"] is not None:
            synack_by_target[(pkt["src_ip"], pkt["src_port"])] += 1
        elif flags == {"ACK"} and pkt["dst_ip"] and pkt["dst_port"] is not None:
            ack_by_target[(pkt["dst_ip"], pkt["dst_port"])] += 1

    flood_ev: list[str] = []
    for target, syn_count in syn_by_target.items():
        completed_acks = ack_by_target[target]
        if syn_count >= 25 and completed_acks < syn_count * 0.25:
            dst_ip, dst_port = target
            flood_ev.append(
                f"Target {dst_ip}:{dst_port} received {syn_count} SYN packets with only {completed_acks} completing ACK handshakes"
            )

    if flood_ev:
        findings.append(
            NetworkFinding(
                rule_id="NET-002",
                title="Unbalanced TCP SYN burst (potential SYN flood)",
                severity="critical",
                score_impact=35,
                category="Availability / DoS Detection",
                mitre_attack="T1498.001",
                summary="High volume of half-open TCP SYN packets targeting a single service port with minimal handshake completion.",
                evidence=flood_ev[:5],
            )
        )


def _detect_dns_anomalies(packets: list[dict[str, Any]], findings: list[NetworkFinding]) -> None:
    """Detect high-entropy / overly long DNS queries indicative of DNS tunneling or DGA."""
    suspicious_queries: list[str] = []
    queries_per_base: Counter[str] = Counter()

    for pkt in packets:
        qname = pkt.get("dns_query", "")
        if not qname or pkt.get("dns_is_response"):
            continue
        base = _base_domain(qname)
        queries_per_base[base] += 1
        subdomain = qname[: -(len(base) + 1)] if qname.endswith("." + base) else ""
        entropy = _shannon_entropy(subdomain.replace(".", ""))

        if len(qname) >= 52 or (len(subdomain) >= 24 and entropy >= 3.6):
            suspicious_queries.append(
                f"{pkt['src_ip']} queried {qname} ({pkt['dns_qtype']}, len={len(qname)}, entropy={entropy:.2f})"
            )

    if suspicious_queries:
        findings.append(
            NetworkFinding(
                rule_id="NET-003",
                title="High-entropy or oversized DNS queries (potential DNS tunneling)",
                severity="high",
                score_impact=30,
                category="Command & Control / Exfiltration",
                mitre_attack="T1071.004",
                summary="DNS queries contain unusually long or high-entropy subdomains, a classic indicator of data exfiltration or C2 over DNS.",
                evidence=suspicious_queries[:6],
            )
        )


def _detect_http_anomalies(packets: list[dict[str, Any]], findings: list[NetworkFinding]) -> None:
    """Detect cleartext HTTP credentials, sensitive path probing, and scanner User-Agents."""
    cleartext_auth_ev: list[str] = []
    scanner_ev: list[str] = []
    sensitive_path_ev: list[str] = []

    for pkt in packets:
        if pkt["protocol"] != "HTTP" or not pkt["http_method"]:
            continue

        if pkt["http_has_auth"]:
            cleartext_auth_ev.append(
                f"{pkt['src_ip']} -> {pkt['dst_ip']}:{pkt['dst_port']} {pkt['http_method']} {pkt['http_path']} (Authorization: {pkt['http_auth_scheme']})"
            )
        elif pkt["http_method"] == "POST" and any(
            token in pkt["payload_preview"].lower() for token in ("password=", "passwd=", "pwd=", "token=")
        ):
            cleartext_auth_ev.append(
                f"{pkt['src_ip']} -> {pkt['dst_ip']}:{pkt['dst_port']} POST {pkt['http_path']} with cleartext credential parameters"
            )

        if pkt["http_user_agent"] and SUSPICIOUS_UA_PATTERN.search(pkt["http_user_agent"]):
            scanner_ev.append(
                f"{pkt['src_ip']} -> {pkt['http_host'] or pkt['dst_ip']} User-Agent: '{pkt['http_user_agent']}'"
            )

        if pkt["http_path"] and SENSITIVE_HTTP_PATH_PATTERN.search(pkt["http_path"]):
            sensitive_path_ev.append(
                f"{pkt['src_ip']} -> {pkt['http_host'] or pkt['dst_ip']} {pkt['http_method']} {pkt['http_path']}"
            )

    if cleartext_auth_ev:
        findings.append(
            NetworkFinding(
                rule_id="NET-004",
                title="Cleartext credentials transmitted over unencrypted HTTP",
                severity="high",
                score_impact=25,
                category="Credential Exposure",
                mitre_attack="T1552",
                summary="HTTP requests carried Authorization headers or password form fields without TLS encryption.",
                evidence=cleartext_auth_ev[:5],
            )
        )

    if scanner_ev:
        findings.append(
            NetworkFinding(
                rule_id="NET-005",
                title="Automated security scanner or scripting User-Agent detected",
                severity="medium",
                score_impact=15,
                category="Reconnaissance",
                mitre_attack="T1595.002",
                summary="HTTP traffic originated from a known scanning or automation User-Agent string.",
                evidence=scanner_ev[:5],
            )
        )

    if sensitive_path_ev:
        findings.append(
            NetworkFinding(
                rule_id="NET-006",
                title="Sensitive web path or traversal probe over HTTP",
                severity="medium",
                score_impact=18,
                category="Web Probing",
                mitre_attack="T1190",
                summary="HTTP requests targeted sensitive files, admin endpoints, or path traversal sequences.",
                evidence=sensitive_path_ev[:5],
            )
        )


def _compute_verdict(score: int) -> dict[str, str]:
    if score >= 75:
        return {
            "level": "critical",
            "label": "Critical — Active Malicious Traffic Patterns",
            "action": "Isolate or rate-limit offending source IPs and escalate for incident response.",
        }
    if score >= 45:
        return {
            "level": "high",
            "label": "High Risk — Suspicious Network Anomalies",
            "action": "Investigate flagged hosts, inspect full payloads, and correlate with firewall/IDS logs.",
        }
    if score >= 20:
        return {
            "level": "medium",
            "label": "Moderate — Notable Security Signals",
            "action": "Review flagged HTTP/DNS records and verify whether traffic is authorized.",
        }
    return {
        "level": "low",
        "label": "Low Risk — Baseline Traffic Observed",
        "action": "No strong anomaly signatures fired in this capture.",
    }


def _build_recommendations(findings: list[NetworkFinding]) -> list[str]:
    recs: list[str] = []
    rule_ids = {f.rule_id for f in findings}
    if "NET-001" in rule_ids:
        recs.append("Verify whether the scanning source IP is an authorized vulnerability scanner; otherwise block at perimeter firewall.")
    if "NET-002" in rule_ids:
        recs.append("Enable SYN cookies, tune TCP backlog limits, and apply upstream rate-limiting or DDoS scrubbing on the targeted port.")
    if "NET-003" in rule_ids:
        recs.append("Block the suspicious DNS base domain at the recursive resolver and inspect the originating endpoint for C2 implants.")
    if "NET-004" in rule_ids:
        recs.append("Enforce HTTPS/HSTS for authentication endpoints and rotate any credentials transmitted in cleartext.")
    if {"NET-005", "NET-006"} & rule_ids:
        recs.append("Review WAF/web server logs for successful 200 OK responses to probed paths and restrict exposure of admin/.env routes.")
    if not recs:
        recs.append("Capture traffic appears consistent with normal baseline communication. Retain PCAP for historical baselining if needed.")
    return recs


def analyze_parsed_pcap(parsed: dict[str, Any]) -> dict[str, Any]:
    """Run telemetry aggregation and defensive anomaly rules on parsed PCAP output."""
    packets: list[dict[str, Any]] = parsed["packets"]
    protocol_counts = Counter(p["protocol"] for p in packets)
    src_ip_counts = Counter(p["src_ip"] for p in packets if p["src_ip"])
    dst_port_counts = Counter(p["dst_port"] for p in packets if p["dst_port"] is not None)
    dns_domains = Counter(p["dns_query"] for p in packets if p["dns_query"] and not p["dns_is_response"])

    conversations: dict[tuple[str, str, str], dict[str, Any]] = {}
    total_bytes = 0
    for p in packets:
        total_bytes += p["captured_len"]
        if not p["src_ip"] or not p["dst_ip"]:
            continue
        key = (p["src_ip"], p["dst_ip"], p["protocol"])
        if key not in conversations:
            conversations[key] = {
                "src_ip": p["src_ip"],
                "dst_ip": p["dst_ip"],
                "protocol": p["protocol"],
                "packets": 0,
                "bytes": 0,
            }
        conversations[key]["packets"] += 1
        conversations[key]["bytes"] += p["captured_len"]

    top_conversations = sorted(
        conversations.values(), key=lambda c: (-c["packets"], -c["bytes"])
    )[:15]

    findings: list[NetworkFinding] = []
    _detect_port_scans(packets, findings)
    _detect_syn_burst(packets, findings)
    _detect_dns_anomalies(packets, findings)
    _detect_http_anomalies(packets, findings)

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 99), -f.score_impact, f.rule_id))
    risk_score = min(100, sum(f.score_impact for f in findings))
    verdict = _compute_verdict(risk_score)
    mitre_techniques = sorted({f.mitre_attack for f in findings if f.mitre_attack})

    return {
        "file": parsed["file"],
        "risk_score": risk_score,
        "verdict": verdict,
        "mitre_techniques": mitre_techniques,
        "summary": {
            "total_packets": len(packets),
            "total_bytes": total_bytes,
            "unique_src_ips": len(src_ip_counts),
            "unique_dst_ips": len({p["dst_ip"] for p in packets if p["dst_ip"]}),
            "unique_dns_queries": len(dns_domains),
            "protocol_distribution": dict(protocol_counts.most_common()),
            "top_talkers": [
                {"ip": ip, "packets": count} for ip, count in src_ip_counts.most_common(10)
            ],
            "top_dst_ports": [
                {"port": port, "packets": count} for port, count in dst_port_counts.most_common(10)
            ],
            "top_dns_queries": [
                {"domain": dom, "count": count} for dom, count in dns_domains.most_common(10)
            ],
            "conversations": top_conversations,
        },
        "findings": [asdict(f) for f in findings],
        "recommendations": _build_recommendations(findings),
        "packets": packets[:500],  # Cap browser table payload at 500 rows for snappy UI
        "packets_truncated": len(packets) > 500,
        "warnings": parsed["warnings"],
    }


def analyze_pcap_bytes(raw_bytes: bytes, filename: str = "capture.pcap") -> dict[str, Any]:
    parsed = parse_pcap_bytes(raw_bytes, filename=filename)
    return analyze_parsed_pcap(parsed)


def analyze_pcap_file(path: str) -> dict[str, Any]:
    parsed = parse_pcap_file(path)
    return analyze_parsed_pcap(parsed)
