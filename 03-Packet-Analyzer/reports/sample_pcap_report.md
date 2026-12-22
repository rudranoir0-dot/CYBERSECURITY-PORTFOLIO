# Network Packet Forensics Report

- **Generated:** 2026-12-22 06:47:18 UTC
- **Capture File:** `03_dns_tunnel_and_cleartext_http.pcap` (1,514 bytes)
- **SHA-256:** `c1cf1c849b5add90779c42fc1954a556ba411157d91a147add5a79b348648c22`
- **Packets Analyzed:** 10 (1,330 bytes over 3.2s)
- **Risk Score:** **88 / 100**
- **Verdict:** **Critical — Active Malicious Traffic Patterns**
- **Recommended Action:** Isolate or rate-limit offending source IPs and escalate for incident response.
- **MITRE ATT&CK:** `T1071.004`, `T1190`, `T1552`, `T1595.002`

## 1. Protocol Distribution

| Protocol | Packets |
|---|---:|
| `DNS` | 8 |
| `HTTP` | 2 |

## 2. Security Findings

| Severity | Rule | MITRE | Impact | Finding |
|---|---|---|---:|---|
| **HIGH** | `NET-003` | `T1071.004` | +30 | High-entropy or oversized DNS queries (potential DNS tunneling) |
| **HIGH** | `NET-004` | `T1552` | +25 | Cleartext credentials transmitted over unencrypted HTTP |
| **MEDIUM** | `NET-006` | `T1190` | +18 | Sensitive web path or traversal probe over HTTP |
| **MEDIUM** | `NET-005` | `T1595.002` | +15 | Automated security scanner or scripting User-Agent detected |

### [HIGH] NET-003 — High-entropy or oversized DNS queries (potential DNS tunneling)

DNS queries contain unusually long or high-entropy subdomains, a classic indicator of data exfiltration or C2 over DNS.

**Evidence:**
- `10.0.30.42 queried a7f9c3e2b8104d9fa23e77c109b8d4e1f2a90c11.exfil-lab.xyz (TXT, len=54, entropy=3.75)`
- `10.0.30.42 queried 9c4e1b7a20d5f83e6a1190bc4472df8e19a3b6c0.exfil-lab.xyz (TXT, len=54, entropy=3.94)`
- `10.0.30.42 queried f18d44a9c72e5b30198a6f2d4e77c10b3a92e5d4.exfil-lab.xyz (TXT, len=54, entropy=3.94)`
- `10.0.30.42 queried 3b71e9a4c28f0d65e14a9b2c77d810f3a6c5e2b9.exfil-lab.xyz (TXT, len=54, entropy=3.97)`

### [HIGH] NET-004 — Cleartext credentials transmitted over unencrypted HTTP

HTTP requests carried Authorization headers or password form fields without TLS encryption.

**Evidence:**
- `198.51.100.99 -> 10.0.30.80:80 GET /admin/.env (Authorization: Basic)`
- `198.51.100.99 -> 10.0.30.80:80 POST /wp-login.php with cleartext credential parameters`

### [MEDIUM] NET-006 — Sensitive web path or traversal probe over HTTP

HTTP requests targeted sensitive files, admin endpoints, or path traversal sequences.

**Evidence:**
- `198.51.100.99 -> intranet.acme-corp.local GET /admin/.env`
- `198.51.100.99 -> intranet.acme-corp.local POST /wp-login.php`

### [MEDIUM] NET-005 — Automated security scanner or scripting User-Agent detected

HTTP traffic originated from a known scanning or automation User-Agent string.

**Evidence:**
- `198.51.100.99 -> intranet.acme-corp.local User-Agent: 'Nikto/2.5.0'`
- `198.51.100.99 -> intranet.acme-corp.local User-Agent: 'sqlmap/1.8'`

## 3. Top Conversations

| Source IP | Destination IP | Protocol | Packets | Bytes |
|---|---|---|---:|---:|
| `10.0.30.42` | `10.0.30.2` | `DNS` | 4 | 456 |
| `10.0.30.2` | `10.0.30.42` | `DNS` | 4 | 456 |
| `198.51.100.99` | `10.0.30.80` | `HTTP` | 2 | 418 |

## 4. Recommended SOC Actions

1. Block the suspicious DNS base domain at the recursive resolver and inspect the originating endpoint for C2 implants.
2. Enforce HTTPS/HSTS for authentication endpoints and rotate any credentials transmitted in cleartext.
3. Review WAF/web server logs for successful 200 OK responses to probed paths and restrict exposure of admin/.env routes.

---
*Scope & limitations: Static heuristic inspection of unencrypted headers and payloads in libpcap files. Encrypted TLS payloads are not decrypted; correlate alerts with firewall, IDS, and endpoint telemetry.*
