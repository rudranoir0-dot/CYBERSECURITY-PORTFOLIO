"""Generate realistic, Wireshark-compatible synthetic .pcap lab captures."""

from __future__ import annotations

import ipaddress
import struct
from pathlib import Path

BASE_EPOCH = 1797931200.0  # Fixed UTC timestamp for reproducible lab captures


def _mac_bytes(mac_str: str) -> bytes:
    return bytes(int(part, 16) for part in mac_str.split(":"))


def _ipv4_header(src_ip: str, dst_ip: str, proto: int, payload_len: int, ttl: int = 64) -> bytes:
    total_len = 20 + payload_len
    return struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        0x1234,
        0,
        ttl,
        proto,
        0,
        ipaddress.IPv4Address(src_ip).packed,
        ipaddress.IPv4Address(dst_ip).packed,
    )


def _eth_ipv4_frame(
    src_mac: str,
    dst_mac: str,
    src_ip: str,
    dst_ip: str,
    proto: int,
    l4_bytes: bytes,
) -> bytes:
    eth = _mac_bytes(dst_mac) + _mac_bytes(src_mac) + struct.pack("!H", 0x0800)
    ip_hdr = _ipv4_header(src_ip, dst_ip, proto, len(l4_bytes))
    return eth + ip_hdr + l4_bytes


def _tcp_packet(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    flags: int,
    payload: bytes = b"",
    seq: int = 1000,
    ack: int = 0,
) -> bytes:
    tcp_hdr = struct.pack(
        "!HHIIBBHHH",
        src_port,
        dst_port,
        seq,
        ack,
        (5 << 4),
        flags,
        65535,
        0,
        0,
    )
    return _eth_ipv4_frame(
        "02:00:00:00:00:01",
        "02:00:00:00:00:02",
        src_ip,
        dst_ip,
        6,
        tcp_hdr + payload,
    )


def _udp_packet(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    payload: bytes,
) -> bytes:
    udp_hdr = struct.pack("!HHHH", src_port, dst_port, 8 + len(payload), 0)
    return _eth_ipv4_frame(
        "02:00:00:00:00:01",
        "02:00:00:00:00:02",
        src_ip,
        dst_ip,
        17,
        udp_hdr + payload,
    )


def _icmp_echo(src_ip: str, dst_ip: str, is_reply: bool = False) -> bytes:
    icmp_type = 0 if is_reply else 8
    icmp = struct.pack("!BBHHH", icmp_type, 0, 0, 1, 1) + b"ping-lab-data"
    return _eth_ipv4_frame("02:00:00:00:00:01", "02:00:00:00:00:02", src_ip, dst_ip, 1, icmp)


def _dns_query_payload(domain: str, qtype: int = 1, tx_id: int = 0x1A2B, is_response: bool = False) -> bytes:
    flags = 0x8180 if is_response else 0x0100
    header = struct.pack("!HHHHHH", tx_id, flags, 1, 1 if is_response else 0, 0, 0)
    qname = b"".join(bytes([len(label)]) + label.encode("ascii") for label in domain.split(".")) + b"\x00"
    question = qname + struct.pack("!HH", qtype, 1)
    return header + question


def write_pcap(path: Path, records: list[tuple[float, bytes]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    # Standard little-endian microsecond libpcap global header (LINKTYPE_ETHERNET = 1)
    global_hdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    chunks = [global_hdr]
    for ts, frame in records:
        ts_sec = int(ts)
        ts_usec = int((ts - ts_sec) * 1_000_000)
        chunks.append(struct.pack("<IIII", ts_sec, ts_usec, len(frame), len(frame)))
        chunks.append(frame)
    path.write_bytes(b"".join(chunks))


def generate_all_samples(samples_dir: Path) -> list[Path]:
    created: list[Path] = []

    # 1. Normal Baseline Traffic (DNS + TLS + ICMP)
    t = BASE_EPOCH
    normal: list[tuple[float, bytes]] = []
    for idx, dom in enumerate(("docs.python.org", "github.com", "status.cloudflare.com")):
        normal.append((t + idx * 0.4, _udp_packet("10.0.10.25", "10.0.10.2", 52100 + idx, 53, _dns_query_payload(dom, tx_id=100 + idx))))
        normal.append((t + idx * 0.4 + 0.02, _udp_packet("10.0.10.2", "10.0.10.25", 53, 52100 + idx, _dns_query_payload(dom, tx_id=100 + idx, is_response=True))))
    # Complete TCP + TLS handshake
    normal.append((t + 1.5, _tcp_packet("10.0.10.25", "192.0.2.44", 54110, 443, 0x02)))
    normal.append((t + 1.52, _tcp_packet("192.0.2.44", "10.0.10.25", 443, 54110, 0x12)))
    normal.append((t + 1.54, _tcp_packet("10.0.10.25", "192.0.2.44", 54110, 443, 0x10)))
    normal.append((t + 1.58, _tcp_packet("10.0.10.25", "192.0.2.44", 54110, 443, 0x18, b"\x16\x03\x01\x00\x20" + b"\x00" * 32)))
    normal.append((t + 2.0, _icmp_echo("10.0.10.25", "192.0.2.1", is_reply=False)))
    normal.append((t + 2.02, _icmp_echo("192.0.2.1", "10.0.10.25", is_reply=True)))
    p1 = samples_dir / "01_normal_browsing.pcap"
    write_pcap(p1, normal)
    created.append(p1)

    # 2. Port Scan + Unbalanced SYN Burst (Defensive DoS/Scan Detection Scenario)
    t = BASE_EPOCH + 100
    scan: list[tuple[float, bytes]] = []
    scan_ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 1433, 3306, 3389, 8080, 8443]
    for i, port in enumerate(scan_ports):
        scan.append((t + i * 0.05, _tcp_packet("198.51.100.88", "10.0.20.15", 41000 + i, port, 0x02)))
        scan.append((t + i * 0.05 + 0.01, _tcp_packet("10.0.20.15", "198.51.100.88", port, 41000 + i, 0x14)))
    # Unbalanced SYN burst against port 80
    for j in range(30):
        scan.append((t + 2.0 + j * 0.02, _tcp_packet(f"203.0.113.{(j % 8) + 10}", "10.0.20.15", 50000 + j, 80, 0x02)))
        scan.append((t + 2.0 + j * 0.02 + 0.005, _tcp_packet("10.0.20.15", f"203.0.113.{(j % 8) + 10}", 80, 50000 + j, 0x12)))
    p2 = samples_dir / "02_port_scan_and_syn_burst.pcap"
    write_pcap(p2, scan)
    created.append(p2)

    # 3. DNS Tunneling + Cleartext HTTP Credentials & Scanner Probes
    t = BASE_EPOCH + 200
    exfil: list[tuple[float, bytes]] = []
    tunnel_domains = [
        "a7f9c3e2b8104d9fa23e77c109b8d4e1f2a90c11.exfil-lab.xyz",
        "9c4e1b7a20d5f83e6a1190bc4472df8e19a3b6c0.exfil-lab.xyz",
        "f18d44a9c72e5b30198a6f2d4e77c10b3a92e5d4.exfil-lab.xyz",
        "3b71e9a4c28f0d65e14a9b2c77d810f3a6c5e2b9.exfil-lab.xyz",
    ]
    for i, q in enumerate(tunnel_domains):
        exfil.append((t + i * 0.5, _udp_packet("10.0.30.42", "10.0.30.2", 55000 + i, 53, _dns_query_payload(q, qtype=16, tx_id=500 + i))))
        exfil.append((t + i * 0.5 + 0.03, _udp_packet("10.0.30.2", "10.0.30.42", 53, 55000 + i, _dns_query_payload(q, qtype=16, tx_id=500 + i, is_response=True))))

    http_auth_req = (
        b"GET /admin/.env HTTP/1.1\r\n"
        b"Host: intranet.acme-corp.local\r\n"
        b"User-Agent: Nikto/2.5.0\r\n"
        b"Authorization: Basic YWRtaW46c3VwZXJzZWNyZXQ=\r\n"
        b"\r\n"
    )
    http_post_req = (
        b"POST /wp-login.php HTTP/1.1\r\n"
        b"Host: intranet.acme-corp.local\r\n"
        b"User-Agent: sqlmap/1.8\r\n"
        b"Content-Type: application/x-www-form-urlencoded\r\n"
        b"\r\n"
        b"username=admin&password=LabTestPassword123"
    )
    exfil.append((t + 3.0, _tcp_packet("198.51.100.99", "10.0.30.80", 49152, 80, 0x18, http_auth_req)))
    exfil.append((t + 3.2, _tcp_packet("198.51.100.99", "10.0.30.80", 49153, 80, 0x18, http_post_req)))
    p3 = samples_dir / "03_dns_tunnel_and_cleartext_http.pcap"
    write_pcap(p3, exfil)
    created.append(p3)

    return created


if __name__ == "__main__":
    out_dir = Path(__file__).resolve().parent / "samples"
    for p in generate_all_samples(out_dir):
        print(f"Generated {p} ({p.stat().st_size} bytes)")
