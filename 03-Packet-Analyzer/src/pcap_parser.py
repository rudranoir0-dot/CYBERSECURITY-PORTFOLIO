"""Pure-Python libpcap (.pcap) binary parser with L2-L7 protocol decoding."""

from __future__ import annotations

import hashlib
import ipaddress
import struct
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

MAX_PCAP_BYTES = 10 * 1024 * 1024  # 10 MB safety cap
MAX_PACKETS_PARSED = 25000

# Standard libpcap global header magic numbers
PCAP_MAGIC_MAP = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),      # Little-endian, microseconds
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),      # Big-endian, microseconds
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),  # Little-endian, nanoseconds
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),  # Big-endian, nanoseconds
}

LINKTYPE_ETHERNET = 1
LINKTYPE_RAW_IP = 101

IP_PROTO_NAMES = {
    1: "ICMP",
    6: "TCP",
    17: "UDP",
}

TCP_FLAG_BITS = (
    (0x01, "FIN"),
    (0x02, "SYN"),
    (0x04, "RST"),
    (0x08, "PSH"),
    (0x10, "ACK"),
    (0x20, "URG"),
    (0x40, "ECE"),
    (0x80, "CWR"),
)

DNS_QTYPE_NAMES = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    255: "ANY",
}

HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ", b"PATCH ")


@dataclass
class PacketRecord:
    """Decoded summary of a single captured network packet."""

    index: int
    timestamp_utc: str
    epoch: float
    captured_len: int
    original_len: int
    protocol: str
    src_mac: str = ""
    dst_mac: str = ""
    src_ip: str = ""
    dst_ip: str = ""
    ttl: int | None = None
    src_port: int | None = None
    dst_port: int | None = None
    tcp_flags: list[str] = field(default_factory=list)
    info: str = ""
    dns_query: str = ""
    dns_qtype: str = ""
    dns_is_response: bool = False
    http_method: str = ""
    http_host: str = ""
    http_path: str = ""
    http_user_agent: str = ""
    http_has_auth: bool = False
    http_auth_scheme: str = ""
    payload_size: int = 0
    payload_preview: str = ""
    hex_preview: str = ""


def _format_mac(raw_mac: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw_mac)


def _format_hex_preview(data: bytes, max_bytes: int = 96) -> str:
    chunk = data[:max_bytes]
    lines: list[str] = []
    for offset in range(0, len(chunk), 16):
        slice_bytes = chunk[offset : offset + 16]
        hex_part = " ".join(f"{b:02x}" for b in slice_bytes).ljust(47)
        ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in slice_bytes)
        lines.append(f"{offset:04x}  {hex_part}  |{ascii_part}|")
    if len(data) > max_bytes:
        lines.append(f"... ({len(data) - max_bytes} more bytes)")
    return "\n".join(lines)


def _decode_dns_name(payload: bytes, offset: int, depth: int = 0) -> tuple[str, int]:
    """Decode RFC-1035 DNS name with compression pointer loop protection."""
    if depth > 10 or offset >= len(payload):
        return "", offset

    labels: list[str] = []
    pos = offset
    jumped = False
    end_pos = offset

    while pos < len(payload):
        length = payload[pos]
        if length == 0:
            if not jumped:
                end_pos = pos + 1
            break
        # Compression pointer (top two bits set: 11xxxxxx)
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= len(payload):
                break
            pointer = ((length & 0x3F) << 8) | payload[pos + 1]
            if not jumped:
                end_pos = pos + 2
                jumped = True
            suffix, _ = _decode_dns_name(payload, pointer, depth + 1)
            if suffix:
                labels.append(suffix)
            break
        pos += 1
        if pos + length > len(payload):
            break
        label = payload[pos : pos + length].decode("ascii", errors="replace")
        labels.append(label)
        pos += length
        if not jumped:
            end_pos = pos

    return ".".join(labels).strip("."), end_pos


def _parse_dns_payload(payload: bytes) -> dict[str, Any] | None:
    if len(payload) < 12:
        return None
    tx_id, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", payload[:12])
    is_response = bool(flags & 0x8000)
    if qdcount == 0 or qdcount > 20:
        return None

    qname, next_offset = _decode_dns_name(payload, 12)
    qtype_name = ""
    if next_offset + 4 <= len(payload):
        qtype, _qclass = struct.unpack("!HH", payload[next_offset : next_offset + 4])
        qtype_name = DNS_QTYPE_NAMES.get(qtype, str(qtype))

    if not qname:
        return None

    return {
        "tx_id": tx_id,
        "is_response": is_response,
        "qname": qname.lower(),
        "qtype": qtype_name or "A",
        "ancount": ancount,
    }


def _parse_http_payload(payload: bytes) -> dict[str, Any] | None:
    if not payload:
        return None
    is_request = any(payload.startswith(m) for m in HTTP_METHODS)
    is_response = payload.startswith(b"HTTP/1.")
    if not is_request and not is_response:
        return None

    head = payload.split(b"\r\n\r\n", 1)[0]
    lines = head.decode("utf-8", errors="replace").split("\r\n")
    if not lines:
        return None

    first_line = lines[0].strip()
    headers: dict[str, str] = {}
    for line in lines[1:30]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()

    auth_val = headers.get("authorization", "")
    auth_scheme = auth_val.split(" ", 1)[0] if auth_val else ""

    if is_request:
        parts = first_line.split(" ")
        method = parts[0] if parts else ""
        path = parts[1] if len(parts) > 1 else "/"
        return {
            "kind": "request",
            "method": method,
            "path": path,
            "host": headers.get("host", ""),
            "user_agent": headers.get("user-agent", ""),
            "has_auth": bool(auth_val),
            "auth_scheme": auth_scheme,
            "summary": f"{method} {path} (Host: {headers.get('host', 'unknown')})",
        }

    return {
        "kind": "response",
        "method": "",
        "path": "",
        "host": "",
        "user_agent": "",
        "has_auth": False,
        "auth_scheme": "",
        "summary": first_line,
    }


def _decode_packet(
    raw_frame: bytes,
    index: int,
    epoch: float,
    orig_len: int,
    linktype: int,
) -> PacketRecord:
    ts_utc = datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    rec = PacketRecord(
        index=index,
        timestamp_utc=ts_utc,
        epoch=epoch,
        captured_len=len(raw_frame),
        original_len=orig_len,
        protocol="UNKNOWN",
        hex_preview=_format_hex_preview(raw_frame),
    )

    offset = 0
    ether_type = 0x0800

    if linktype == LINKTYPE_ETHERNET:
        if len(raw_frame) < 14:
            rec.protocol = "TRUNCATED"
            rec.info = "Frame shorter than Ethernet header"
            return rec
        rec.dst_mac = _format_mac(raw_frame[0:6])
        rec.src_mac = _format_mac(raw_frame[6:12])
        ether_type = struct.unpack("!H", raw_frame[12:14])[0]
        offset = 14

        # Handle 802.1Q VLAN tag if present
        if ether_type == 0x8100 and len(raw_frame) >= 18:
            ether_type = struct.unpack("!H", raw_frame[16:18])[0]
            offset = 18

        if ether_type == 0x0806:
            rec.protocol = "ARP"
            rec.info = f"ARP frame {rec.src_mac} -> {rec.dst_mac}"
            return rec
        if ether_type != 0x0800:
            rec.protocol = f"ETH(0x{ether_type:04x})"
            rec.info = f"Non-IPv4 EtherType 0x{ether_type:04x}"
            return rec
    elif linktype != LINKTYPE_RAW_IP:
        rec.protocol = f"LINKTYPE({linktype})"
        rec.info = f"Unsupported link-layer type {linktype}"
        return rec

    # IPv4 Header
    if len(raw_frame) < offset + 20:
        rec.protocol = "IPv4-TRUNCATED"
        rec.info = "Truncated IPv4 header"
        return rec

    ver_ihl = raw_frame[offset]
    version = ver_ihl >> 4
    ihl = (ver_ihl & 0x0F) * 4
    if version != 4 or ihl < 20 or len(raw_frame) < offset + ihl:
        rec.protocol = f"IPv{version}"
        rec.info = "Non-IPv4 or malformed IP header"
        return rec

    total_len = struct.unpack("!H", raw_frame[offset + 2 : offset + 4])[0]
    rec.ttl = raw_frame[offset + 8]
    proto_num = raw_frame[offset + 9]
    rec.src_ip = str(ipaddress.IPv4Address(raw_frame[offset + 12 : offset + 16]))
    rec.dst_ip = str(ipaddress.IPv4Address(raw_frame[offset + 16 : offset + 20]))
    rec.protocol = IP_PROTO_NAMES.get(proto_num, f"IP({proto_num})")

    ip_end = min(len(raw_frame), offset + total_len) if total_len >= ihl else len(raw_frame)
    l4_offset = offset + ihl
    l4_data = raw_frame[l4_offset:ip_end]

    if proto_num == 6 and len(l4_data) >= 20:  # TCP
        src_port, dst_port, _seq, _ack, off_flags = struct.unpack("!HHIIH", l4_data[:14])
        tcp_hdr_len = ((off_flags >> 12) & 0x0F) * 4
        flags_byte = off_flags & 0xFF
        rec.src_port = src_port
        rec.dst_port = dst_port
        rec.tcp_flags = [name for bit, name in TCP_FLAG_BITS if flags_byte & bit]
        payload = l4_data[tcp_hdr_len:] if tcp_hdr_len >= 20 and len(l4_data) >= tcp_hdr_len else b""
        rec.payload_size = len(payload)
        flag_str = ",".join(rec.tcp_flags) or "NONE"
        rec.info = f"{src_port} -> {dst_port} [{flag_str}] Len={len(payload)}"

        if payload:
            rec.payload_preview = payload[:240].decode("utf-8", errors="replace")
            http_info = _parse_http_payload(payload)
            if http_info:
                rec.protocol = "HTTP"
                rec.http_method = http_info["method"]
                rec.http_host = http_info["host"]
                rec.http_path = http_info["path"]
                rec.http_user_agent = http_info["user_agent"]
                rec.http_has_auth = http_info["has_auth"]
                rec.http_auth_scheme = http_info["auth_scheme"]
                rec.info = http_info["summary"]
            elif dst_port == 443 or src_port == 443:
                if payload[0] in {0x14, 0x15, 0x16, 0x17}:
                    rec.protocol = "TLS"
                    rec.info = f"TLS record {src_port} -> {dst_port} Len={len(payload)}"

    elif proto_num == 17 and len(l4_data) >= 8:  # UDP
        src_port, dst_port, _udp_len, _cksum = struct.unpack("!HHHH", l4_data[:8])
        rec.src_port = src_port
        rec.dst_port = dst_port
        payload = l4_data[8:]
        rec.payload_size = len(payload)
        rec.info = f"{src_port} -> {dst_port} Len={len(payload)}"

        if payload:
            rec.payload_preview = payload[:240].decode("utf-8", errors="replace")
            if src_port == 53 or dst_port == 53:
                dns_info = _parse_dns_payload(payload)
                if dns_info:
                    rec.protocol = "DNS"
                    rec.dns_query = dns_info["qname"]
                    rec.dns_qtype = dns_info["qtype"]
                    rec.dns_is_response = dns_info["is_response"]
                    direction = "Response" if dns_info["is_response"] else "Query"
                    rec.info = f"DNS {direction} {dns_info['qtype']} {dns_info['qname']}"

    elif proto_num == 1 and len(l4_data) >= 4:  # ICMP
        icmp_type, icmp_code = struct.unpack("!BB", l4_data[:2])
        rec.payload_size = max(0, len(l4_data) - 8)
        type_labels = {0: "Echo Reply", 3: "Destination Unreachable", 8: "Echo Request", 11: "Time Exceeded"}
        label = type_labels.get(icmp_type, f"Type {icmp_type}")
        rec.info = f"ICMP {label} (code={icmp_code})"

    else:
        rec.payload_size = len(l4_data)
        rec.info = f"{rec.protocol} packet ({len(l4_data)} bytes)"

    return rec


def parse_pcap_bytes(raw_bytes: bytes, filename: str = "capture.pcap") -> dict[str, Any]:
    """Parse standard libpcap bytes into metadata + list of decoded PacketRecord dicts."""
    if not raw_bytes or len(raw_bytes) < 24:
        raise ValueError("Invalid or empty PCAP file (smaller than 24-byte global header).")
    if len(raw_bytes) > MAX_PCAP_BYTES:
        raise ValueError(
            f"PCAP exceeds maximum supported size of {MAX_PCAP_BYTES // (1024 * 1024)} MB."
        )

    magic = raw_bytes[:4]
    if magic not in PCAP_MAGIC_MAP:
        if magic == b"\x0a\x0d\x0d\x0a":
            raise ValueError(
                "PCAPNG format detected. Please export as standard libpcap (.pcap) in Wireshark (File -> Save As -> Wireshark/tcpdump - pcap)."
            )
        raise ValueError("Unsupported file format: unrecognized libpcap magic number.")

    endian, ts_divisor = PCAP_MAGIC_MAP[magic]
    ver_major, ver_minor, _thiszone, _sigfigs, snaplen, linktype = struct.unpack(
        f"{endian}HHiiii", raw_bytes[4:24]
    )

    packets: list[dict[str, Any]] = []
    warnings: list[str] = []
    offset = 24
    pkt_index = 0
    total_len = len(raw_bytes)

    while offset + 16 <= total_len:
        ts_sec, ts_subsec, incl_len, orig_len = struct.unpack(
            f"{endian}IIII", raw_bytes[offset : offset + 16]
        )
        offset += 16
        if offset + incl_len > total_len:
            warnings.append(f"Packet #{pkt_index + 1} truncated at end of file; stopped parsing.")
            break

        pkt_index += 1
        frame = raw_bytes[offset : offset + incl_len]
        offset += incl_len

        epoch = ts_sec + (ts_subsec / ts_divisor)
        decoded = _decode_packet(frame, pkt_index, epoch, orig_len, linktype)
        packets.append(asdict(decoded))

        if pkt_index >= MAX_PACKETS_PARSED:
            warnings.append(f"Stopped after {MAX_PACKETS_PARSED:,} packets (safety limit).")
            break

    if not packets:
        raise ValueError("PCAP global header is valid, but the file contains zero packets.")

    duration = round(max(0.0, packets[-1]["epoch"] - packets[0]["epoch"]), 3)
    return {
        "file": {
            "filename": filename,
            "size_bytes": len(raw_bytes),
            "sha256": hashlib.sha256(raw_bytes).hexdigest(),
            "pcap_version": f"{ver_major}.{ver_minor}",
            "snaplen": snaplen,
            "linktype": linktype,
            "packet_count": len(packets),
            "duration_seconds": duration,
        },
        "packets": packets,
        "warnings": warnings,
    }


def parse_pcap_file(path: str | Path) -> dict[str, Any]:
    """Read and parse a .pcap file from disk."""
    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(f"PCAP file not found: {file_path}")
    return parse_pcap_bytes(file_path.read_bytes(), filename=file_path.name)
