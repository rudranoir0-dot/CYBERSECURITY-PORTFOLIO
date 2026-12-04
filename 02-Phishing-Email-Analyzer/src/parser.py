"""Safe RFC-5322 / .eml email parser for SOC phishing triage."""

from __future__ import annotations

import hashlib
import ipaddress
import re
from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

MAX_EMAIL_BYTES = 5 * 1024 * 1024  # 5 MB safety limit

URL_PATTERN = re.compile(
    r"(?:https?://|hxxps?://|www\.)[^\s<>\"'\]\)]+",
    re.IGNORECASE,
)
IPV4_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
IPV6_BRACKET_PATTERN = re.compile(r"\[(?:IPv6:)?([0-9a-fA-F:]{3,39})\]")
EMAIL_PATTERN = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

# Common multi-part public suffixes for lightweight registrable-domain matching.
MULTI_PART_TLDS = {
    "co.uk",
    "org.uk",
    "ac.uk",
    "gov.uk",
    "com.au",
    "net.au",
    "org.au",
    "co.nz",
    "co.in",
    "co.jp",
    "com.br",
    "com.sg",
    "com.mx",
    "co.za",
}


class _SafeHTMLExtractor(HTMLParser):
    """Extract visible text, anchor links, and embedded form indicators from HTML."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._in_ignored_tag = False
        self._ignored_depth = 0
        self._text_parts: list[str] = []
        self._current_href: str | None = None
        self._current_anchor_text: list[str] = []
        self.links: list[dict[str, str]] = []
        self.has_form: bool = False
        self.has_password_input: bool = False
        self.form_actions: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_lower = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}

        if tag_lower in {"script", "style"}:
            self._in_ignored_tag = True
            self._ignored_depth += 1
            return

        if tag_lower == "a":
            href = attr_map.get("href", "").strip()
            if href:
                self._current_href = href
                self._current_anchor_text = []
        elif tag_lower == "form":
            self.has_form = True
            action = attr_map.get("action", "").strip()
            if action:
                self.form_actions.append(action)
        elif tag_lower == "input":
            if attr_map.get("type", "").strip().lower() == "password":
                self.has_password_input = True

    def handle_endtag(self, tag: str) -> None:
        tag_lower = tag.lower()
        if tag_lower in {"script", "style"} and self._ignored_depth > 0:
            self._ignored_depth -= 1
            if self._ignored_depth == 0:
                self._in_ignored_tag = False
            return

        if tag_lower == "a" and self._current_href is not None:
            anchor_text = " ".join("".join(self._current_anchor_text).split())
            self.links.append({"href": self._current_href, "text": anchor_text})
            self._current_href = None
            self._current_anchor_text = []

    def handle_data(self, data: str) -> None:
        if self._in_ignored_tag:
            return
        if data:
            self._text_parts.append(data)
            if self._current_href is not None:
                self._current_anchor_text.append(data)

    @property
    def visible_text(self) -> str:
        return " ".join("".join(self._text_parts).split())


def extract_domain(address_or_host: str) -> str:
    """Return the normalized lowercase domain from an email address or hostname."""
    if not address_or_host:
        return ""
    value = address_or_host.strip().strip("<>").strip()
    if "@" in value:
        value = value.rsplit("@", 1)[-1]
    value = value.split(":", 1)[0].strip().rstrip(".").lower()
    return value


def get_registrable_domain(domain: str) -> str:
    """Return a best-effort registrable domain (eTLD+1) without external suffix lists."""
    clean = extract_domain(domain)
    if not clean:
        return ""
    try:
        ipaddress.ip_address(clean.strip("[]"))
        return clean.strip("[]")
    except ValueError:
        pass

    parts = [p for p in clean.split(".") if p]
    if len(parts) <= 2:
        return clean
    last_two = ".".join(parts[-2:])
    if last_two in MULTI_PART_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


DOC_TEST_NETWORKS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)


def is_public_ip(ip_str: str) -> bool:
    """Return True if ip_str is a globally routable (or RFC 5737 lab) external IP address."""
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip("[]"))
    except ValueError:
        return False
    if isinstance(ip_obj, ipaddress.IPv4Address) and any(ip_obj in net for net in DOC_TEST_NETWORKS):
        return True
    return not (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _extract_ips_from_text(text: str) -> list[str]:
    ips: list[str] = []
    seen: set[str] = set()

    for match in IPV4_PATTERN.findall(text):
        try:
            normalized = str(ipaddress.ip_address(match))
        except ValueError:
            continue
        if normalized not in seen:
            seen.add(normalized)
            ips.append(normalized)

    for match in IPV6_BRACKET_PATTERN.findall(text):
        try:
            normalized = str(ipaddress.ip_address(match))
        except ValueError:
            continue
        if normalized not in seen:
            seen.add(normalized)
            ips.append(normalized)

    return ips


def _clean_url(raw_url: str) -> str:
    url = raw_url.strip().rstrip(".,;:!?)\"'<>")
    if url.lower().startswith("hxxp://"):
        url = "http://" + url[7:]
    elif url.lower().startswith("hxxps://"):
        url = "https://" + url[8:]
    elif url.lower().startswith("www."):
        url = "http://" + url
    return url


def _parse_address_field(raw_value: str) -> dict[str, str]:
    display_name, email_addr = parseaddr(raw_value or "")
    email_addr = email_addr.strip()
    domain = extract_domain(email_addr)
    return {
        "raw": (raw_value or "").strip(),
        "display_name": display_name.strip(),
        "address": email_addr.lower(),
        "domain": domain,
        "registrable_domain": get_registrable_domain(domain),
    }


def _parse_address_list(raw_values: list[str]) -> list[dict[str, str]]:
    parsed: list[dict[str, str]] = []
    for display_name, email_addr in getaddresses(raw_values):
        addr = email_addr.strip().lower()
        if not addr:
            continue
        domain = extract_domain(addr)
        parsed.append(
            {
                "display_name": display_name.strip(),
                "address": addr,
                "domain": domain,
                "registrable_domain": get_registrable_domain(domain),
            }
        )
    return parsed


def _parse_auth_results(msg: EmailMessage) -> dict[str, dict[str, str]]:
    """Extract SPF, DKIM, and DMARC verdicts from Authentication-Results and Received-SPF."""
    results: dict[str, dict[str, str]] = {
        "spf": {"status": "missing", "evidence": ""},
        "dkim": {"status": "missing", "evidence": ""},
        "dmarc": {"status": "missing", "evidence": ""},
    }

    auth_headers = [str(v) for v in msg.get_all("Authentication-Results", [])]
    auth_headers.extend(str(v) for v in msg.get_all("ARC-Authentication-Results", []))

    for header in auth_headers:
        compact = " ".join(header.split())
        for mechanism in ("spf", "dkim", "dmarc"):
            if results[mechanism]["status"] != "missing":
                continue
            match = re.search(
                rf"\b{mechanism}\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror|bestguesspass)\b([^;]*)",
                compact,
                re.IGNORECASE,
            )
            if match:
                results[mechanism] = {
                    "status": match.group(1).lower(),
                    "evidence": match.group(0).strip(),
                }

    # Fallback to Received-SPF if SPF was not present in Authentication-Results.
    if results["spf"]["status"] == "missing":
        for spf_header in msg.get_all("Received-SPF", []):
            compact = " ".join(str(spf_header).split())
            match = re.match(
                r"^(pass|fail|softfail|neutral|none|temperror|permerror)\b",
                compact,
                re.IGNORECASE,
            )
            if match:
                results["spf"] = {
                    "status": match.group(1).lower(),
                    "evidence": compact[:200],
                }
                break

    return results


def _parse_received_hops(msg: EmailMessage) -> list[dict[str, Any]]:
    """Parse Received headers into chronological hops (origin first, final delivery last)."""
    raw_headers = [str(v) for v in msg.get_all("Received", [])]
    # RFC-5322 prepends new Received headers at the top, so reverse for chronological order.
    hops: list[dict[str, Any]] = []
    for idx, raw in enumerate(reversed(raw_headers), start=1):
        compact = " ".join(raw.split())
        from_match = re.search(r"\bfrom\s+(.+?)(?=\s+\bby\b|\s+\bwith\b|\s*;|$)", compact, re.IGNORECASE)
        by_match = re.search(r"\bby\s+(.+?)(?=\s+\bwith\b|\s+\bfor\b|\s*;|$)", compact, re.IGNORECASE)
        with_match = re.search(r"\bwith\s+([^\s;]+)", compact, re.IGNORECASE)
        timestamp = compact.rsplit(";", 1)[-1].strip() if ";" in compact else ""
        ips = _extract_ips_from_text(compact)

        hops.append(
            {
                "hop": idx,
                "from_host": from_match.group(1).strip() if from_match else "",
                "by_host": by_match.group(1).strip() if by_match else "",
                "protocol": with_match.group(1).strip() if with_match else "",
                "timestamp": timestamp,
                "ips": ips,
                "public_ips": [ip for ip in ips if is_public_ip(ip)],
                "raw": compact,
            }
        )
    return hops


def _extract_attachments(msg: EmailMessage) -> list[dict[str, Any]]:
    attachments: list[dict[str, Any]] = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        disposition = (part.get_content_disposition() or "").lower()
        filename = part.get_filename()
        if disposition == "attachment" or filename:
            payload = part.get_payload(decode=True) or b""
            safe_name = (filename or "unnamed_attachment").strip()
            sha256 = hashlib.sha256(payload).hexdigest()
            suffixes = [s.lower() for s in Path(safe_name).suffixes]
            attachments.append(
                {
                    "filename": safe_name,
                    "content_type": part.get_content_type(),
                    "size_bytes": len(payload),
                    "sha256": sha256,
                    "extension": suffixes[-1] if suffixes else "",
                    "all_extensions": suffixes,
                }
            )
    return attachments


def _extract_bodies(msg: EmailMessage) -> tuple[str, str, _SafeHTMLExtractor]:
    plain_chunks: list[str] = []
    html_chunks: list[str] = []

    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            disposition = (part.get_content_disposition() or "").lower()
            if disposition == "attachment":
                continue
            content_type = part.get_content_type()
            try:
                content = part.get_content()
            except Exception:
                raw_bytes = part.get_payload(decode=True) or b""
                content = raw_bytes.decode("utf-8", errors="replace")
            if not isinstance(content, str):
                continue
            if content_type == "text/plain":
                plain_chunks.append(content)
            elif content_type == "text/html":
                html_chunks.append(content)
    else:
        content_type = msg.get_content_type()
        try:
            content = msg.get_content()
        except Exception:
            raw_bytes = msg.get_payload(decode=True) or b""
            content = raw_bytes.decode("utf-8", errors="replace")
        if isinstance(content, str):
            if content_type == "text/html":
                html_chunks.append(content)
            else:
                plain_chunks.append(content)

    plain_text = "\n".join(plain_chunks).strip()
    html_text = "\n".join(html_chunks).strip()
    extractor = _SafeHTMLExtractor()
    if html_text:
        extractor.feed(html_text)
        extractor.close()
    return plain_text, html_text, extractor


def _collect_urls_and_domains(
    plain_text: str,
    html_extractor: _SafeHTMLExtractor,
    headers_meta: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[str], list[str]]:
    url_records: list[dict[str, Any]] = []
    seen_urls: set[str] = set()

    def _add_url(raw_href: str, anchor_text: str = "", source: str = "body") -> None:
        cleaned = _clean_url(raw_href)
        parsed = urlparse(cleaned)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            return
        host = (parsed.hostname or "").lower()
        key = f"{cleaned}||{anchor_text}"
        if key in seen_urls:
            return
        seen_urls.add(key)

        is_ip_host = False
        try:
            ipaddress.ip_address(host)
            is_ip_host = True
        except ValueError:
            pass

        url_records.append(
            {
                "url": cleaned,
                "scheme": parsed.scheme.lower(),
                "host": host,
                "registrable_domain": get_registrable_domain(host),
                "path": parsed.path or "/",
                "has_userinfo": "@" in parsed.netloc,
                "is_ip_host": is_ip_host,
                "anchor_text": anchor_text,
                "source": source,
            }
        )

    for link in html_extractor.links:
        _add_url(link["href"], anchor_text=link["text"], source="html_anchor")

    for action in html_extractor.form_actions:
        _add_url(action, anchor_text="[HTML form action]", source="html_form")

    for match in URL_PATTERN.findall(plain_text):
        _add_url(match, source="plain_text")

    for match in URL_PATTERN.findall(html_extractor.visible_text):
        _add_url(match, source="html_text")

    # Collect unique domains and emails across headers + links + body
    domains: list[str] = []
    seen_domains: set[str] = set()

    def _add_domain(dom: str) -> None:
        clean = extract_domain(dom)
        if not clean or "." not in clean:
            return
        try:
            ipaddress.ip_address(clean.strip("[]"))
            return
        except ValueError:
            pass
        if clean not in seen_domains:
            seen_domains.add(clean)
            domains.append(clean)

    for key in ("from", "reply_to", "return_path"):
        _add_domain(headers_meta[key]["domain"])
    for rec in url_records:
        if not rec["is_ip_host"]:
            _add_domain(rec["host"])

    email_addresses: list[str] = []
    seen_emails: set[str] = set()
    for key in ("from", "reply_to", "return_path"):
        addr = headers_meta[key]["address"]
        if addr and addr not in seen_emails:
            seen_emails.add(addr)
            email_addresses.append(addr)
    for recipient in headers_meta["to"] + headers_meta["cc"]:
        addr = recipient["address"]
        if addr and addr not in seen_emails:
            seen_emails.add(addr)
            email_addresses.append(addr)

    combined_text = f"{plain_text}\n{html_extractor.visible_text}"
    for addr in EMAIL_PATTERN.findall(combined_text):
        low = addr.lower()
        if low not in seen_emails:
            seen_emails.add(low)
            email_addresses.append(low)

    return url_records, domains, email_addresses


@dataclass
class ParsedEmail:
    """Normalized representation of an email ready for phishing analysis."""

    filename: str
    size_bytes: int
    sha256: str
    headers: dict[str, Any]
    authentication: dict[str, dict[str, str]]
    hops: list[dict[str, Any]]
    urls: list[dict[str, Any]]
    domains: list[str]
    email_addresses: list[str]
    public_ips: list[str]
    attachments: list[dict[str, Any]]
    plain_text: str
    visible_html_text: str
    has_html: bool
    has_html_form: bool
    has_password_input: bool
    raw_header_count: int = 0
    warnings: list[str] = field(default_factory=list)


def parse_email_bytes(raw_bytes: bytes, filename: str = "input.eml") -> ParsedEmail:
    """Parse raw RFC-5322 email bytes into a structured ParsedEmail object."""
    if not raw_bytes or not raw_bytes.strip():
        raise ValueError("Email input is empty.")
    if len(raw_bytes) > MAX_EMAIL_BYTES:
        raise ValueError(
            f"Email exceeds maximum supported size of {MAX_EMAIL_BYTES // (1024 * 1024)} MB."
        )

    msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)
    warnings: list[str] = []

    from_info = _parse_address_field(str(msg.get("From", "")))
    reply_to_info = _parse_address_field(str(msg.get("Reply-To", "")))
    return_path_info = _parse_address_field(str(msg.get("Return-Path", "")))
    to_list = _parse_address_list([str(v) for v in msg.get_all("To", [])])
    cc_list = _parse_address_list([str(v) for v in msg.get_all("Cc", [])])
    message_id = str(msg.get("Message-ID", "")).strip()
    message_id_domain = extract_domain(message_id.strip("<>"))

    if not from_info["address"]:
        warnings.append("Missing or unparseable From header; sender spoofing checks are limited.")

    headers_meta = {
        "subject": str(msg.get("Subject", "")).strip(),
        "date": str(msg.get("Date", "")).strip(),
        "message_id": message_id,
        "message_id_domain": message_id_domain,
        "from": from_info,
        "reply_to": reply_to_info,
        "return_path": return_path_info,
        "to": to_list,
        "cc": cc_list,
        "x_mailer": str(msg.get("X-Mailer") or msg.get("User-Agent") or "").strip(),
        "x_originating_ip": str(msg.get("X-Originating-IP", "")).strip(),
    }

    auth_results = _parse_auth_results(msg)
    hops = _parse_received_hops(msg)
    attachments = _extract_attachments(msg)
    plain_text, html_text, html_extractor = _extract_bodies(msg)
    urls, domains, email_addresses = _collect_urls_and_domains(
        plain_text, html_extractor, headers_meta
    )

    # Collect unique public IPs from hops, X-Originating-IP, and IP-based URLs.
    public_ips: list[str] = []
    seen_ips: set[str] = set()
    ip_sources = [ip for hop in hops for ip in hop["public_ips"]]
    ip_sources.extend(
        ip
        for ip in _extract_ips_from_text(headers_meta["x_originating_ip"])
        if is_public_ip(ip)
    )
    ip_sources.extend(
        rec["host"]
        for rec in urls
        if rec["is_ip_host"] and is_public_ip(rec["host"])
    )
    for ip in ip_sources:
        if ip not in seen_ips:
            seen_ips.add(ip)
            public_ips.append(ip)

    return ParsedEmail(
        filename=filename,
        size_bytes=len(raw_bytes),
        sha256=hashlib.sha256(raw_bytes).hexdigest(),
        headers=headers_meta,
        authentication=auth_results,
        hops=hops,
        urls=urls,
        domains=domains,
        email_addresses=email_addresses,
        public_ips=public_ips,
        attachments=attachments,
        plain_text=plain_text,
        visible_html_text=html_extractor.visible_text,
        has_html=bool(html_text),
        has_html_form=html_extractor.has_form,
        has_password_input=html_extractor.has_password_input,
        raw_header_count=len(msg.keys()),
        warnings=warnings,
    )


def parse_email_file(path: str | Path) -> ParsedEmail:
    """Read and parse an .eml file from disk."""
    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(f"Email file not found: {file_path}")
    return parse_email_bytes(file_path.read_bytes(), filename=file_path.name)
