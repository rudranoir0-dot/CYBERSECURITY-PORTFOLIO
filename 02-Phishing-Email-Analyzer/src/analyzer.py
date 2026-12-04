"""Rule-based phishing detection, IOC defanging, and SOC triage scoring engine."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import Any
from urllib.parse import urlparse

from src.parser import (
    EMAIL_PATTERN,
    ParsedEmail,
    extract_domain,
    get_registrable_domain,
    parse_email_bytes,
    parse_email_file,
)

# Frequently impersonated brands mapped to their legitimate registrable domains.
PROTECTED_BRANDS: dict[str, set[str]] = {
    "microsoft": {"microsoft.com", "office.com", "office365.com", "live.com", "outlook.com", "microsoftonline.com"},
    "google": {"google.com", "gmail.com", "youtube.com", "googlemail.com"},
    "apple": {"apple.com", "icloud.com"},
    "paypal": {"paypal.com"},
    "amazon": {"amazon.com", "aws.amazon.com"},
    "docusign": {"docusign.com", "docusign.net"},
    "dropbox": {"dropbox.com"},
    "fedex": {"fedex.com"},
    "dhl": {"dhl.com"},
    "linkedin": {"linkedin.com"},
    "okta": {"okta.com"},
    "github": {"github.com"},
    "stripe": {"stripe.com"},
    "chase": {"chase.com"},
    "wellsfargo": {"wellsfargo.com"},
}

URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rebrand.ly",
    "rb.gy",
    "cutt.ly",
    "shorturl.at",
    "tiny.cc",
    "lnkd.in",
}

SUSPICIOUS_TLDS = {
    ".zip",
    ".mov",
    ".xyz",
    ".top",
    ".click",
    ".link",
    ".tk",
    ".ml",
    ".ga",
    ".cf",
    ".gq",
    ".work",
    ".support",
    ".loan",
    ".buzz",
    ".rest",
    ".icu",
}

HIGH_RISK_EXTENSIONS = {
    ".exe",
    ".scr",
    ".com",
    ".pif",
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
    ".vbe",
    ".js",
    ".jse",
    ".hta",
    ".msi",
    ".lnk",
    ".iso",
    ".img",
    ".vhd",
    ".html",
    ".htm",
    ".svg",
    ".docm",
    ".xlsm",
    ".pptm",
    ".xlam",
    ".one",
}

ARCHIVE_EXTENSIONS = {".zip", ".rar", ".7z", ".tar", ".gz", ".cab", ".tgz"}

CREDENTIAL_URL_KEYWORDS = (
    "login",
    "signin",
    "sign-in",
    "verify",
    "verification",
    "account",
    "password",
    "passwd",
    "reset",
    "update",
    "secure",
    "oauth",
    "sso",
    "webmail",
    "mfa",
    "auth",
    "invoice",
    "billing",
)

URGENCY_PATTERNS = [
    (re.compile(r"\b(?:urgent|immediately|action required|immediate attention|final notice|last warning)\b", re.I), "urgency cue"),
    (re.compile(r"\b(?:within\s+\d+\s+(?:hours?|minutes?)|24\s*hours?|expires?\s+today|suspended|locked|deactivated|terminated)\b", re.I), "deadline or account threat"),
    (re.compile(r"\b(?:wire transfer|bank details|updated banking|routing number|gift cards?|confidential request|process payment)\b", re.I), "financial/BEC pressure"),
    (re.compile(r"\b(?:unauthorized (?:access|login|sign-?in)|unusual activity|security alert)\b", re.I), "security-scare lure"),
]

CREDENTIAL_SOLICITATION_PATTERNS = [
    re.compile(r"\b(?:verify|confirm|validate|update|re-?enter|reset)\s+(?:your\s+)?(?:account|password|credentials?|identity|billing|payment|mailbox)\b", re.I),
    re.compile(r"\b(?:click (?:here|below|the link)|sign in below|log in to (?:verify|restore|prevent))\b", re.I),
]

HOMOGLYPH_MAP = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "4": "a", "8": "b"})

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class Finding:
    """Single evidence-linked detection result."""

    rule_id: str
    title: str
    severity: str
    score_impact: int
    category: str
    mitre_attack: str
    summary: str
    evidence: list[str]


def defang_domain(domain: str) -> str:
    """Defang a domain (example.com -> example[.]com) for safe SOC sharing."""
    if not domain:
        return ""
    return domain.replace(".", "[.]")


def defang_ip(ip: str) -> str:
    """Defang an IPv4 or IPv6 address."""
    if not ip:
        return ""
    if "." in ip:
        return ip.replace(".", "[.]")
    return ip.replace(":", "[:]")


def defang_email(address: str) -> str:
    """Defang an email address (user@evil.com -> user[@]evil[.]com)."""
    if not address or "@" not in address:
        return address
    local, dom = address.rsplit("@", 1)
    return f"{local}[@]{defang_domain(dom)}"


def defang_url(url: str) -> str:
    """Defang a URL (https://evil.com/x -> hxxps://evil[.]com/x)."""
    if not url:
        return ""
    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    if scheme == "http":
        defanged_scheme = "hxxp"
    elif scheme == "https":
        defanged_scheme = "hxxps"
    else:
        defanged_scheme = scheme

    netloc = parsed.netloc
    if "@" in netloc:
        userinfo, hostport = netloc.rsplit("@", 1)
        defanged_netloc = f"{userinfo}[@]{hostport.replace('.', '[.]')}"
    else:
        defanged_netloc = netloc.replace(".", "[.]")

    rebuilt = f"{defanged_scheme}://{defanged_netloc}{parsed.path or ''}"
    if parsed.query:
        rebuilt += f"?{parsed.query}"
    if parsed.fragment:
        rebuilt += f"#{parsed.fragment}"
    return rebuilt


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ch_a in enumerate(a, start=1):
        curr = [i]
        for j, ch_b in enumerate(b, start=1):
            cost = 0 if ch_a == ch_b else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _normalize_confusables(label: str) -> str:
    normalized = label.lower().translate(HOMOGLYPH_MAP)
    normalized = normalized.replace("rn", "m").replace("vv", "w")
    return normalized


def _detect_lookalike(domain: str, protected_targets: dict[str, set[str]]) -> tuple[str, str] | None:
    """Return (brand_name, reason) if domain looks like a spoof of a protected brand/org."""
    reg_domain = get_registrable_domain(domain)
    if not reg_domain or "." not in reg_domain:
        return None

    full_lower = domain.lower()
    reg_label = reg_domain.split(".", 1)[0]
    norm_label = _normalize_confusables(reg_label)

    for brand, legit_domains in protected_targets.items():
        if reg_domain in legit_domains:
            continue
        brand_norm = _normalize_confusables(brand)

        # Direct brand name embedded in unrelated domain (e.g., microsoft-security-reset.com)
        if len(brand) >= 5 and brand in full_lower:
            return brand, f"contains '{brand}' in unauthorized domain '{reg_domain}'"

        # Confusable / leetspeak match (e.g., paypa1.com, micros0ft.com, arnazon.com)
        if len(brand_norm) >= 4 and norm_label == brand_norm and reg_label != brand:
            return brand, f"homoglyph substitution '{reg_label}' mimics '{brand}'"

        # Close typosquatting (edit distance 1, or 2 for longer brands >= 7 chars)
        if len(brand_norm) >= 5:
            dist = _levenshtein(norm_label, brand_norm)
            max_dist = 2 if len(brand_norm) >= 7 else 1
            if 0 < dist <= max_dist:
                return brand, f"typosquatting '{reg_domain}' is within edit distance {dist} of '{brand}'"

    return None


def _build_protected_targets(org_domain: str | None) -> dict[str, set[str]]:
    targets = {brand: set(doms) for brand, doms in PROTECTED_BRANDS.items()}
    if org_domain:
        reg = get_registrable_domain(org_domain)
        if reg and "." in reg:
            label = reg.split(".", 1)[0]
            if len(label) >= 3:
                targets.setdefault(label, set()).add(reg)
    return targets


def _check_authentication(parsed: ParsedEmail, findings: list[Finding]) -> None:
    auth = parsed.authentication
    spf = auth["spf"]["status"]
    dkim = auth["dkim"]["status"]
    dmarc = auth["dmarc"]["status"]

    if spf == "fail":
        findings.append(
            Finding(
                rule_id="AUTH-001",
                title="SPF authentication failed",
                severity="high",
                score_impact=20,
                category="Authentication",
                mitre_attack="T1566",
                summary="The sending mail server is not authorized by the sender domain's SPF record.",
                evidence=[auth["spf"]["evidence"] or "spf=fail"],
            )
        )
    elif spf == "softfail":
        findings.append(
            Finding(
                rule_id="AUTH-001",
                title="SPF authentication soft-failed",
                severity="medium",
                score_impact=12,
                category="Authentication",
                mitre_attack="T1566",
                summary="The sending mail server triggered an SPF softfail (~all), suggesting potential spoofing.",
                evidence=[auth["spf"]["evidence"] or "spf=softfail"],
            )
        )

    if dkim == "fail":
        findings.append(
            Finding(
                rule_id="AUTH-002",
                title="DKIM cryptographic signature failed",
                severity="high",
                score_impact=15,
                category="Authentication",
                mitre_attack="T1566",
                summary="The DKIM signature failed verification, indicating tampering or an unauthorized sender.",
                evidence=[auth["dkim"]["evidence"] or "dkim=fail"],
            )
        )

    if dmarc == "fail":
        findings.append(
            Finding(
                rule_id="AUTH-003",
                title="DMARC alignment and policy check failed",
                severity="critical",
                score_impact=25,
                category="Authentication",
                mitre_attack="T1566",
                summary="Neither SPF nor DKIM aligned with the visible From domain under DMARC.",
                evidence=[auth["dmarc"]["evidence"] or "dmarc=fail"],
            )
        )

    if spf == "missing" and dkim == "missing" and dmarc == "missing":
        findings.append(
            Finding(
                rule_id="AUTH-004",
                title="No email authentication headers present",
                severity="low",
                score_impact=8,
                category="Authentication",
                mitre_attack="T1566",
                summary="No Authentication-Results or Received-SPF headers were found; sender legitimacy could not be verified.",
                evidence=["SPF=missing, DKIM=missing, DMARC=missing"],
            )
        )


def _check_sender_identity(
    parsed: ParsedEmail,
    protected_targets: dict[str, set[str]],
    findings: list[Finding],
) -> None:
    from_hdr = parsed.headers["from"]
    reply_to = parsed.headers["reply_to"]
    return_path = parsed.headers["return_path"]

    from_reg = from_hdr["registrable_domain"]
    reply_reg = reply_to["registrable_domain"]
    return_reg = return_path["registrable_domain"]

    if from_reg and return_reg and from_reg != return_reg:
        findings.append(
            Finding(
                rule_id="ID-001",
                title="From and Return-Path domains do not match",
                severity="medium",
                score_impact=15,
                category="Identity & Spoofing",
                mitre_attack="T1656",
                summary="The visible From domain differs from the SMTP envelope Return-Path domain.",
                evidence=[
                    f"From: {defang_email(from_hdr['address'])}",
                    f"Return-Path: {defang_email(return_path['address'])}",
                ],
            )
        )

    if from_reg and reply_reg and from_reg != reply_reg:
        findings.append(
            Finding(
                rule_id="ID-002",
                title="Reply-To redirects replies to a different domain",
                severity="high",
                score_impact=20,
                category="Identity & Spoofing",
                mitre_attack="T1656",
                summary="Replies are routed to an external domain different from the displayed sender—a common BEC technique.",
                evidence=[
                    f"From: {defang_email(from_hdr['address'])}",
                    f"Reply-To: {defang_email(reply_to['address'])}",
                ],
            )
        )

    # Display name spoofing: embedded foreign email or brand impersonation
    display_name = from_hdr["display_name"]
    if display_name and from_hdr["address"]:
        embedded_emails = [e.lower() for e in EMAIL_PATTERN.findall(display_name)]
        foreign_embedded = [e for e in embedded_emails if e != from_hdr["address"]]
        if foreign_embedded:
            findings.append(
                Finding(
                    rule_id="ID-003",
                    title="Display name contains a different email address",
                    severity="high",
                    score_impact=22,
                    category="Identity & Spoofing",
                    mitre_attack="T1656",
                    summary="The sender's display name embeds a misleading email address to disguise the real sender.",
                    evidence=[
                        f"Display Name: {display_name}",
                        f"Actual From: {defang_email(from_hdr['address'])}",
                    ],
                )
            )
        else:
            display_low = display_name.lower()
            for brand, legit_domains in protected_targets.items():
                if len(brand) >= 4 and re.search(rf"\b{re.escape(brand)}\b", display_low):
                    if from_reg and from_reg not in legit_domains:
                        findings.append(
                            Finding(
                                rule_id="ID-003",
                                title=f"Display name impersonates '{brand.title()}' from an unauthorized domain",
                                severity="high",
                                score_impact=20,
                                category="Identity & Spoofing",
                                mitre_attack="T1656",
                                summary="The sender display name references a trusted brand while originating from an unrelated domain.",
                                evidence=[
                                    f"Display Name: {display_name}",
                                    f"Actual Sender Domain: {defang_domain(from_hdr['domain'])}",
                                ],
                            )
                        )
                        break

    # Lookalike / Punycode check across sender domains
    lookalike_evidence: list[str] = []
    punycode_evidence: list[str] = []
    checked_domains: set[str] = set()

    for label, dom in (
        ("From", from_hdr["domain"]),
        ("Reply-To", reply_to["domain"]),
        ("Return-Path", return_path["domain"]),
    ):
        if not dom or dom in checked_domains:
            continue
        checked_domains.add(dom)
        if "xn--" in dom:
            punycode_evidence.append(f"{label} domain uses punycode/IDN: {defang_domain(dom)}")
        hit = _detect_lookalike(dom, protected_targets)
        if hit:
            brand, reason = hit
            lookalike_evidence.append(f"{label} ({defang_domain(dom)}): {reason}")

    if punycode_evidence:
        findings.append(
            Finding(
                rule_id="ID-004",
                title="Internationalized (Punycode) domain in sender headers",
                severity="high",
                score_impact=20,
                category="Identity & Spoofing",
                mitre_attack="T1583.001",
                summary="Punycode (xn--) domains are frequently used in IDN homograph phishing attacks.",
                evidence=punycode_evidence,
            )
        )

    if lookalike_evidence:
        findings.append(
            Finding(
                rule_id="ID-005",
                title="Lookalike or typosquatted sender domain detected",
                severity="critical",
                score_impact=25,
                category="Identity & Spoofing",
                mitre_attack="T1583.001",
                summary="A sender header domain closely mimics a known brand or protected organization domain.",
                evidence=lookalike_evidence,
            )
        )


def _check_urls(
    parsed: ParsedEmail,
    protected_targets: dict[str, set[str]],
    findings: list[Finding],
) -> None:
    if not parsed.urls:
        return

    anchor_mismatch_ev: list[str] = []
    ip_url_ev: list[str] = []
    shortener_ev: list[str] = []
    userinfo_ev: list[str] = []
    punycode_url_ev: list[str] = []
    lookalike_url_ev: list[str] = []
    risky_tld_ev: list[str] = []
    cred_link_ev: list[str] = []
    insecure_cred_ev: list[str] = []

    all_legit_domains = {dom for doms in protected_targets.values() for dom in doms}

    for rec in parsed.urls:
        url = rec["url"]
        host = rec["host"]
        reg_dom = rec["registrable_domain"]
        anchor = rec["anchor_text"]
        defanged = defang_url(url)

        # 1. Anchor text looks like a URL pointing to a DIFFERENT domain than href
        if anchor and re.search(r"(?:https?://|www\.|\b[a-z0-9-]+\.(?:com|net|org|io|gov|edu|co)\b)", anchor, re.I):
            anchor_urls = re.findall(r"(?:https?://|www\.)[^\s<>\"']+", anchor, re.I)
            candidate_host = ""
            if anchor_urls:
                candidate = anchor_urls[0]
                if candidate.lower().startswith("www."):
                    candidate = "http://" + candidate
                candidate_host = (urlparse(candidate).hostname or "").lower()
            else:
                dom_match = re.search(r"\b([a-z0-9-]+(?:\.[a-z0-9-]+)+)\b", anchor, re.I)
                if dom_match:
                    candidate_host = dom_match.group(1).lower()

            if candidate_host and get_registrable_domain(candidate_host) != reg_dom:
                anchor_mismatch_ev.append(
                    f"Displayed '{anchor}' -> actual destination {defanged}"
                )

        # 2. Direct IP address URL
        if rec["is_ip_host"]:
            ip_url_ev.append(defanged)

        # 3. URL contains @ userinfo trick
        if rec["has_userinfo"]:
            userinfo_ev.append(defanged)

        # 4. URL shortener
        if reg_dom in URL_SHORTENERS or host in URL_SHORTENERS:
            shortener_ev.append(defanged)

        # 5. Punycode URL
        if "xn--" in host:
            punycode_url_ev.append(defanged)

        # 6. Lookalike domain in URL
        if not rec["is_ip_host"]:
            hit = _detect_lookalike(host, protected_targets)
            if hit:
                _, reason = hit
                lookalike_url_ev.append(f"{defanged} ({reason})")

        # 7. Suspicious TLD
        if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
            risky_tld_ev.append(defanged)

        # 8. Credential lure keywords in URL path/subdomain on non-brand host
        combined_url_parts = f"{host}{rec['path']}".lower()
        has_cred_kw = any(kw in combined_url_parts for kw in CREDENTIAL_URL_KEYWORDS)
        if has_cred_kw and reg_dom not in all_legit_domains:
            cred_link_ev.append(defanged)
            if rec["scheme"] == "http":
                insecure_cred_ev.append(defanged)

    if anchor_mismatch_ev:
        findings.append(
            Finding(
                rule_id="URL-001",
                title="Deceptive link: visible anchor domain does not match destination",
                severity="critical",
                score_impact=25,
                category="Links & Domains",
                mitre_attack="T1566.002",
                summary="An HTML hyperlink displays one domain to the user while pointing to a completely different destination.",
                evidence=anchor_mismatch_ev[:5],
            )
        )

    if ip_url_ev:
        findings.append(
            Finding(
                rule_id="URL-002",
                title="Link points directly to a raw IP address",
                severity="high",
                score_impact=22,
                category="Links & Domains",
                mitre_attack="T1566.002",
                summary="Legitimate enterprise emails rarely direct users to raw IP-hosted web pages.",
                evidence=ip_url_ev[:5],
            )
        )

    if userinfo_ev:
        findings.append(
            Finding(
                rule_id="URL-003",
                title="Obfuscated URL using '@' userinfo credential syntax",
                severity="critical",
                score_impact=25,
                category="Links & Domains",
                mitre_attack="T1566.002",
                summary="An '@' symbol in the URL authority masks the true destination host after the '@'.",
                evidence=userinfo_ev[:5],
            )
        )

    if lookalike_url_ev:
        findings.append(
            Finding(
                rule_id="URL-004",
                title="Lookalike or typosquatted domain found in email links",
                severity="high",
                score_impact=22,
                category="Links & Domains",
                mitre_attack="T1583.001",
                summary="One or more hyperlinks point to domains mimicking trusted brands or your organization.",
                evidence=lookalike_url_ev[:5],
            )
        )

    if punycode_url_ev:
        findings.append(
            Finding(
                rule_id="URL-005",
                title="Punycode (IDN) domain found in hyperlink",
                severity="high",
                score_impact=18,
                category="Links & Domains",
                mitre_attack="T1583.001",
                summary="A hyperlink uses punycode encoding (xn--), often abused to render visually identical characters.",
                evidence=punycode_url_ev[:5],
            )
        )

    if shortener_ev:
        findings.append(
            Finding(
                rule_id="URL-006",
                title="URL shortener obscures final link destination",
                severity="medium",
                score_impact=12,
                category="Links & Domains",
                mitre_attack="T1566.002",
                summary="A URL shortening service hides where the link ultimately redirects.",
                evidence=shortener_ev[:5],
            )
        )

    if risky_tld_ev:
        findings.append(
            Finding(
                rule_id="URL-007",
                title="Hyperlink uses a high-abuse top-level domain",
                severity="medium",
                score_impact=12,
                category="Links & Domains",
                mitre_attack="T1566.002",
                summary="The destination domain uses a TLD frequently associated with disposable phishing infrastructure.",
                evidence=risky_tld_ev[:5],
            )
        )

    if insecure_cred_ev:
        findings.append(
            Finding(
                rule_id="URL-008",
                title="Unencrypted HTTP link contains login or account keywords",
                severity="high",
                score_impact=15,
                category="Links & Domains",
                mitre_attack="T1566.002",
                summary="An unencrypted http:// link references authentication or billing paths.",
                evidence=insecure_cred_ev[:5],
            )
        )
    elif cred_link_ev:
        findings.append(
            Finding(
                rule_id="URL-009",
                title="Link path suggests credential or billing harvesting",
                severity="low",
                score_impact=8,
                category="Links & Domains",
                mitre_attack="T1566.002",
                summary="A link to an unrecognized domain includes login, verification, or billing keywords.",
                evidence=cred_link_ev[:5],
            )
        )


def _check_attachments(parsed: ParsedEmail, findings: list[Finding]) -> None:
    if not parsed.attachments:
        return

    double_ext_ev: list[str] = []
    high_risk_ev: list[str] = []
    archive_ev: list[str] = []

    for att in parsed.attachments:
        name = att["filename"]
        ext = att["extension"]
        all_exts = att["all_extensions"]
        short_hash = att["sha256"][:16]

        if len(all_exts) >= 2 and ext in HIGH_RISK_EXTENSIONS:
            double_ext_ev.append(f"{name} (extensions: {''.join(all_exts)}, sha256: {short_hash}...)")
        elif ext in HIGH_RISK_EXTENSIONS:
            high_risk_ev.append(f"{name} ({att['content_type']}, sha256: {short_hash}...)")
        elif ext in ARCHIVE_EXTENSIONS:
            archive_ev.append(f"{name} ({att['size_bytes']} bytes, sha256: {short_hash}...)")

    if double_ext_ev:
        findings.append(
            Finding(
                rule_id="ATT-001",
                title="Double-extension masquerading attachment detected",
                severity="critical",
                score_impact=35,
                category="Attachments",
                mitre_attack="T1036.007",
                summary="An attachment disguises a high-risk executable, script, or HTML smuggling file behind a benign-looking extension.",
                evidence=double_ext_ev,
            )
        )

    if high_risk_ev:
        findings.append(
            Finding(
                rule_id="ATT-002",
                title="High-risk attachment file type",
                severity="high",
                score_impact=25,
                category="Attachments",
                mitre_attack="T1566.001",
                summary="The email carries an executable, macro-enabled document, disk image, script, or HTML smuggling payload.",
                evidence=high_risk_ev,
            )
        )

    if archive_ev:
        findings.append(
            Finding(
                rule_id="ATT-003",
                title="Compressed archive attachment requires inspection",
                severity="medium",
                score_impact=12,
                category="Attachments",
                mitre_attack="T1566.001",
                summary="Archive attachments are frequently used to bypass email gateway scanning and deliver payloads.",
                evidence=archive_ev,
            )
        )


def _check_social_engineering(parsed: ParsedEmail, findings: list[Finding]) -> None:
    corpus = "\n".join(
        part for part in (parsed.headers["subject"], parsed.plain_text, parsed.visible_html_text) if part
    )

    urgency_hits: list[str] = []
    for pattern, label in URGENCY_PATTERNS:
        match = pattern.search(corpus)
        if match:
            urgency_hits.append(f"{label}: '{match.group(0)}'")

    if urgency_hits:
        impact = min(18, 8 + 4 * (len(urgency_hits) - 1))
        severity = "high" if len(urgency_hits) >= 3 else "medium"
        findings.append(
            Finding(
                rule_id="SE-001",
                title="Urgency, coercion, or financial pressure language detected",
                severity=severity,
                score_impact=impact,
                category="Social Engineering",
                mitre_attack="T1566",
                summary="The message uses time pressure, account threats, or payment urgency typical of phishing and BEC.",
                evidence=urgency_hits,
            )
        )

    cred_hits: list[str] = []
    for pattern in CREDENTIAL_SOLICITATION_PATTERNS:
        match = pattern.search(corpus)
        if match:
            cred_hits.append(f"'{match.group(0)}'")

    if cred_hits:
        findings.append(
            Finding(
                rule_id="SE-002",
                title="Call-to-action soliciting credentials or account verification",
                severity="medium",
                score_impact=12,
                category="Social Engineering",
                mitre_attack="T1566.002",
                summary="The message prompts the recipient to verify credentials, reset a password, or confirm account details.",
                evidence=cred_hits,
            )
        )

    if parsed.has_html_form or parsed.has_password_input:
        evidence = []
        if parsed.has_html_form:
            evidence.append("Embedded <form> element in HTML body")
        if parsed.has_password_input:
            evidence.append('Embedded <input type="password"> field in HTML body')
        findings.append(
            Finding(
                rule_id="SE-003",
                title="Embedded HTML form or password field inside email",
                severity="high",
                score_impact=25,
                category="Social Engineering",
                mitre_attack="T1566.002",
                summary="Emails containing interactive login forms or password inputs are strongly indicative of credential harvesting.",
                evidence=evidence,
            )
        )


def _compute_verdict(score: int) -> dict[str, str]:
    if score >= 80:
        return {
            "level": "critical",
            "label": "Critical Risk — Confirmed Phishing Indicators",
            "action": "Quarantine immediately, block IOCs, and hunt across mailboxes.",
        }
    if score >= 55:
        return {
            "level": "high",
            "label": "High Risk — Likely Phishing",
            "action": "Quarantine message and verify whether any user clicked links or opened attachments.",
        }
    if score >= 25:
        return {
            "level": "medium",
            "label": "Suspicious — Manual SOC Review Needed",
            "action": "Hold for analyst verification; confirm sender out-of-band before interacting.",
        }
    return {
        "level": "low",
        "label": "Low Risk — No Strong Phishing Signals",
        "action": "No immediate containment required; retain standard user vigilance.",
    }


def _build_recommendations(parsed: ParsedEmail, findings: list[Finding], score: int) -> list[str]:
    recs: list[str] = []
    rule_ids = {f.rule_id for f in findings}

    if score >= 55:
        recs.append("Purge or quarantine this message across all recipient mailboxes using its Message-ID and Subject.")
    if {"AUTH-001", "AUTH-002", "AUTH-003"} & rule_ids:
        recs.append("Verify the sending IP reputation and review mail-gateway DMARC enforcement policies (p=quarantine/reject).")
    if {"ID-002", "ID-003", "ID-005"} & rule_ids:
        recs.append("Confirm any financial or sensitive request out-of-band via a known trusted phone number or internal directory.")
    if any(rid.startswith("URL-") for rid in rule_ids):
        recs.append("Check web proxy / DNS logs for any user clicks to the defanged URLs or domains, and block confirmed malicious domains.")
    if any(rid.startswith("ATT-") for rid in rule_ids):
        recs.append("Do not open attachments locally; query attachment SHA-256 hashes in threat-intel feeds and detonate only in an isolated sandbox.")
    if not recs:
        recs.append("No high-risk phishing indicators fired. Still confirm unexpected requests out-of-band if the context seems unusual.")
    return recs


def analyze_parsed_email(
    parsed: ParsedEmail,
    org_domain: str | None = None,
) -> dict[str, Any]:
    """Run all phishing detection rules against a ParsedEmail and return a full triage dict."""
    protected_targets = _build_protected_targets(org_domain)
    findings: list[Finding] = []

    _check_authentication(parsed, findings)
    _check_sender_identity(parsed, protected_targets, findings)
    _check_urls(parsed, protected_targets, findings)
    _check_attachments(parsed, findings)
    _check_social_engineering(parsed, findings)

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 99), -f.score_impact, f.rule_id))

    risk_score = min(100, sum(f.score_impact for f in findings))
    verdict = _compute_verdict(risk_score)
    recommendations = _build_recommendations(parsed, findings, risk_score)

    severity_counts = {
        level: sum(1 for f in findings if f.severity == level)
        for level in ("critical", "high", "medium", "low", "info")
    }

    mitre_techniques = sorted({f.mitre_attack for f in findings if f.mitre_attack})

    defanged_iocs = {
        "urls": [defang_url(u["url"]) for u in parsed.urls],
        "domains": [defang_domain(d) for d in parsed.domains],
        "public_ips": [defang_ip(ip) for ip in parsed.public_ips],
        "emails": [defang_email(e) for e in parsed.email_addresses],
        "attachment_hashes": [
            {"filename": a["filename"], "sha256": a["sha256"]}
            for a in parsed.attachments
        ],
    }

    body_preview = parsed.plain_text or parsed.visible_html_text
    if len(body_preview) > 4000:
        body_preview = body_preview[:4000] + "\n... [truncated for preview]"

    return {
        "file": {
            "filename": parsed.filename,
            "size_bytes": parsed.size_bytes,
            "sha256": parsed.sha256,
            "raw_header_count": parsed.raw_header_count,
            "has_html": parsed.has_html,
            "org_domain_checked": get_registrable_domain(org_domain) if org_domain else None,
        },
        "risk_score": risk_score,
        "verdict": verdict,
        "severity_counts": severity_counts,
        "mitre_techniques": mitre_techniques,
        "headers": parsed.headers,
        "authentication": parsed.authentication,
        "findings": [asdict(f) for f in findings],
        "hops": parsed.hops,
        "urls": [
            {**u, "defanged_url": defang_url(u["url"])}
            for u in parsed.urls
        ],
        "attachments": parsed.attachments,
        "iocs": defanged_iocs,
        "body_preview": body_preview,
        "recommendations": recommendations,
        "warnings": parsed.warnings,
    }


def analyze_email_bytes(
    raw_bytes: bytes,
    filename: str = "input.eml",
    org_domain: str | None = None,
) -> dict[str, Any]:
    """Parse and analyze raw email bytes in one call."""
    parsed = parse_email_bytes(raw_bytes, filename=filename)
    return analyze_parsed_email(parsed, org_domain=org_domain)


def analyze_email_file(
    path: str,
    org_domain: str | None = None,
) -> dict[str, Any]:
    """Parse and analyze an .eml file on disk."""
    parsed = parse_email_file(path)
    return analyze_parsed_email(parsed, org_domain=org_domain)
