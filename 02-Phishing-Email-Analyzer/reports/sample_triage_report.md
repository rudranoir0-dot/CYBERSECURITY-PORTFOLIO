# Phishing Email Triage Report

- **Generated:** 2026-12-04 05:55:05 UTC
- **Source File:** `02_credential_harvest.eml` (1,952 bytes)
- **Email SHA-256:** `d56ef94ab14be4a23dc6fd8435a2f46bc35c128bd2262b10f6409b0f98e66851`
- **Risk Score:** **100 / 100**
- **Verdict:** **Critical Risk — Confirmed Phishing Indicators**
- **Recommended Action:** Quarantine immediately, block IOCs, and hunt across mailboxes.
- **MITRE ATT&CK Techniques:** `T1566`, `T1566.002`, `T1583.001`, `T1656`

## 1. Email Metadata & Authentication

| Field | Value |
|---|---|
| **Subject** | `URGENT: Action Required - Your Microsoft 365 Account Will Be Suspended Within 24 Hours` |
| **Date** | `Fri, 04 Dec 2026 09:42:08 +0000` |
| **From** | `Microsoft 365 Account Security` `<security-alert[@]microsoft-verify-support[.]xyz>` |
| **Reply-To** | `helpdesk-recovery[@]secure-mail-portal[.]top` |
| **Return-Path** | `mailer[@]promo-blast-99[.]xyz` |
| **Message-ID** | `<8492011a@promo-blast-99.xyz>` |
| **SPF** | `FAIL` |
| **DKIM** | `FAIL` |
| **DMARC** | `FAIL` |

## 2. Detection Findings

| Severity | Rule | MITRE | Impact | Finding |
|---|---|---|---:|---|
| **CRITICAL** | `AUTH-003` | `T1566` | +25 | DMARC alignment and policy check failed |
| **CRITICAL** | `ID-005` | `T1583.001` | +25 | Lookalike or typosquatted sender domain detected |
| **CRITICAL** | `URL-001` | `T1566.002` | +25 | Deceptive link: visible anchor domain does not match destination |
| **HIGH** | `SE-003` | `T1566.002` | +25 | Embedded HTML form or password field inside email |
| **HIGH** | `URL-002` | `T1566.002` | +22 | Link points directly to a raw IP address |
| **HIGH** | `AUTH-001` | `T1566` | +20 | SPF authentication failed |
| **HIGH** | `ID-002` | `T1656` | +20 | Reply-To redirects replies to a different domain |
| **HIGH** | `ID-003` | `T1656` | +20 | Display name impersonates 'Microsoft' from an unauthorized domain |
| **HIGH** | `SE-001` | `T1566` | +16 | Urgency, coercion, or financial pressure language detected |
| **HIGH** | `AUTH-002` | `T1566` | +15 | DKIM cryptographic signature failed |
| **HIGH** | `URL-008` | `T1566.002` | +15 | Unencrypted HTTP link contains login or account keywords |
| **MEDIUM** | `ID-001` | `T1656` | +15 | From and Return-Path domains do not match |
| **MEDIUM** | `SE-002` | `T1566.002` | +12 | Call-to-action soliciting credentials or account verification |

### [CRITICAL] AUTH-003 — DMARC alignment and policy check failed

Neither SPF nor DKIM aligned with the visible From domain under DMARC.

**Evidence:**
- `dmarc=fail (p=REJECT) header.from=microsoft.com`

### [CRITICAL] ID-005 — Lookalike or typosquatted sender domain detected

A sender header domain closely mimics a known brand or protected organization domain.

**Evidence:**
- `From (microsoft-verify-support[.]xyz): contains 'microsoft' in unauthorized domain 'microsoft-verify-support.xyz'`

### [CRITICAL] URL-001 — Deceptive link: visible anchor domain does not match destination

An HTML hyperlink displays one domain to the user while pointing to a completely different destination.

**Evidence:**
- `Displayed 'https://login.microsoftonline.com/common/verify' -> actual destination hxxp://198[.]51[.]100[.]42/microsoft365/login-verify`

### [HIGH] SE-003 — Embedded HTML form or password field inside email

Emails containing interactive login forms or password inputs are strongly indicative of credential harvesting.

**Evidence:**
- `Embedded <form> element in HTML body`
- `Embedded <input type="password"> field in HTML body`

### [HIGH] URL-002 — Link points directly to a raw IP address

Legitimate enterprise emails rarely direct users to raw IP-hosted web pages.

**Evidence:**
- `hxxp://198[.]51[.]100[.]42/microsoft365/login-verify`
- `hxxp://198[.]51[.]100[.]42/submit-creds`
- `hxxp://198[.]51[.]100[.]42/microsoft365/login-verify`

### [HIGH] AUTH-001 — SPF authentication failed

The sending mail server is not authorized by the sender domain's SPF record.

**Evidence:**
- `spf=fail (mx.acme-corp.com: domain of microsoft.com does not designate 198.51.100.42 as permitted sender) smtp.mailfrom=mailer@promo-blast-99.xyz`

### [HIGH] ID-002 — Reply-To redirects replies to a different domain

Replies are routed to an external domain different from the displayed sender—a common BEC technique.

**Evidence:**
- `From: security-alert[@]microsoft-verify-support[.]xyz`
- `Reply-To: helpdesk-recovery[@]secure-mail-portal[.]top`

### [HIGH] ID-003 — Display name impersonates 'Microsoft' from an unauthorized domain

The sender display name references a trusted brand while originating from an unrelated domain.

**Evidence:**
- `Display Name: Microsoft 365 Account Security`
- `Actual Sender Domain: microsoft-verify-support[.]xyz`

### [HIGH] SE-001 — Urgency, coercion, or financial pressure language detected

The message uses time pressure, account threats, or payment urgency typical of phishing and BEC.

**Evidence:**
- `urgency cue: 'URGENT'`
- `deadline or account threat: 'Suspended'`
- `security-scare lure: 'Security Alert'`

### [HIGH] AUTH-002 — DKIM cryptographic signature failed

The DKIM signature failed verification, indicating tampering or an unauthorized sender.

**Evidence:**
- `dkim=fail reason="signature verification failed"`

### [HIGH] URL-008 — Unencrypted HTTP link contains login or account keywords

An unencrypted http:// link references authentication or billing paths.

**Evidence:**
- `hxxp://198[.]51[.]100[.]42/microsoft365/login-verify`
- `hxxp://198[.]51[.]100[.]42/microsoft365/login-verify`

### [MEDIUM] ID-001 — From and Return-Path domains do not match

The visible From domain differs from the SMTP envelope Return-Path domain.

**Evidence:**
- `From: security-alert[@]microsoft-verify-support[.]xyz`
- `Return-Path: mailer[@]promo-blast-99[.]xyz`

### [MEDIUM] SE-002 — Call-to-action soliciting credentials or account verification

The message prompts the recipient to verify credentials, reset a password, or confirm account details.

**Evidence:**
- `'verify your password'`
- `'Sign in below'`

## 3. Routing Path (Received Hops)

| Hop | From | By | Protocol | IPs | Timestamp |
|---:|---|---|---|---|---|
| 1 | `unknown-vps-42.example.net ([198.51.100.42])` | `mx.acme-corp.com` | `ESMTP` | `198.51.100.42` | Thu, 04 Dec 2026 09:42:11 +0000 |

## 4. Attachments

No attachments found.

## 5. Defanged Indicators of Compromise (IOCs)

All network IOCs below are defanged for safe ticket sharing:

### URLs
- `hxxp://198[.]51[.]100[.]42/microsoft365/login-verify`
- `hxxp://198[.]51[.]100[.]42/submit-creds`
- `hxxp://198[.]51[.]100[.]42/microsoft365/login-verify`
- `hxxps://login[.]microsoftonline[.]com/common/verify`

### Domains
- `microsoft-verify-support[.]xyz`
- `secure-mail-portal[.]top`
- `promo-blast-99[.]xyz`
- `login[.]microsoftonline[.]com`

### Public IPs
- `198[.]51[.]100[.]42`

### Email Addresses
- `security-alert[@]microsoft-verify-support[.]xyz`
- `helpdesk-recovery[@]secure-mail-portal[.]top`
- `mailer[@]promo-blast-99[.]xyz`
- `alex.chen[@]acme-corp[.]com`

## 6. Recommended SOC Triage Actions

1. Purge or quarantine this message across all recipient mailboxes using its Message-ID and Subject.
2. Verify the sending IP reputation and review mail-gateway DMARC enforcement policies (p=quarantine/reject).
3. Confirm any financial or sensitive request out-of-band via a known trusted phone number or internal directory.
4. Check web proxy / DNS logs for any user clicks to the defanged URLs or domains, and block confirmed malicious domains.

---
*Scope & limitations: This triage report uses static, heuristic header/content rules without live DNS, sandbox detonation, or threat-intel lookups. Always corroborate findings against mail-gateway telemetry before taking containment action.*
