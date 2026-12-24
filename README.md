# Web Infrastructure VAPT Case Study

**Black-box reconnaissance · Network exposure · TLS configuration · Web security hardening**

> **Sanitized write-up** | Assessment snapshot: **17 August 2026**  
> The source assessment was marked confidential. Organization names, domains, IP addresses, registration contacts, and raw reports are intentionally excluded. Obtain permission before publishing even this sanitized summary.

## Overview

This case study documents a black-box assessment of a public-facing education website. It combines a practical testing walkthrough with evidence-linked findings and actionable remediation. The original assessment reported strong TLS settings but identified several HTTP security-hardening gaps. These are **historical reported observations**, not current retest results or proof of exploitation.

### Assessment scope

- Passive OSINT and registration review
- DNS and passive subdomain enumeration
- Technology fingerprinting
- TCP port and service review
- SSL/TLS configuration assessment
- Web-server and HTTP response analysis

**Tools:** WHOIS, `dig`, `nslookup`, Amass, Weblyzer, Nmap, `testssl.sh`, Nikto, and HTTP header inspection.

## Methodology and safe example commands

Use these examples **only on systems you own or are explicitly authorized to assess**. `example.com` is a documentation placeholder, not an invitation to scan that domain. Keep scans low-impact and within agreed scope.

| Phase | Purpose | Safe illustrative command |
|---|---|---|
| OSINT | Review public registration metadata | `whois example.com` |
| DNS | Inspect mail routing | `dig example.com MX +short` |
| DNS | Inspect address resolution | `nslookup example.com` |
| Subdomains | Passive discovery only | `amass enum -passive -d example.com` |
| Fingerprinting | Inspect HTTP response headers | `curl -I --max-time 10 https://example.com/` |
| Ports | Check expected web ports only | `nmap -sT -p 80,443 --scan-delay 500ms example.com` |
| TLS | Inspect a TLS 1.2 handshake | `openssl s_client -connect example.com:443 -servername example.com -tls1_2 </dev/null` |

The original engagement also used full-port scanning, `testssl.sh`, and Nikto. The limited commands above illustrate the methodology without reproducing higher-impact scans.

## Evidence register

The IDs below replace screenshots and reference the source report's observations. They are not fabricated terminal output. No identifying target details or raw secrets are included.

### E-01 | Reconnaissance and DNS

| Evidence ID | Method | Reported observation | Assessment note |
|---|---|---|---|
| **E-01a** | WHOIS | Third-party mailbox used for domain administration | Operational account-security consideration; no compromise shown |
| **E-01b** | `dig` | Two hosted MX records with priorities **5** and **10** | Mail routing inventory, not a vulnerability |
| **E-01c** | `nslookup` | Multiple IPv4 and IPv6 answers | Does not prove which addresses are origin servers |
| **E-01d** | Amass | Passive subdomain enumeration initiated | No vulnerable subdomain established |

### E-02 | Technology and network

| Evidence ID | Method | Reported observation | Assessment note |
|---|---|---|---|
| **E-02a** | Weblyzer | WordPress/Blocksy indicators, PHP **8.3.30**, jQuery **3.7.1**, Bootstrap **5.3.3**, Tailwind indicators, Hostinger CDN | Some stack details inferred rather than independently verified |
| **E-02b** | Nmap | **80/tcp HTTP** and **443/tcp HTTPS** open | Scanned endpoint may be a CDN edge |
| **E-02c** | Nmap | Remaining **65,533 TCP ports** reported filtered | Filtered does not mean absent |

### E-03 | TLS and HTTP configuration

| Evidence ID | Method | Reported observation | Assessment note |
|---|---|---|---|
| **E-03a** | `testssl.sh` | TLS **1.2/1.3** supported; SSLv2, SSLv3, TLS 1.0/1.1 disabled | Positive protocol hygiene |
| **E-03b** | TLS review | Forward secrecy and **X25519MLKEM768** hybrid exchange reported | Historical configuration observation |
| **E-03c** | SSL Labs result cited in report | **A+**, score **96** | Historical rating, not current verification |
| **E-03d** | Nikto / HTTP review | `PHPSESSID` reportedly lacked `HttpOnly` | No XSS or session theft demonstrated |
| **E-03e** | HTTP review | HSTS, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy` reportedly absent | Browser hardening gaps |
| **E-03f** | HTTP review | `X-Powered-By` and hosting platform metadata disclosed | Low-severity information disclosure |
| **E-03g** | HTTP review | HTTPS response compression (`deflate`) observed | Potential BREACH precondition, not confirmed exploitability |

## Findings and recommendations

Severity labels below reflect the original report, with conditional risks explicitly identified.

| ID | Finding | Severity | Evidence | Recommended remediation |
|---|---|---|---|---|
| **F-01** | Session cookie missing `HttpOnly` | Medium | E-03d | Set `HttpOnly`; also review `Secure` and `SameSite` |
| **F-02** | Missing HSTS | Medium | E-03e | Enable HSTS after confirming HTTPS coverage |
| **F-03** | Potential BREACH exposure | Medium, **conditional** | E-03g | Avoid compression on sensitive reflected responses; validate prerequisites |
| **F-04** | Technology/version disclosure | Low | E-03f | Remove unnecessary stack and platform headers |
| **F-05** | Missing `X-Content-Type-Options` | Low | E-03e | Set `X-Content-Type-Options: nosniff` |
| **F-06** | Missing `Referrer-Policy` | Low | E-03e | Set an appropriate referrer policy |
| **F-07** | Missing `Permissions-Policy` | Low | E-03e | Restrict unused browser features |
| **F-08** | Public third-party administrative mailbox | Low, operational | E-01a | Use managed administration and MFA |

### Detailed finding | F-01: Session cookie missing `HttpOnly`

| Field | Detail |
|---|---|
| **Severity** | Medium (reported) |
| **Status** | Reported configuration observation |
| **Component** | Application session cookie (`PHPSESSID`) |
| **Evidence** | E-03d |
| **Assessment date** | 17 August 2026 |

**Description:** The assessment reported a session cookie set without the `HttpOnly` attribute.

**Impact:** If a separate cross-site scripting vulnerability exists, injected JavaScript may be able to read the session cookie. The report did **not** demonstrate XSS or session hijacking.

**Remediation:** Set `HttpOnly` on session cookies, and review `Secure`, `SameSite`, expiration, and session rotation.

**Retest:** In an authorized test session, inspect the `Set-Cookie` response and confirm the flag is present. Redact the cookie value in all published evidence.

### Detailed finding | F-03: Potential BREACH exposure

| Field | Detail |
|---|---|
| **Severity** | Medium (conditional, as reported) |
| **Status** | Potential; exploitation not validated |
| **Component** | HTTPS response compression |
| **Evidence** | E-03g |

**Description:** The assessment observed compressed HTTPS responses using `deflate`.

**Impact:** A BREACH-style side channel requires additional conditions, such as secrets in compressed responses alongside attacker-influenced content. Compression alone is **not** a confirmed vulnerability.

**Remediation:** Review whether sensitive dynamic responses contain reflected secrets and disable compression or apply appropriate mitigations where needed.

**Retest:** Verify compression behavior on authorized test responses without collecting user secrets.

## Key takeaways

1. Strong TLS settings do not eliminate application-layer hardening gaps.
2. A CDN-facing port scan should not be treated as a complete origin-server inventory.
3. Technology fingerprints and scanner alerts require contextual validation.
4. Good security reporting separates **observation**, **risk**, and **proven exploitability**.
5. Sanitized evidence tables can demonstrate methodology without disclosing sensitive targets.

## Conclusion

This assessment highlighted a positive TLS posture and opportunities to strengthen session-cookie attributes, browser security headers, information disclosure controls, and administrative account protections. The case study illustrates evidence-based black-box assessment and remediation planning without claiming successful exploitation or unauthorized access.

---

**Responsible disclosure:** This document is anonymized educational portfolio material derived from a confidential report. Do not publish it, associated evidence, or identifiable details without the relevant authorization.
