# Security policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.3.x | Yes |
| < 0.3 | Best effort |

## Reporting a vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Prefer one of these channels:

1. GitHub Security Advisories / private vulnerability reporting for this repository (if enabled).
2. Email the maintainers at **security@example.com** (replace before publishing).

Include:

- PhishLens version and browser/OS
- Impact (for example: unexpected host permission use, data leaving the device, SSRF against the local TLS helper, extension XSS, supply-chain concern)
- Reproduction steps against a **non-production** or deliberately crafted page when possible
- Whether page contents, cookies, or credentials could leave the device

You should receive an acknowledgement within a few business days. Please give us a reasonable window to investigate and ship a fix before public disclosure.

## Out of scope / expected behavior

- Findings that a carefully crafted phishing page can evade some heuristics (false negatives are tracked as detection-quality issues unless they indicate a privacy or integrity bug).
- Main-world deep-scan instrumentation being detectable or interfered with by the inspected page.
- Users intentionally enabling opt-in network features (RDAP, threat-feed download, localhost TLS helper).

## Hardening expectations for contributors

- Keep core analysis local and synchronous.
- Treat optional network features as separately gated permissions with minimal payloads (hostname-only where possible).
- Reject private/special-use targets on any outbound helper path.
- Never add telemetry that uploads page HTML, screenshots, form values, or full URLs with query strings by default.
