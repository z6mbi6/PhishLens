# Privacy and threat model

## Protected data

PhishLens treats browsing URLs, screenshots, page structure, form values, cookies, and report history as private. The extension is designed to produce useful evidence without copying those data to an analysis server.

## Trust boundaries

| Component | Receives | Persists | Network access |
| --- | --- | --- | --- |
| Content script | Current DOM and script element metadata | Nothing | None |
| Popup | Sanitized findings and a redacted URL | Most recent report; up to 50 when history is enabled | None during core scan |
| Background | Sanitized top-level navigation hops and optional event categories | In-memory redirect/certificate window; hashed threat pack | IANA/RDAP, feed download, or localhost helper only after separate opt-ins |
| Deep monitor | Event categories, fixed labels, and HTTP(S) origins | Bounded in-memory list until navigation | Does not initiate network requests |
| Visual matcher | One visible-tab capture, content-free geometry, and local templates | Template fingerprints only | None |
| Optional API | Submitted URL/signals; bare hostname for explicit TLS route | Only explicit report POSTs | Passive except the explicit public-port-443 TLS endpoint |

The content analysis intentionally excludes input values, cookies, page HTML, response bodies, inline script source, and request bodies from serializable findings.

## Main abuse cases

- **A compromised extension update:** limiting page access to `activeTab` reduces continuous exposure. A malicious update could still read a page after the user invokes it, so signed releases and dependency review remain essential.
- **Sensitive values in URLs:** query values, fragments, and embedded credentials are removed before local report persistence or export.
- **Fingerprint leakage:** a fingerprint is not a screenshot, but it is still browsing-derived data. It remains in extension-local storage and is not included in a report unless it contributes a named match result.
- **False confidence:** minimal risk means no strong signal was found in the available checks. The interface and report explicitly avoid calling a page “safe.”
- **Visual false positives:** appearance alone never creates an impersonation finding; the domain must also be unrelated to the enrolled brand, and the match must exceed the strong threshold.
- **Target-side effects:** neither the extension analysis engine nor the optional API navigates to a submitted URL. The extension analyzes the page the user already opened.
- **Main-world interference:** the opt-in runtime monitor wraps selected browser APIs and can be detected or modified by the inspected page. It records no field values, clipboard contents, request bodies, or response bodies and ends on navigation/reload.
- **Feed privacy:** enabling community intelligence reveals a periodic feed download to the provider, but scan hostnames are hashed and matched locally. Feed licenses and retention rules still apply.
- **Local-helper SSRF:** the TLS helper accepts only port 443, rejects local/special-use names and the entire DNS answer if any address is non-public, then connects to the validated IP while retaining the hostname for SNI/verification.

## Production hardening checklist

- Pin and audit JavaScript/Python dependencies and generate release SBOMs.
- Keep the bundled Public Suffix List dependency current and review suffix changes during releases.
- Calibrate rules and visual thresholds on labeled benign/phishing corpora.
- Distribute trusted signing keys out-of-band for signed template packs and document provenance/key rotation.
- Expand Chromium-family real-browser coverage beyond the current isolated Brave/Playwright smoke tests.
- Define organizational retention policy before enabling history by default or adding synchronization; history is currently local, opt-in, capped, and clearable.
