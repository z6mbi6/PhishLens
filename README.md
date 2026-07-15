# PhishLens

PhishLens is a local-first Chrome/Firefox extension that explains *why* a page may be risky. It looks at the current address, login forms, hidden fields, redirect context, script patterns, and optional domain-registration facts, then turns those observations into a readable investigation report.

![PhishLens mark](extension/assets/logo-mark.svg)

## What is included

- On-demand WebExtension scanning with `activeTab`; there is no persistent access to every page.
- Full Public Suffix List domain parsing plus Unicode/IDN, mixed-script, confusable-character, misleading-subdomain, IP-host, and lookalike-brand checks.
- Login-form, cross-origin submission, sensitive-field, hidden-element, iframe, and script-pattern inspection.
- Sanitized redirect evidence with server status/method enrichment when browser permission permits; query strings, credentials, and fragments are dropped.
- Optional deep runtime observation for password reads, cross-origin requests/forms, dynamic scripts, forced downloads, clipboard reads, and popup loops. Values and request bodies are never retained.
- Plain-language risk summaries, evidence, recommended next steps, and reversible in-page highlighting.
- A printable investigation view, privacy-redacted JSON/evidence export, risk badge, right-click link inspection, and opt-in 50-report local history with comparisons.
- Opt-in IANA-bootstrap/RDAP domain-age lookup. It sends only the hostname and is disabled by default.
- Optional local threat intelligence: downloads the OpenPhish community feed, discards paths, hashes hostnames, and performs scan-time matching on-device.
- Visual similarity v2: hybrid screenshot plus content-free 8x8 layout fingerprints, multiple variants, adjustable/per-template calibration, and integrity/signed template packs. Pixels are never uploaded or retained.
- Firefox parsed certificate evidence, plus an optional SSRF-hardened localhost FastAPI TLS helper for Brave/Chromium.
- An optional FastAPI + SQLite service for passive URL analysis, explicit public TLS probes, and explicitly persisted reports.

## Quick start

Requires Node.js 20 or newer.

```powershell
npm install
npm run check
```

The unpacked extension is written to `extension/dist`.
Packaged Firefox development builds are written to `releases/`; the current artifact is `phishlens-0.2.0-firefox.xpi` (with an identical `.zip` copy).

### Chrome / Edge

1. Open `chrome://extensions` or `edge://extensions`.
2. Enable **Developer mode**.
3. Choose **Load unpacked** and select `extension/dist`.
4. Pin PhishLens, open a website, and select the toolbar button.

### Firefox

1. Open `about:debugging#/runtime/this-firefox`.
2. Choose **Load Temporary Add-on**.
3. Select `extension/dist/manifest.json`.

For a packaged build, open `about:addons`, use the gear menu, choose **Install Add-on From File**, and select the `.xpi` under `releases/`. Standard Firefox release builds normally require Mozilla signing for permanent installation; temporary unsigned builds are intended for development editions or the debugging page.

For active development, use `npm run dev` and reload the extension after a rebuild.

## How the privacy boundary works

Core analysis is synchronous and local. The content script is injected only after the user opens PhishLens on a tab. It does not collect cookies, field values, page HTML, script source, or screenshot pixels in its result.

The popup saves the most recent sanitized report locally so the dedicated report page can open it. Optional history stores at most 50 reports and is disabled by default. Query values, fragments, URL credentials, field values, raw HTML, script source, and screenshots are not stored.

The following separately controlled actions cross or expand that boundary:

- **Domain age** requests access to the IANA bootstrap and RDAP service, then sends only the hostname during a user-initiated scan.
- **Detailed TLS** requests Firefox web-request access so the browser can expose parsed certificate facts. Brave/Chromium can instead use the explicit localhost helper, which receives only the hostname and connects to public TCP port 443.
- **Threat intelligence** downloads a community feed on a 12-hour schedule. The provider sees the feed download, never the site being scanned; matches use only local hashes.
- **Deep scan** instruments the page's main JavaScript world after an explicit scan. It records a bounded list of event categories, origins, and fixed labels, not payloads or values; instrumentation lasts until navigation/reload.
- **Visual comparison** captures the visible tab only after the user selects the visual check. The image is fingerprinted in the extension page, discarded, and compared with fingerprints stored on the same device.

No score is a guarantee. Visual similarity becomes a high-risk finding only when there is both a strong template match and an unrelated current domain.

## Project structure

```text
extension/
  src/analysis/       Pure TypeScript heuristics and risk scoring
  src/vision/         Local fingerprinting and template matching
  src/network/        Redirect and Firefox certificate adapters
  src/threat-intel/   Local hashed-feed parsing, verification, and matching
  src/deep-scan/      Opt-in sanitized runtime monitor
  src/popup/          Main scan experience
  src/content.ts      On-demand DOM inspection and page highlights
  src/background.ts   Redirect context, opt-in RDAP, tab capture
  src/report/         Printable / JSON investigation report
  src/history/        Local scan history and comparison
  src/options/        Privacy controls and template enrollment
  scripts/build.mjs   Multi-entry WebExtension build
backend/
  app/                Optional FastAPI + SQLite service
  tests/              API and persistence tests
docs/
  visual-similarity.md
```

## Development

```powershell
npm run typecheck       # strict TypeScript
npm test                # analysis + visual matcher tests
npm run build           # production extension bundle
npm run test:e2e        # load the built extension in Brave with Playwright
```

The real-browser suite checks the popup width and the settings, history, and report screens in an isolated Brave profile. See [docs/browser-tests.md](docs/browser-tests.md) for executable overrides, headed mode, and the optional active-tab scan.

The build emits classic bundles so the same `background.js` can run as a Chrome MV3 service worker and a Firefox MV3 event page. The manifest declares both background forms as recommended for cross-browser MV3 extensions.

### Optional local API

The extension does not require the API. To run it for an investigation archive or another local client:

```powershell
cd backend
python -m venv .venv
.venv\Scripts\pip install -r requirements-dev.txt
.venv\Scripts\uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000/docs` for the generated API documentation. Analysis endpoints are passive and nothing is written to SQLite until a client explicitly posts a report. Only the separate `/api/v1/network/tls` endpoint makes an outbound connection, after explicit opt-in and public-target validation. See [backend/README.md](backend/README.md) for the endpoints and configuration.

## Current boundaries

- Firefox exposes parsed TLS metadata through `webRequest.getSecurityInfo`; Chromium-family browsers do not. Brave therefore shows transport status unless the user runs and enables the localhost helper.
- The Public Suffix List ships inside the JavaScript dependency and should be refreshed with dependency updates; no suffix list is downloaded while browsing.
- Static script checks and the opt-in runtime monitor do not de-obfuscate arbitrary malware. Main-world monitoring can also be detected or interfered with by the inspected page.
- Threat feeds and visual similarity can produce false positives or become stale. Visual thresholds should be calibrated per brand against labeled desktop/mobile and light/dark variants before production enforcement.

More detail on the last point is in [docs/visual-similarity.md](docs/visual-similarity.md).

## Contributing and security

- [CONTRIBUTING.md](CONTRIBUTING.md) — setup, norms, and pull-request expectations
- [SECURITY.md](SECURITY.md) — private vulnerability reporting
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) — community standards
- [LICENSE](LICENSE) — MIT
