# Local visual similarity

PhishLens can compare a suspicious login page with known brand pixels and DOM geometry without
sending the screenshot, fingerprint, URL, layout, or result to a server. The module in
`extension/src/vision` performs image decoding, fingerprinting, and template
matching in the browser process.

## Privacy boundary

The module accepts only local image values:

- `ImageData` or another RGBA `PixelBuffer`
- an `ImageBitmap`, `HTMLCanvasElement`, or `OffscreenCanvas`
- a raster `Blob`
- a `data:image/...` URL, such as the result of `captureVisibleTab`

String URLs with `http:`, `https:`, `blob:`, or extension schemes are rejected.
SVG input is also rejected because SVG can refer to remote resources. The module
contains no `fetch`, XHR, WebSocket, telemetry, or persistence calls. It returns
a compact JSON-safe value, and the caller controls whether that value is kept.

A fingerprint is browsing-derived data even though it cannot reconstruct a page
faithfully. Treat it as private: keep it in memory by default and never attach it
to analytics or an exported report unless the user explicitly opts in.

## Fingerprint format

Each fingerprint is roughly 80 bytes before JSON encoding and combines signals
that fail differently:

| Signal | Size | Purpose |
| --- | ---: | --- |
| Low-frequency DCT hash (pHash) | 64 bits | Overall layout and large shapes |
| Horizontal difference hash (dHash) | 64 bits | Edges, columns, and transitions |
| 4 x 4 RGB grid | 48 bytes | Coarse placement of brand colors |
| Width and height | 2 integers | Low-weight viewport proportion check |
| Content-free layout | 8 x 8 role grids | Form, field, action, image, heading, link, and frame geometry without text or attributes |

Images are sampled down in memory before the hashes are computed. Alpha is
composited over white. The format carries an algorithm name and version, so a
future fingerprint revision cannot be silently compared with an old template.

## Creating local templates

Enroll screenshots from a trusted source. Include representative desktop,
mobile, light, dark, localized, and current/previous login variants when those
layouts differ materially. Enrollment can run in a private internal extension
page or a small browser-only maintenance page:

```ts
import { fingerprintScreenshot, type BrandTemplate } from "../vision";

async function enroll(files: readonly File[]): Promise<BrandTemplate> {
  const fingerprints = await Promise.all(
    files.map((file) => fingerprintScreenshot(file)),
  );

  return {
    id: "example-brand-login-v3",
    brand: "Example Brand",
    revision: "2026-07",
    officialDomains: ["example.com", "examplebank.example"],
    variants: fingerprints.map((fingerprint, index) => ({
      id: `trusted-capture-${index + 1}`,
      fingerprint,
    })),
  };
}
```

Serialize the resulting template as JSON and bundle or import that JSON locally.
The reference screenshots do not need to ship in the extension. Review domain
entries carefully: each entry is a base domain, so all of its subdomains are
considered official. Do not use wildcard strings.

Template screenshots should contain only material the project is authorized to
use. Fingerprints avoid redistributing the original artwork, but template names,
collection procedures, and use still need normal legal and security review.

## Matching a captured tab

Run this only after a user action or a risk signal justifies capturing the tab.
The browser permission and API wrapper differ between Firefox and Chrome, but
both can supply a local data URL:

```ts
import { createPageFingerprint, fingerprintDomLayout, fingerprintScreenshot, matchPageTemplates } from "../vision";
import templates from "./brand-fingerprints.json";

const screenshotDataUrl = await browser.tabs.captureVisibleTab(undefined, {
  format: "jpeg",
  quality: 82,
});

const screenshot = await fingerprintScreenshot(screenshotDataUrl);
const layout = fingerprintDomLayout(document);
const pageFingerprint = createPageFingerprint(screenshot, layout);
const matches = matchPageTemplates(pageFingerprint, templates, {
  pageHostname: new URL(tab.url).hostname,
  minScore: 0.68,
  maxResults: 3,
});

const best = matches[0];
if (best?.likelyImpersonation) {
  // Add this evidence to the local explanation/risk model. Do not block solely
  // on visual similarity.
  explain(`${best.brand} layout detected on an unrelated domain`, {
    score: best.score,
    screenshot: best.screenshot.score,
    layout: best.layout?.score,
    matchedVariant: best.variantId,
  });
}
```

The hybrid default is 72% screenshot and 28% layout when both sides contain geometry; it falls back to screenshot-only comparison for older templates. The best variant is retained for each brand template, then template results are
ranked. An exact domain or subdomain match returns `domainRelationship:
"official"`; a deceptive suffix such as `example.com.attacker.test` returns
`"unrelated"`. `likelyImpersonation` is true only when both conditions hold:

1. the visual match is `strong`; and
2. the page hostname is known to be unrelated to that template's official
   domains.

If the page hostname or official-domain list is absent, the relationship is
`"unknown"` and the module does not assert likely impersonation.

## Scores and calibration

The default weighted score is:

```text
0.50 * perceptual + 0.20 * difference + 0.25 * color + 0.05 * aspectRatio
```

Defaults classify scores at `0.84` or above as strong and `0.72` or above as
possible; results below `0.68` are omitted. These are starting points, not
universal security boundaries. Calibrate them with a labeled local corpus that
contains:

- real pages and high-fidelity phishing copies;
- unrelated pages with similar centered-card layouts;
- several viewport sizes and zoom levels;
- cookie banners, password-manager overlays, and localization changes;
- dark mode and accessibility themes.

Track false positives per brand as well as aggregate precision/recall. A brand
with a generic login layout may need more template variants, higher thresholds,
or lower color weight. Weight overrides are normalized automatically:

```ts
matchBrandTemplates(fingerprint, templates, {
  weights: { color: 0.1, perceptual: 0.65 },
});
```

Each template can also carry its own strong/possible/minimum thresholds and screenshot, layout, or page-level weights. The settings UI exposes a global strong threshold; imported calibrated templates take precedence.

## Integrity and signed packs

Template-pack export uses canonical JSON plus SHA-256 integrity. Packs can additionally be signed with ECDSA P-256 and a key identifier. A signed pack is accepted only when its public verification key was deliberately trusted first; the signature is never ignored or treated as self-authenticating. The settings page accepts a key document shaped as `{ "keyId": "release-2026", "jwk": { ...public P-256 JWK... } }` and keeps it in extension-local storage.

## Operational guidance

- Keep raw screenshot lifetime short. Release references after fingerprinting.
- Prefer `ImageData` when a content/offscreen pipeline already has pixels; it
  avoids an extra image decode.
- In a Manifest V3 worker, `createImageBitmap` plus `OffscreenCanvas` provides
  the decode path. A DOM canvas fallback is used in extension pages/content
  scripts.
- Template matching is linear in the number of variants, while each comparison
  is over a few dozen bytes. Fingerprinting does the heavier work once per page.
- Validate imported template JSON with `isVisualFingerprint` or let the matcher
  reject malformed variants before relying on it.

## Limitations

Visual similarity is evidence, not proof. A legitimate federated login, reseller,
embedded identity flow, or newly redesigned brand page can look unexpected. A
phisher can also alter colors and layout, place content below the captured fold,
or use a blank interstitial before navigation. Combine the result with domain
age, hostname lookalikes, certificate details, redirect history, form targets,
script behavior, and user-visible explanations. Never use a visual match as the
sole reason to submit credentials, block navigation, or label an organization as
malicious.
