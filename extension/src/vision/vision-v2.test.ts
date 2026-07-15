import { webcrypto } from "node:crypto";

import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

import {
  compareLayoutFingerprints,
  comparePageFingerprints,
  createPageFingerprint,
  exportTemplatePack,
  fingerprintDomLayout,
  fingerprintLayoutSamples,
  fingerprintPixels,
  importTemplatePack,
  isLayoutFingerprint,
  matchPageTemplates,
  type BrandTemplate,
  type LayoutElementSample,
  type TemplatePackPayload,
} from "./index";

beforeAll(() => {
  vi.stubGlobal("crypto", webcrypto as unknown as Crypto);
});

afterAll(() => {
  vi.unstubAllGlobals();
});

describe("DOM/layout fingerprints", () => {
  it("creates compact, deterministic geometry without content", () => {
    const first = fingerprintLayoutSamples(loginLayout(), {
      width: 1000,
      height: 800,
    });
    const second = fingerprintLayoutSamples(loginLayout(), {
      width: 1000,
      height: 800,
    });

    expect(first).toEqual(second);
    expect(isLayoutFingerprint(first)).toBe(true);
    expect(first.occupancyGrid).toMatch(/^[0-9a-f]{16}$/);
    expect(first.roleCounts).toMatchObject({
      form: 1,
      field: 2,
      action: 1,
      image: 1,
    });
    expect(JSON.stringify(first)).not.toMatch(/email|password|example/i);
  });

  it("scores the same geometry above a shifted layout", () => {
    const original = fingerprintLayoutSamples(loginLayout(), {
      width: 1000,
      height: 800,
    });
    const shifted = fingerprintLayoutSamples(
      loginLayout().map((sample) => ({ ...sample, x: sample.x + 400 })),
      { width: 1000, height: 800 },
    );

    expect(compareLayoutFingerprints(original, original).score).toBe(1);
    expect(compareLayoutFingerprints(original, shifted).score).toBeLessThan(
      0.8,
    );
  });

  it("collects visible semantic rectangles from a live DOM", () => {
    document.body.innerHTML = `
      <form><input type="email"><button>Continue</button></form>
      <input type="hidden">
    `;
    const rectangles = new Map<Element, DOMRect>([
      [document.querySelector("form")!, domRect(200, 100, 500, 500)],
      [document.querySelector("input[type=email]")!, domRect(260, 250, 380, 50)],
      [document.querySelector("button")!, domRect(260, 330, 380, 50)],
    ]);
    for (const [element, rectangle] of rectangles) {
      element.getBoundingClientRect = () => rectangle;
    }

    const result = fingerprintDomLayout(document, {
      viewport: { width: 1000, height: 800 },
    });
    expect(result.roleCounts).toMatchObject({ form: 1, field: 1, action: 1 });
    expect(result.elementCount).toBe(3);
  });
});

describe("hybrid page matching", () => {
  const screenshot = fingerprintPixels(pixelPattern(false));
  const differentScreenshot = fingerprintPixels(pixelPattern(true));
  const layout = fingerprintLayoutSamples(loginLayout(), {
    width: 1000,
    height: 800,
  });
  const shiftedLayout = fingerprintLayoutSamples(
    loginLayout().map((sample) => ({ ...sample, x: sample.x + 400 })),
    { width: 1000, height: 800 },
  );

  it("combines screenshot and layout scores", () => {
    const candidate = createPageFingerprint(screenshot, layout);
    const identical = comparePageFingerprints(candidate, candidate);
    const shifted = comparePageFingerprints(
      candidate,
      createPageFingerprint(screenshot, shiftedLayout),
    );

    expect(identical.score).toBe(1);
    expect(identical.layout?.score).toBe(1);
    expect(shifted.score).toBeLessThan(identical.score);
    expect(shifted.screenshot.score).toBe(1);
  });

  it("selects the best matching variant and applies template calibration", () => {
    const template: BrandTemplate = {
      id: "brand-login",
      brand: "Brand",
      officialDomains: ["brand.example"],
      calibration: {
        pageWeights: { screenshot: 0, layout: 1 },
        minScore: 0.95,
        possibleThreshold: 0.98,
        strongThreshold: 0.99,
      },
      variants: [
        {
          id: "wrong-layout",
          fingerprint: screenshot,
          layoutFingerprint: shiftedLayout,
        },
        {
          id: "right-layout-different-colors",
          fingerprint: differentScreenshot,
          layoutFingerprint: layout,
        },
      ],
    };

    const matches = matchPageTemplates(
      createPageFingerprint(screenshot, layout),
      [template],
      { pageHostname: "brand-copy.attacker.test" },
    );
    expect(matches[0]).toMatchObject({
      variantId: "right-layout-different-colors",
      score: 1,
      confidence: "strong",
      likelyImpersonation: true,
      thresholds: { minScore: 0.95, possible: 0.98, strong: 0.99 },
    });
  });

  it("falls back to the screenshot score for v1 variants", () => {
    const candidate = createPageFingerprint(screenshot, layout);
    const reference = createPageFingerprint(screenshot);
    const result = comparePageFingerprints(candidate, reference);
    expect(result.score).toBe(1);
    expect(result.layout).toBeUndefined();
  });
});

describe("template pack integrity and signatures", () => {
  const payload = templatePackFixture();

  it("round-trips a canonical integrity-checked unsigned pack", async () => {
    const first = await exportTemplatePack(payload);
    const second = await exportTemplatePack(payload);
    const imported = await importTemplatePack(first);

    expect(first).toBe(second);
    expect(imported).toMatchObject({
      payload,
      integrityVerified: true,
      signatureVerified: false,
    });
  });

  it("rejects payload tampering and can require a signature", async () => {
    const serialized = await exportTemplatePack(payload);
    const tampered = JSON.parse(serialized) as {
      payload: { templates: Array<{ brand: string }> };
    };
    tampered.payload.templates[0]!.brand = "Tampered";

    await expect(importTemplatePack(JSON.stringify(tampered))).rejects.toThrow(
      /integrity/i,
    );
    await expect(
      importTemplatePack(serialized, { requireSignature: true }),
    ).rejects.toThrow(/signed/i);
  });

  it("signs and verifies with an explicitly trusted ECDSA P-256 key", async () => {
    const pair = (await webcrypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["sign", "verify"],
    )) as CryptoKeyPair;
    const serialized = await exportTemplatePack(payload, {
      signingKey: pair.privateKey,
      keyId: "release-2026",
    });
    const imported = await importTemplatePack(serialized, {
      requireSignature: true,
      verificationKeys: { "release-2026": pair.publicKey },
    });

    expect(imported.signatureVerified).toBe(true);
    expect(imported.signerKeyId).toBe("release-2026");
    await expect(importTemplatePack(serialized)).rejects.toThrow(
      /verification key/i,
    );
  });
});

function loginLayout(): LayoutElementSample[] {
  return [
    { role: "form", x: 280, y: 100, width: 440, height: 560 },
    { role: "image", x: 430, y: 140, width: 140, height: 70 },
    { role: "heading", x: 360, y: 230, width: 280, height: 50 },
    { role: "field", x: 340, y: 320, width: 320, height: 55 },
    { role: "field", x: 340, y: 400, width: 320, height: 55 },
    { role: "action", x: 340, y: 490, width: 320, height: 55 },
    { role: "link", x: 430, y: 570, width: 140, height: 25 },
  ];
}

function pixelPattern(invert: boolean) {
  const width = 32;
  const height = 24;
  const data = new Uint8ClampedArray(width * height * 4);
  for (let y = 0; y < height; y += 1) {
    for (let x = 0; x < width; x += 1) {
      const offset = (y * width + x) * 4;
      const firstHalf = x < width / 2;
      const blue = invert ? !firstHalf : firstHalf;
      data[offset] = blue ? 20 : 240;
      data[offset + 1] = blue ? 70 : 210;
      data[offset + 2] = blue ? 220 : 30;
      data[offset + 3] = 255;
    }
  }
  return { width, height, data };
}

function templatePackFixture(): TemplatePackPayload {
  const fingerprint = fingerprintPixels(pixelPattern(false));
  const layoutFingerprint = fingerprintLayoutSamples(loginLayout(), {
    width: 1000,
    height: 800,
  });
  return {
    id: "official-brand-pack",
    revision: "2026.07",
    createdAt: "2026-07-13T00:00:00Z",
    templates: [
      {
        id: "brand-login",
        brand: "Brand",
        revision: "3",
        officialDomains: ["brand.example"],
        calibration: {
          minScore: 0.7,
          pageWeights: { screenshot: 0.75, layout: 0.25 },
        },
        variants: [
          {
            id: "desktop",
            fingerprint,
            layoutFingerprint,
          },
        ],
      },
    ],
  };
}

function domRect(x: number, y: number, width: number, height: number): DOMRect {
  return {
    x,
    y,
    width,
    height,
    top: y,
    right: x + width,
    bottom: y + height,
    left: x,
    toJSON: () => ({}),
  };
}
