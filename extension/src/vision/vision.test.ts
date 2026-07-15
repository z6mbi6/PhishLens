import { describe, expect, it } from "vitest";

import {
  compareFingerprints,
  fingerprintPixels,
  fingerprintScreenshot,
  hostnameMatchesOfficialDomain,
  isVisualFingerprint,
  matchBrandTemplates,
  type BrandTemplate,
  type PixelBuffer,
} from "./index";

describe("visual fingerprints", () => {
  it("is deterministic, compact, and valid", () => {
    const pixels = makeSplitPattern(32, 24);
    const first = fingerprintPixels(pixels);
    const second = fingerprintPixels(pixels);

    expect(first).toEqual(second);
    expect(first.perceptualHash).toMatch(/^[0-9a-f]{16}$/);
    expect(first.differenceHash).toMatch(/^[0-9a-f]{16}$/);
    expect(first.colorGrid).toMatch(/^[0-9a-f]{96}$/);
    expect(isVisualFingerprint(first)).toBe(true);
  });

  it("scores identical pages above visibly different layouts", () => {
    const original = fingerprintPixels(makeSplitPattern(40, 30));
    const altered = fingerprintPixels(makeSplitPattern(40, 30, true));

    expect(compareFingerprints(original, original).score).toBe(1);
    expect(compareFingerprints(original, altered).score).toBeLessThan(0.9);
  });

  it("rejects remote string URLs before any image load", async () => {
    await expect(
      fingerprintScreenshot("https://attacker.test/reference.png"),
    ).rejects.toThrow(/data:image/i);
  });
});

describe("brand template matching", () => {
  const fingerprint = fingerprintPixels(makeSplitPattern(32, 24));
  const template: BrandTemplate = {
    id: "example-login",
    brand: "Example",
    officialDomains: ["example.com"],
    variants: [{ id: "desktop", fingerprint }],
  };

  it("distinguishes official subdomains from deceptive suffixes", () => {
    expect(
      hostnameMatchesOfficialDomain("login.example.com", ["example.com"]),
    ).toBe(true);
    expect(
      hostnameMatchesOfficialDomain("example.com.attacker.test", [
        "example.com",
      ]),
    ).toBe(false);
  });

  it("flags a strong match only on a known unrelated hostname", () => {
    const official = matchBrandTemplates(fingerprint, [template], {
      pageHostname: "login.example.com",
    });
    const unrelated = matchBrandTemplates(fingerprint, [template], {
      pageHostname: "example-login.attacker.test",
    });

    expect(official[0]).toMatchObject({
      confidence: "strong",
      domainRelationship: "official",
      likelyImpersonation: false,
    });
    expect(unrelated[0]).toMatchObject({
      confidence: "strong",
      domainRelationship: "unrelated",
      likelyImpersonation: true,
      variantId: "desktop",
    });
  });
});

function makeSplitPattern(
  width: number,
  height: number,
  invert = false,
): PixelBuffer {
  const data = new Uint8ClampedArray(width * height * 4);
  for (let y = 0; y < height; y += 1) {
    for (let x = 0; x < width; x += 1) {
      const offset = (y * width + x) * 4;
      const leftHalf = x < width / 2;
      const useBlue = invert ? !leftHalf : leftHalf;
      data[offset] = useBlue ? 20 : 245;
      data[offset + 1] = useBlue ? 80 : 210;
      data[offset + 2] = useBlue ? 220 : 40;
      data[offset + 3] = 255;
    }
  }
  return { width, height, data };
}
