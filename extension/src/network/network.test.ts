import { describe, expect, it, vi } from "vitest";

import {
  RedirectObserver,
  firefoxSecurityApi,
  readFirefoxCertificate,
  sanitizeObservedUrl,
  securityInfoToCertificateMetadata
} from "./index";

describe("redirect observations", () => {
  it("drops URL secrets and preserves bounded redirect facts", () => {
    const observer = new RedirectObserver({ now: () => 100, maxHops: 4 });
    observer.begin(7, "https://user:secret@start.example/path?token=private#fragment");
    observer.recordServerRedirect({
      tabId: 7,
      frameId: 0,
      url: "https://start.example/path?token=private",
      redirectUrl: "https://login.example/final?session=secret",
      statusCode: 302,
      method: "GET"
    });
    const metadata = observer.metadata(7, "https://fallback.example/");
    expect(JSON.stringify(metadata)).not.toContain("private");
    expect(JSON.stringify(metadata)).not.toContain("secret");
    expect(metadata.hops.at(-1)?.url).toBe("https://login.example/final");
    expect(metadata.hops[0]?.statusCode).toBe(302);
  });

  it("rejects non-web observations", () => {
    expect(sanitizeObservedUrl("file:///tmp/private")).toBeUndefined();
  });
});

describe("Firefox certificate adapter", () => {
  it("maps parsed metadata without requesting raw certificate bytes", async () => {
    const getSecurityInfo = vi.fn().mockResolvedValue({
      state: "secure",
      isDomainMismatch: false,
      isUntrusted: false,
      protocolVersion: "TLSv1.3",
      certificates: [{
        issuer: "CN=Example CA",
        subject: "CN=example.com",
        validity: { start: 1_700_000_000_000, end: 1_800_000_000_000 },
        fingerprint: { sha256: "AA:BB" },
        rawDER: [1, 2, 3]
      }]
    });
    const api = { getSecurityInfo };

    const metadata = await readFirefoxCertificate(api, "request-1");

    expect(getSecurityInfo).toHaveBeenCalledWith("request-1", { certificateChain: false, rawDER: false });
    expect(metadata?.protocol).toBe("TLSv1.3");
    expect(metadata).not.toHaveProperty("rawDER");
  });

  it("feature-detects Firefox and maps trust failures", () => {
    expect(firefoxSecurityApi({ webRequest: {} })).toBeUndefined();
    const metadata = securityInfoToCertificateMetadata({
      state: "weak",
      isUntrusted: true,
      isDomainMismatch: true,
      certificates: [{ issuer: "CN=Self", subject: "CN=Self" }]
    });
    expect(metadata).toMatchObject({ valid: false, hostnameMatches: false, isSelfSigned: true });
  });
});
