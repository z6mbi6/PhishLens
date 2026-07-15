import { describe, expect, it } from "vitest";
import { fallbackDomainParts, parseDomainParts } from "../../src/analysis/domain/parser";
import {
  analyzeUnicodeHostname,
  confusableSkeleton,
  decodeIdnHostname,
  decodePunycodeLabel,
} from "../../src/analysis/domain/unicode";
import { getRegistrableDomain, inspectDomain } from "../../src/analysis/url";

describe("Public Suffix List parsing", () => {
  it("handles PSL rules beyond the built-in fallback list", () => {
    expect(getRegistrableDomain("a.b.example.k12.ak.us")).toBe("example.k12.ak.us");
    expect(parseDomainParts("a.b.example.k12.ak.us")).toMatchObject({
      domainLabel: "example",
      publicSuffix: "k12.ak.us",
      subdomain: "a.b",
      parser: "psl",
    });
  });

  it("uses private suffix rules so tenants are treated as separate sites", () => {
    expect(getRegistrableDomain("login.tenant.github.io")).toBe("tenant.github.io");
    expect(getRegistrableDomain("account.blogspot.com")).toBe("account.blogspot.com");
    expect(parseDomainParts("login.tenant.github.io")).toMatchObject({
      isPrivate: true,
      publicSuffix: "github.io",
      subdomain: "login",
    });
  });

  it("keeps a deterministic fallback for invalid, local, and unsupported inputs", () => {
    expect(fallbackDomainParts("accounts.example.co.uk")).toMatchObject({
      registrableDomain: "example.co.uk",
      parser: "fallback",
    });
    expect(parseDomainParts("localhost")).toMatchObject({ registrableDomain: "localhost", parser: "fallback" });
    expect(getRegistrableDomain("127.0.0.1")).toBe("127.0.0.1");
  });
});

describe("internationalized domain analysis", () => {
  it("decodes RFC 3492 labels without a network service", () => {
    expect(decodePunycodeLabel("xn--l-7sba6dbr")).toBe("раураl");
    expect(decodeIdnHostname("xn--e1afmkfd.xn--p1ai")).toBe("пример.рф");
  });

  it("detects mixed Latin and Cyrillic letters in one label", () => {
    const hostname = new URL("https://examрle.com").hostname;
    const analysis = analyzeUnicodeHostname(hostname);
    expect(analysis.mixedScript).toBe(true);
    expect(analysis.labels[0]).toMatchObject({ scripts: ["Latin", "Cyrillic"], suspiciousScriptMix: true });

    const finding = inspectDomain(`https://${hostname}`).findings.find((item) => item.id === "domain.mixed-script");
    expect(finding).toMatchObject({ severity: "high" });
    expect(finding?.evidence).toMatchObject({ unicodeHostname: "examрle.com" });
  });

  it("does not treat a single-script IDN as suspicious by itself", () => {
    const result = inspectDomain("https://пример.рф");
    expect(result.findings).toEqual(
      expect.arrayContaining([expect.objectContaining({ id: "domain.internationalized", severity: "info" })]),
    );
    expect(result.findings.some((item) => item.id === "domain.mixed-script")).toBe(false);
  });

  it("allows the normal Han and Kana combination used by Japanese names", () => {
    const hostname = new URL("https://日本語ドメイン.jp").hostname;
    expect(analyzeUnicodeHostname(hostname).mixedScript).toBe(false);
  });

  it("creates a common skeleton for Unicode brand homographs", () => {
    expect(confusableSkeleton("раураl")).toBe("paypal");
    expect(confusableSkeleton("аррӏе")).toBe("apple");

    for (const address of ["https://раураl.com", "https://аррӏе.com"]) {
      const finding = inspectDomain(address).findings.find((item) => item.id.startsWith("domain.lookalike:"));
      expect(finding).toMatchObject({ severity: "critical" });
      expect(finding?.evidence).toMatchObject({ technique: "unicode-homograph", domainParser: "psl" });
    }
  });
});

describe("brand token placement", () => {
  it("detects a brand reconstructed with separators", () => {
    const finding = inspectDomain("https://pay-pal.example/login").findings.find(
      (item) => item.id === "domain.brand-with-extra-words:paypal",
    );
    expect(finding?.evidence).toMatchObject({
      brand: "PayPal",
      brandToken: "paypal",
      matchedText: "pay-pal",
      technique: "separator-insertion",
      location: "registrable-domain",
    });
  });

  it("detects brand tokens spanning several subdomain labels", () => {
    const finding = inspectDomain("https://secure.pay-pal.account.evil.com/login").findings.find(
      (item) => item.id === "domain.brand-in-subdomain:paypal",
    );
    expect(finding?.evidence).toMatchObject({
      registrableDomain: "evil.com",
      technique: "brand-in-subdomain",
      location: "subdomain",
    });
  });

  it("detects an exact brand name on an unrecognized suffix", () => {
    const finding = inspectDomain("https://paypal.support/login").findings.find(
      (item) => item.id === "domain.brand-with-extra-words:paypal",
    );
    expect(finding?.evidence).toMatchObject({
      publicSuffix: "support",
      technique: "exact-brand-untrusted-domain",
    });
  });

  it("recognizes official authentication domains before matching tokens", () => {
    const result = inspectDomain("https://login.microsoftonline.com/common/oauth2");
    expect(result.findings.some((item) => item.evidence?.brand === "Microsoft")).toBe(false);
  });
});

