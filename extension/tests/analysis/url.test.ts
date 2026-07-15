import { describe, expect, it } from "vitest";
import {
  getRegistrableDomain,
  hostnameMatchesDomain,
  inspectDomain,
  isIpAddress,
} from "../../src/analysis/url";

describe("domain analysis", () => {
  it("approximates common multi-label public suffixes", () => {
    expect(getRegistrableDomain("accounts.example.co.uk")).toBe("example.co.uk");
    expect(getRegistrableDomain("login.example.com")).toBe("example.com");
    expect(getRegistrableDomain("127.0.0.1")).toBe("127.0.0.1");
  });

  it("matches only a domain or its real subdomains", () => {
    expect(hostnameMatchesDomain("accounts.google.com", "google.com")).toBe(true);
    expect(hostnameMatchesDomain("google.com.attacker.test", "google.com")).toBe(false);
  });

  it("recognizes IPv4 and IPv6 addresses", () => {
    expect(isIpAddress("192.168.1.2")).toBe(true);
    expect(isIpAddress("2001:db8::1")).toBe(true);
    expect(isIpAddress("999.1.2.3")).toBe(false);
  });

  it("does not flag an official brand domain as a lookalike", () => {
    const result = inspectDomain("https://accounts.google.com/signin");
    expect(result.findings.some((finding) => finding.id.includes("lookalike"))).toBe(false);
  });

  it("detects a brand name placed in an attacker-controlled subdomain", () => {
    const result = inspectDomain("https://paypal.com.security-check.example/login");
    expect(result.findings).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ id: "domain.brand-in-subdomain:paypal", severity: "high" }),
      ]),
    );
  });

  it("detects common character substitutions", () => {
    const result = inspectDomain("https://paypa1.com/login");
    expect(result.findings).toEqual(
      expect.arrayContaining([expect.objectContaining({ id: "domain.lookalike:paypal", severity: "high" })]),
    );
  });

  it("finds a lookalike token even when urgency words are appended", () => {
    const result = inspectDomain("https://paypa1-secure-login.top/session");
    expect(result.findings).toEqual(
      expect.arrayContaining([expect.objectContaining({ id: "domain.lookalike:paypal", severity: "high" })]),
    );
  });
});
