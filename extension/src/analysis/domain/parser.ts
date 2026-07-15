import { parse as parsePublicSuffix } from "tldts";

const FALLBACK_MULTI_LABEL_SUFFIXES = new Set([
  "ac.uk",
  "co.in",
  "co.jp",
  "co.kr",
  "co.nz",
  "co.uk",
  "co.za",
  "com.au",
  "com.br",
  "com.cn",
  "com.hk",
  "com.mx",
  "com.sg",
  "com.tr",
  "gov.uk",
  "net.au",
  "org.au",
  "org.uk",
]);

export interface ParsedDomainParts {
  hostname: string;
  registrableDomain: string;
  domainLabel: string;
  publicSuffix: string;
  subdomain: string;
  isIp: boolean;
  isIcann: boolean;
  isPrivate: boolean;
  parser: "psl" | "fallback";
}

function ipv4(hostname: string): boolean {
  const parts = hostname.split(".");
  return (
    parts.length === 4 &&
    parts.every((part) => /^\d{1,3}$/.test(part) && Number(part) >= 0 && Number(part) <= 255)
  );
}

function ipv6(hostname: string): boolean {
  return hostname.includes(":") && /^[0-9a-f:.]+$/i.test(hostname);
}

export function normalizeDomainHostname(input: string): string {
  let hostname = input.trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  if (!hostname) return "";

  // URL performs standards-compliant IDNA conversion in every target browser.
  if (/[^\x00-\x7f]/.test(hostname)) {
    try {
      hostname = new URL(`http://${hostname}`).hostname.replace(/^\[|\]$/g, "").replace(/\.+$/, "");
    } catch {
      // Preserve the normalized input so the fallback can still inspect it.
    }
  }
  return hostname;
}

export function looksLikeIpAddress(input: string): boolean {
  const hostname = normalizeDomainHostname(input);
  return ipv4(hostname) || ipv6(hostname);
}

export function fallbackDomainParts(input: string): ParsedDomainParts {
  const hostname = normalizeDomainHostname(input);
  const isIp = looksLikeIpAddress(hostname);
  if (!hostname || isIp || hostname === "localhost") {
    return {
      hostname,
      registrableDomain: hostname,
      domainLabel: hostname,
      publicSuffix: "",
      subdomain: "",
      isIp,
      isIcann: false,
      isPrivate: false,
      parser: "fallback",
    };
  }

  const labels = hostname.split(".").filter(Boolean);
  const lastTwo = labels.slice(-2).join(".");
  const suffixLength = FALLBACK_MULTI_LABEL_SUFFIXES.has(lastTwo) ? 2 : 1;
  const registrableLabels = labels.slice(-Math.min(labels.length, suffixLength + 1));
  const registrableDomain = registrableLabels.join(".");
  return {
    hostname,
    registrableDomain,
    domainLabel: registrableLabels.at(0) ?? hostname,
    publicSuffix: labels.slice(-suffixLength).join("."),
    subdomain: labels.slice(0, -registrableLabels.length).join("."),
    isIp: false,
    isIcann: false,
    isPrivate: false,
    parser: "fallback",
  };
}

/** Parse with the complete ICANN + private Public Suffix List, then fail closed to a local approximation. */
export function parseDomainParts(input: string): ParsedDomainParts {
  const hostname = normalizeDomainHostname(input);
  if (!hostname) return fallbackDomainParts(hostname);

  try {
    const parsed = parsePublicSuffix(hostname, {
      allowIcannDomains: true,
      allowPrivateDomains: true,
      detectIp: true,
      extractHostname: false,
      validateHostname: true,
    });
    if (parsed.isIp) {
      return {
        hostname,
        registrableDomain: hostname,
        domainLabel: hostname,
        publicSuffix: "",
        subdomain: "",
        isIp: true,
        isIcann: false,
        isPrivate: false,
        parser: "psl",
      };
    }
    if (parsed.domain && parsed.domainWithoutSuffix !== null) {
      return {
        hostname: parsed.hostname ?? hostname,
        registrableDomain: parsed.domain,
        domainLabel: parsed.domainWithoutSuffix,
        publicSuffix: parsed.publicSuffix ?? "",
        subdomain: parsed.subdomain ?? "",
        isIp: false,
        isIcann: parsed.isIcann === true,
        isPrivate: parsed.isPrivate === true,
        parser: "psl",
      };
    }
  } catch {
    // Invalid or unexpectedly large input must never break a page analysis.
  }
  return fallbackDomainParts(hostname);
}

