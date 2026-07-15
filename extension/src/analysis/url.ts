import type { AnalysisFinding, KnownBrand } from "./types";
import { DEFAULT_KNOWN_BRANDS } from "./brands";
import {
  looksLikeIpAddress,
  normalizeDomainHostname,
  parseDomainParts,
} from "./domain/parser";
import {
  analyzeUnicodeHostname,
  confusableSkeleton,
  decodeIdnHostname,
  type UnicodeHostnameAnalysis,
} from "./domain/unicode";

const GENERIC_BRAND_WORDS = new Set(["account", "cloud", "login", "mail", "online", "secure"]);

export interface DomainInspection {
  url: URL | null;
  hostname: string;
  registrableDomain: string;
  findings: AnalysisFinding[];
}

interface BrandMatchEvidence {
  brand: string;
  brandToken: string;
  matchedText: string;
  registrableDomain: string;
  publicSuffix: string;
  domainParser: "psl" | "fallback";
  technique:
    | "ascii-confusable"
    | "brand-in-subdomain"
    | "brand-with-extra-words"
    | "edit-distance"
    | "exact-brand-untrusted-domain"
    | "separator-insertion"
    | "unicode-homograph";
  location: "registrable-domain" | "subdomain";
  editDistance?: number;
  similarity?: number;
  scripts?: string[];
}

export function parseHttpUrl(input: string): URL | null {
  try {
    const url = new URL(input);
    return url.protocol === "http:" || url.protocol === "https:" ? url : null;
  } catch {
    return null;
  }
}

export function normalizeHostname(hostname: string): string {
  return normalizeDomainHostname(hostname);
}

export function isIpAddress(hostname: string): boolean {
  return looksLikeIpAddress(hostname);
}

/** Return the eTLD+1 using the full ICANN and private Public Suffix List. */
export function getRegistrableDomain(hostname: string): string {
  return parseDomainParts(hostname).registrableDomain;
}

function domainInputHostname(domain: string): string {
  const value = domain.trim();
  try {
    return new URL(/^[a-z][a-z\d+.-]*:/i.test(value) ? value : `https://${value}`).hostname;
  } catch {
    return value.replace(/^https?:\/\//i, "").split("/")[0] ?? "";
  }
}

export function hostnameMatchesDomain(hostname: string, domain: string): boolean {
  const host = normalizeHostname(hostname);
  const trusted = normalizeHostname(domainInputHostname(domain));
  return Boolean(host && trusted && (host === trusted || host.endsWith(`.${trusted}`)));
}

export function editDistance(left: string, right: string): number {
  if (left === right) return 0;
  if (!left.length) return right.length;
  if (!right.length) return left.length;
  let previous = Array.from({ length: right.length + 1 }, (_, index) => index);
  for (let i = 1; i <= left.length; i += 1) {
    const current = [i];
    for (let j = 1; j <= right.length; j += 1) {
      current[j] = Math.min(
        (current[j - 1] ?? i) + 1,
        (previous[j] ?? j) + 1,
        (previous[j - 1] ?? j - 1) + (left.charAt(i - 1) === right.charAt(j - 1) ? 0 : 1),
      );
    }
    previous = current;
  }
  return previous[right.length] ?? right.length;
}

function plainIdentifier(value: string): string {
  return value
    .normalize("NFKD")
    .replace(/\p{M}/gu, "")
    .toLowerCase()
    .replace(/[^a-z0-9]/g, "");
}

function identifierTokens(value: string): string[] {
  return value
    .normalize("NFKC")
    .toLowerCase()
    .split(/[^\p{L}\p{N}]+/u)
    .map(confusableSkeleton)
    .filter(Boolean);
}

function rawIdentifierTokens(value: string): string[] {
  return value
    .normalize("NFKC")
    .toLowerCase()
    .split(/[^\p{L}\p{N}]+/u)
    .map(plainIdentifier)
    .filter(Boolean);
}

function brandLabels(brand: KnownBrand): string[] {
  const domainLabels = brand.domains.map((domain) => {
    const parts = parseDomainParts(domainInputHostname(domain));
    return confusableSkeleton(decodeIdnHostname(parts.domainLabel));
  });
  return [
    ...new Set(
      [brand.name, ...(brand.aliases ?? []), ...domainLabels]
        .map(confusableSkeleton)
        .filter((label) => label.length >= 4 && !GENERIC_BRAND_WORDS.has(label)),
    ),
  ];
}

function isTrustedBrandHost(hostname: string, brand: KnownBrand): boolean {
  return brand.domains.some((domain) => hostnameMatchesDomain(hostname, domain));
}

function finding(
  id: string,
  severity: AnalysisFinding["severity"],
  title: string,
  explanation: string,
  evidence: Record<string, unknown>,
  confidence = 0.85,
  scoreImpact?: number,
): AnalysisFinding {
  return {
    id,
    category: "domain",
    severity,
    title,
    explanation,
    whyItMatters: severity === "info"
      ? "Internationalized domains are legitimate; the character and brand checks below determine whether this one is concerning."
      : "Deceptive domains can make an imitation page appear connected to a familiar organization.",
    recommendation: "Verify the address independently before entering passwords or payment details.",
    confidence,
    ...(scoreImpact === undefined ? {} : { scoreImpact }),
    evidence,
  };
}

function unicodeFindings(analysis: UnicodeHostnameAnalysis): AnalysisFinding[] {
  if (!analysis.internationalized) return [];
  const findings: AnalysisFinding[] = [
    finding(
      "domain.internationalized",
      "info",
      "The domain contains internationalized characters",
      `The browser's encoded hostname represents ${analysis.unicodeHostname}. This is neutral context unless other checks find a deceptive character pattern.`,
      {
        asciiHostname: analysis.asciiHostname,
        unicodeHostname: analysis.unicodeHostname,
        scripts: [...new Set(analysis.labels.flatMap((label) => label.scripts))],
      },
      0.98,
      0,
    ),
  ];

  const suspiciousLabels = analysis.labels.filter((label) => label.suspiciousScriptMix);
  if (suspiciousLabels.length) {
    findings.push(
      finding(
        "domain.mixed-script",
        "high",
        "The domain mixes writing systems within the same label",
        `The decoded domain ${analysis.unicodeHostname} combines characters from different writing systems in a way that can disguise letter substitutions.`,
        {
          asciiHostname: analysis.asciiHostname,
          unicodeHostname: analysis.unicodeHostname,
          labels: suspiciousLabels.map((label) => ({
            asciiLabel: label.asciiLabel,
            unicodeLabel: label.unicodeLabel,
            scripts: label.scripts,
            skeleton: label.skeleton,
          })),
        },
        0.92,
      ),
    );
  }
  return findings;
}

function brandFinding(
  brand: KnownBrand,
  evidence: BrandMatchEvidence,
  severity: "high" | "critical" = "high",
  confidence = 0.9,
): AnalysisFinding {
  const id = evidence.technique === "unicode-homograph" || evidence.technique === "ascii-confusable" || evidence.technique === "edit-distance"
    ? `domain.lookalike:${plainIdentifier(brand.name)}`
    : evidence.location === "subdomain"
      ? `domain.brand-in-subdomain:${plainIdentifier(brand.name)}`
      : `domain.brand-with-extra-words:${plainIdentifier(brand.name)}`;
  const title = evidence.technique === "unicode-homograph"
    ? `The domain uses characters that imitate ${brand.name}`
    : evidence.location === "subdomain"
      ? `${brand.name} appears in an untrusted part of the address`
      : evidence.technique === "exact-brand-untrusted-domain"
        ? `The domain uses ${brand.name}'s name on an unrecognized suffix`
        : evidence.technique === "separator-insertion"
          ? `The domain reconstructs ${brand.name} with separators`
          : evidence.technique === "brand-with-extra-words"
            ? `The domain adds words or characters to ${brand.name}`
            : `The domain closely resembles ${brand.name}`;
  const explanation = evidence.location === "subdomain"
    ? `The address mentions ${brand.name}, but the actual registered domain is ${evidence.registrableDomain}.`
    : evidence.technique === "unicode-homograph"
      ? `${evidence.matchedText} has the same visual character skeleton as ${evidence.brandToken}, but it is not on a known ${brand.name} domain.`
      : `${evidence.registrableDomain} matches or closely resembles a known ${brand.name} name, but is not one of its recognized domains.`;
  return finding(id, severity, title, explanation, { ...evidence }, confidence);
}

function findBrandMatch(
  brand: KnownBrand,
  hostname: string,
  unicode: UnicodeHostnameAnalysis,
): AnalysisFinding | null {
  if (isTrustedBrandHost(hostname, brand)) return null;
  const parts = parseDomainParts(hostname);
  const unicodeDomainLabel = decodeIdnHostname(parts.domainLabel);
  const unicodeSubdomain = decodeIdnHostname(parts.subdomain);
  const registrableTokens = identifierTokens(unicodeDomainLabel);
  const rawRegistrableTokens = rawIdentifierTokens(unicodeDomainLabel);
  const subdomainTokens = identifierTokens(unicodeSubdomain);
  const registrableSkeleton = registrableTokens.join("");
  const subdomainSkeleton = subdomainTokens.join("");
  const rawIdentifier = plainIdentifier(unicodeDomainLabel);
  const labels = brandLabels(brand);

  for (const brandToken of labels) {
    const shared: Omit<BrandMatchEvidence, "technique" | "location" | "matchedText"> = {
      brand: brand.name,
      brandToken,
      registrableDomain: parts.registrableDomain,
      publicSuffix: parts.publicSuffix,
      domainParser: parts.parser,
    };

    if (unicode.internationalized && registrableSkeleton === brandToken && rawIdentifier !== brandToken) {
      const domainLabelAnalysis = unicode.labels.find((label) => label.asciiLabel === parts.domainLabel);
      return brandFinding(
        brand,
        {
          ...shared,
          matchedText: unicodeDomainLabel,
          technique: "unicode-homograph",
          location: "registrable-domain",
          scripts: domainLabelAnalysis?.scripts ?? [],
        },
        "critical",
        0.97,
      );
    }

    if (subdomainSkeleton.includes(brandToken)) {
      return brandFinding(
        brand,
        {
          ...shared,
          matchedText: unicodeSubdomain,
          technique: "brand-in-subdomain",
          location: "subdomain",
        },
        "high",
        0.96,
      );
    }

    const confusableTokenIndex = registrableTokens.findIndex(
      (token, index) => token === brandToken && rawRegistrableTokens[index] !== brandToken,
    );
    if (confusableTokenIndex >= 0) {
      return brandFinding(
        brand,
        {
          ...shared,
          matchedText: rawRegistrableTokens[confusableTokenIndex] ?? unicodeDomainLabel,
          technique: "ascii-confusable",
          location: "registrable-domain",
        },
        "high",
        0.95,
      );
    }

    if (registrableSkeleton === brandToken) {
      const technique: BrandMatchEvidence["technique"] = registrableTokens.length > 1
        ? "separator-insertion"
        : rawIdentifier === brandToken
          ? "exact-brand-untrusted-domain"
          : "ascii-confusable";
      return brandFinding(
        brand,
        {
          ...shared,
          matchedText: unicodeDomainLabel,
          technique,
          location: "registrable-domain",
        },
        "high",
        technique === "ascii-confusable" ? 0.95 : 0.93,
      );
    }

    if (
      registrableSkeleton.includes(brandToken) &&
      registrableSkeleton.length <= brandToken.length + 20
    ) {
      const technique: BrandMatchEvidence["technique"] = rawIdentifier.includes(brandToken)
        ? "brand-with-extra-words"
        : "ascii-confusable";
      return brandFinding(
        brand,
        {
          ...shared,
          matchedText: unicodeDomainLabel,
          technique,
          location: "registrable-domain",
        },
        "high",
        technique === "ascii-confusable" ? 0.95 : 0.92,
      );
    }

    const candidates = [...new Set([registrableSkeleton, ...registrableTokens])].filter(Boolean);
    let closest = candidates[0] ?? "";
    let distance = editDistance(closest, brandToken);
    for (const candidate of candidates.slice(1)) {
      const candidateDistance = editDistance(candidate, brandToken);
      if (candidateDistance < distance) {
        closest = candidate;
        distance = candidateDistance;
      }
    }
    const longest = Math.max(closest.length, brandToken.length);
    const similarity = longest ? 1 - distance / longest : 0;
    const allowedDistance = longest <= 5 ? 1 : longest <= 9 ? 2 : 3;
    if (distance > 0 && distance <= allowedDistance && similarity >= 0.72) {
      return brandFinding(
        brand,
        {
          ...shared,
          matchedText: closest,
          technique: "edit-distance",
          location: "registrable-domain",
          editDistance: distance,
          similarity: Number(similarity.toFixed(2)),
        },
        "high",
        0.87,
      );
    }
  }
  return null;
}

export function inspectDomain(
  input: string,
  brands: readonly KnownBrand[] = DEFAULT_KNOWN_BRANDS,
): DomainInspection {
  const url = parseHttpUrl(input);
  if (!url) {
    return {
      url: null,
      hostname: "",
      registrableDomain: "",
      findings: [
        finding(
          "domain.invalid-url",
          "high",
          "The page address is not a normal web URL",
          "PhishLens could not interpret this address as an HTTP or HTTPS page.",
          {},
          0.95,
        ),
      ],
    };
  }

  const hostname = normalizeHostname(url.hostname);
  const parts = parseDomainParts(hostname);
  const registrableDomain = parts.registrableDomain;
  const findings: AnalysisFinding[] = [];

  if (url.username || url.password) {
    findings.push(
      finding(
        "domain.embedded-credentials",
        "high",
        "The address hides a destination behind an @ sign",
        "Text before the @ sign can make a malicious destination look like a familiar site.",
        { hasUsername: Boolean(url.username), hasPassword: Boolean(url.password) },
        0.98,
      ),
    );
  }

  if (parts.isIp) {
    findings.push(
      finding(
        "domain.ip-address",
        "medium",
        "This site uses an IP address instead of a domain name",
        "Legitimate sign-in services normally use a recognizable domain that users can verify.",
        { hostname, domainParser: parts.parser },
        0.78,
      ),
    );
  }

  const unicode = analyzeUnicodeHostname(hostname);
  findings.push(...unicodeFindings(unicode));

  for (const brand of brands) {
    const match = findBrandMatch(brand, hostname, unicode);
    if (match) findings.push(match);
  }

  const hyphenCount = (parts.domainLabel.match(/-/g) ?? []).length;
  if (hyphenCount >= 3) {
    findings.push(
      finding(
        "domain.many-hyphens",
        "low",
        "The domain contains an unusual number of hyphens",
        "Multiple separators can make a disposable domain resemble a legitimate service name.",
        { registrableDomain, hyphenCount, publicSuffix: parts.publicSuffix, domainParser: parts.parser },
        0.62,
      ),
    );
  }

  if (hostname.split(".").length >= 6) {
    findings.push(
      finding(
        "domain.deep-subdomains",
        "low",
        "The address has many nested subdomains",
        "A long address can push the actual registered domain out of view.",
        {
          registrableDomain,
          labelCount: hostname.split(".").length,
          publicSuffix: parts.publicSuffix,
          domainParser: parts.parser,
        },
        0.68,
      ),
    );
  }

  return { url, hostname, registrableDomain, findings };
}
