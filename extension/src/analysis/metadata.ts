import type {
  AnalysisFinding,
  CertificateMetadata,
  DomainAgeMetadata,
  NetworkMetadata,
  RedirectMetadata,
} from "./types";
import { getRegistrableDomain, parseHttpUrl } from "./url";

const DAY_MS = 86_400_000;

function validDate(value?: string): Date | null {
  if (!value) return null;
  const date = new Date(value);
  return Number.isFinite(date.getTime()) ? date : null;
}

function metadataFinding(
  id: string,
  category: AnalysisFinding["category"],
  severity: AnalysisFinding["severity"],
  title: string,
  explanation: string,
  whyItMatters: string,
  evidence: Record<string, unknown>,
  confidence: number,
): AnalysisFinding {
  return {
    id,
    category,
    severity,
    title,
    explanation,
    whyItMatters,
    recommendation: "Verify the site through an independent, trusted route before sharing sensitive information.",
    confidence,
    evidence,
  };
}

export function calculateDomainAgeDays(metadata: DomainAgeMetadata, now: Date = new Date()): number | null {
  if (typeof metadata.ageDays === "number" && Number.isFinite(metadata.ageDays) && metadata.ageDays >= 0) {
    return Math.floor(metadata.ageDays);
  }
  const created = validDate(metadata.createdAt);
  if (!created) return null;
  const difference = now.getTime() - created.getTime();
  return difference >= 0 ? Math.floor(difference / DAY_MS) : null;
}

export function evaluateDomainAge(metadata: DomainAgeMetadata, now: Date = new Date()): AnalysisFinding[] {
  const ageDays = calculateDomainAgeDays(metadata, now);
  if (ageDays === null) return [];
  if (ageDays < 7) {
    return [
      metadataFinding(
        "domain.very-new",
        "domain",
        "high",
        "This domain appears to be less than a week old",
        `Available registration data puts the domain age at about ${ageDays} ${ageDays === 1 ? "day" : "days"}.`,
        "Phishing campaigns often use newly registered domains before reputation systems can identify them.",
        { ageDays, source: metadata.source ?? "unspecified" },
        0.92,
      ),
    ];
  }
  if (ageDays < 30) {
    return [
      metadataFinding(
        "domain.new",
        "domain",
        "medium",
        "This domain appears to be less than a month old",
        `Available registration data puts the domain age at about ${ageDays} days.`,
        "A recent registration deserves extra scrutiny when the page asks for credentials or payment details.",
        { ageDays, source: metadata.source ?? "unspecified" },
        0.86,
      ),
    ];
  }
  if (ageDays < 180) {
    return [
      metadataFinding(
        "domain.recent",
        "domain",
        "low",
        "This domain was registered recently",
        `Available registration data puts the domain age at about ${ageDays} days.`,
        "A young domain is not automatically unsafe, but it has a shorter history to evaluate.",
        { ageDays, source: metadata.source ?? "unspecified" },
        0.76,
      ),
    ];
  }
  return [];
}

function hopUrl(value: string): URL | null {
  return parseHttpUrl(value);
}

export function evaluateRedirects(metadata: RedirectMetadata): AnalysisFinding[] {
  const findings: AnalysisFinding[] = [];
  const values = [metadata.initialUrl, ...metadata.hops.map((hop) => hop.url), metadata.finalUrl];
  const parsed = values.map(hopUrl).filter((url): url is URL => Boolean(url));
  const uniqueUrls = new Set(parsed.map((url) => url.href));
  const domains = parsed.map((url) => getRegistrableDomain(url.hostname)).filter(Boolean);
  const uniqueDomains = [...new Set(domains)];
  const redirectCount = Math.max(metadata.hops.length - 1, 0);

  if (redirectCount >= 5 || parsed.length >= 7) {
    findings.push(
      metadataFinding(
        "redirect.long-chain",
        "redirect",
        "medium",
        "The page passed through a long redirect chain",
        `The available history contains ${metadata.hops.length} redirect hops.`,
        "Long chains can obscure the true destination and make link reputation harder to follow.",
        { hopCount: metadata.hops.length, domainCount: uniqueDomains.length },
        0.84,
      ),
    );
  }

  if (uniqueDomains.length >= 3) {
    findings.push(
      metadataFinding(
        "redirect.multiple-domains",
        "redirect",
        "medium",
        "Redirects crossed several registered domains",
        `The navigation crossed ${uniqueDomains.length} registered domains before reaching the final page.`,
        "Moving through unrelated domains can conceal who initiated or controls the final page.",
        { domainCount: uniqueDomains.length, domains: uniqueDomains.slice(0, 8) },
        0.82,
      ),
    );
  } else if (uniqueDomains.length === 2) {
    findings.push(
      metadataFinding(
        "redirect.cross-domain",
        "redirect",
        "low",
        "A redirect crossed to another registered domain",
        `The navigation moved from ${uniqueDomains[0]} to ${uniqueDomains[1]}.`,
        "Cross-domain redirects are common for sign-in and link services, but the final domain should be checked.",
        { domains: uniqueDomains },
        0.68,
      ),
    );
  }

  const downgrade = parsed.some(
    (url, index) => index > 0 && parsed[index - 1]?.protocol === "https:" && url.protocol === "http:",
  );
  if (downgrade) {
    findings.push(
      metadataFinding(
        "redirect.https-downgrade",
        "redirect",
        "high",
        "A redirect left HTTPS for an unprotected connection",
        "At least one navigation step moved from HTTPS to HTTP.",
        "Information sent after the downgrade can be observed or modified on the network.",
        { protocolDowngrade: true },
        0.97,
      ),
    );
  }

  if (uniqueUrls.size < parsed.length && parsed.length >= 3) {
    findings.push(
      metadataFinding(
        "redirect.loop",
        "redirect",
        "high",
        "The redirect history revisits the same address",
        "The available navigation chain contains a repeated URL.",
        "Redirect loops can trap users, hide intermediate pages, or indicate a broken security flow.",
        { parsedHopCount: parsed.length, uniqueHopCount: uniqueUrls.size },
        0.78,
      ),
    );
  }

  const scriptRedirectCount = metadata.hops.filter(
    (hop) => hop.source === "javascript" || hop.source === "meta-refresh",
  ).length;
  if (scriptRedirectCount >= 2) {
    findings.push(
      metadataFinding(
        "redirect.client-side-chain",
        "redirect",
        "medium",
        "Several redirects were initiated inside page content",
        `${scriptRedirectCount} redirects came from JavaScript or meta-refresh instructions.`,
        "Client-side redirects can be changed dynamically to evade automated link checks.",
        { clientSideRedirectCount: scriptRedirectCount },
        0.75,
      ),
    );
  }

  return findings;
}

export function evaluateCertificate(
  pageUrl: string,
  metadata: CertificateMetadata,
  now: Date = new Date(),
): AnalysisFinding[] {
  const page = parseHttpUrl(pageUrl);
  if (!page || page.protocol !== "https:") return [];
  const findings: AnalysisFinding[] = [];

  if (metadata.hostnameMatches === false) {
    findings.push(
      metadataFinding(
        "certificate.hostname-mismatch",
        "certificate",
        "critical",
        "The certificate does not match this hostname",
        "The certificate metadata says it was issued for a different hostname.",
        "A mismatch means the encrypted connection does not establish the identity shown in the address bar.",
        { hostnameMatches: false, source: metadata.source ?? "unspecified" },
        0.99,
      ),
    );
  }
  if (metadata.valid === false) {
    findings.push(
      metadataFinding(
        "certificate.invalid",
        "certificate",
        "critical",
        "The site's certificate is reported as invalid",
        "Certificate validation did not succeed for this connection.",
        "An invalid certificate can indicate interception, server misconfiguration, or an untrusted issuer.",
        { valid: false, source: metadata.source ?? "unspecified" },
        0.97,
      ),
    );
  }
  if (metadata.isSelfSigned === true) {
    findings.push(
      metadataFinding(
        "certificate.self-signed",
        "certificate",
        "high",
        "The certificate is self-signed",
        "The site appears to vouch for its own certificate instead of using a normally trusted issuer.",
        "Self-signed certificates can encrypt traffic but do not independently verify a public site's identity.",
        { selfSigned: true },
        0.91,
      ),
    );
  }

  const validFrom = validDate(metadata.validFrom);
  const validTo = validDate(metadata.validTo);
  if (validFrom && validFrom.getTime() > now.getTime()) {
    findings.push(
      metadataFinding(
        "certificate.not-yet-valid",
        "certificate",
        "high",
        "The certificate is not valid yet",
        "Its validity period begins in the future.",
        "This can indicate a clock problem or a certificate that should not be trusted for the current connection.",
        { validFrom: validFrom.toISOString() },
        0.9,
      ),
    );
  }
  if (validTo) {
    const daysRemaining = Math.floor((validTo.getTime() - now.getTime()) / DAY_MS);
    if (daysRemaining < 0) {
      findings.push(
        metadataFinding(
          "certificate.expired",
          "certificate",
          "high",
          "The certificate has expired",
          `Its validity period ended ${Math.abs(daysRemaining)} ${Math.abs(daysRemaining) === 1 ? "day" : "days"} ago.`,
          "Expired identity information should not be relied on for a sensitive connection.",
          { daysSinceExpiry: Math.abs(daysRemaining) },
          0.98,
        ),
      );
    } else if (daysRemaining <= 7) {
      findings.push(
        metadataFinding(
          "certificate.expires-soon",
          "certificate",
          "low",
          "The certificate expires soon",
          `The available certificate metadata shows about ${daysRemaining} days remaining.`,
          "This is usually maintenance-related, but it may help explain a later certificate warning.",
          { daysRemaining },
          0.78,
        ),
      );
    }
  }

  const protocol = metadata.protocol?.toUpperCase().replace(/\s+/g, "") ?? "";
  if (protocol && /^(?:SSL|SSLV2|SSLV3|TLSV?1(?:\.0)?)$/.test(protocol)) {
    findings.push(
      metadataFinding(
        "certificate.legacy-protocol",
        "certificate",
        "medium",
        "The connection uses an obsolete security protocol",
        `The reported connection protocol is ${metadata.protocol}.`,
        "Obsolete SSL and early TLS versions lack modern protections.",
        { protocol: metadata.protocol },
        0.94,
      ),
    );
  }
  return findings;
}

export function evaluateNetworkMetadata(
  pageUrl: string,
  metadata: NetworkMetadata | undefined,
  now: Date = new Date(),
): AnalysisFinding[] {
  if (!metadata) return [];
  return [
    ...(metadata.domainAge ? evaluateDomainAge(metadata.domainAge, now) : []),
    ...(metadata.redirects ? evaluateRedirects(metadata.redirects) : []),
    ...(metadata.certificate ? evaluateCertificate(pageUrl, metadata.certificate, now) : []),
  ];
}

