import type { AnalysisFinding, FindingSeverity, RiskLevel, RiskReport } from "./types";

const SEVERITY_IMPACT: Record<FindingSeverity, number> = {
  info: 0,
  low: 6,
  medium: 15,
  high: 30,
  critical: 52,
};

const SEVERITY_RANK: Record<FindingSeverity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

const LEVEL_RANK: Record<RiskLevel, number> = {
  minimal: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

function clamp(value: number, minimum: number, maximum: number): number {
  return Math.min(maximum, Math.max(minimum, value));
}

function hasFinding(findings: readonly AnalysisFinding[], predicate: (finding: AnalysisFinding) => boolean): boolean {
  return findings.some(predicate);
}

/** Add explicit explanations for combinations that are more concerning together. */
export function addCompoundFindings(input: readonly AnalysisFinding[]): AnalysisFinding[] {
  const findings = [...input];
  const hasLogin = hasFinding(findings, (item) => item.id.startsWith("form.login:"));
  const hasLookalike = hasFinding(
    findings,
    (item) => item.id.startsWith("domain.lookalike:") || item.id.startsWith("domain.brand-in-subdomain:") || item.id.startsWith("domain.brand-with-extra-words:"),
  );
  const hasNewDomain = hasFinding(findings, (item) => item.id === "domain.very-new" || item.id === "domain.new");
  const hasHiddenSensitiveField = hasFinding(
    findings,
    (item) => item.id.startsWith("form.hidden-sensitive-field:") || item.id.startsWith("form.sensitive-hidden-input:"),
  );
  const hasCaptureScript = hasFinding(
    findings,
    (item) =>
      item.id.startsWith("script.credential-exfiltration:") ||
      item.id.startsWith("script.key-capture:") ||
      item.id === "behavior.credential-exfiltration",
  );

  if (hasLogin && hasLookalike) {
    findings.push({
      id: "page.compound.lookalike-login",
      category: "page",
      severity: "critical",
      title: "A lookalike domain is asking for a password",
      explanation: "The page combines a brand-impersonation domain pattern with a sign-in form.",
      whyItMatters: "That combination closely matches a common credential-phishing technique.",
      recommendation: "Close this page and open the intended service from a saved bookmark or manually typed address.",
      confidence: 0.96,
      scoreImpact: 55,
      evidence: { interaction: ["lookalike-domain", "login-form"] },
    });
  }

  if (hasLogin && hasNewDomain) {
    findings.push({
      id: "page.compound.new-domain-login",
      category: "page",
      severity: "high",
      title: "A recently registered domain is asking for a password",
      explanation: "The page combines a young domain with a sign-in form.",
      whyItMatters: "Short-lived phishing sites are often launched on new domains and immediately used to collect credentials.",
      recommendation: "Verify the domain through the organization's official app or a trusted bookmark.",
      confidence: 0.89,
      scoreImpact: 35,
      evidence: { interaction: ["new-domain", "login-form"] },
    });
  }

  if (hasHiddenSensitiveField && hasCaptureScript) {
    findings.push({
      id: "page.compound.hidden-field-capture",
      category: "page",
      severity: "critical",
      title: "Concealed sensitive fields appear alongside capture behavior",
      explanation: "The page hides a sensitive field and contains code or runtime behavior capable of capturing entered data.",
      whyItMatters: "Together, these signs indicate that the visible form may not show everything being collected.",
      recommendation: "Stop interacting with the page and change any credentials already entered from a trusted site.",
      confidence: 0.93,
      scoreImpact: 52,
      evidence: { interaction: ["hidden-sensitive-field", "capture-behavior"] },
    });
  }
  return findings;
}

function deduplicateFindings(findings: readonly AnalysisFinding[]): AnalysisFinding[] {
  const seen = new Set<string>();
  return findings.filter((finding) => {
    const elementKey = finding.element?.selector ?? "";
    const key = `${finding.id}|${elementKey}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function compareFindings(left: AnalysisFinding, right: AnalysisFinding): number {
  const severityDifference = SEVERITY_RANK[right.severity] - SEVERITY_RANK[left.severity];
  if (severityDifference) return severityDifference;
  const impactDifference = (right.scoreImpact ?? SEVERITY_IMPACT[right.severity]) - (left.scoreImpact ?? SEVERITY_IMPACT[left.severity]);
  if (impactDifference) return impactDifference;
  return right.confidence - left.confidence;
}

function highestSeverity(findings: readonly AnalysisFinding[]): FindingSeverity {
  return findings.reduce<FindingSeverity>(
    (highest, finding) => (SEVERITY_RANK[finding.severity] > SEVERITY_RANK[highest] ? finding.severity : highest),
    "info",
  );
}

/**
 * Additive score only. Hard severity floors were removed because a single
 * high finding always pinned the verdict at 50/100 across unrelated sites.
 */
function scoreValue(findings: readonly AnalysisFinding[]): number {
  const byCategory = new Map<AnalysisFinding["category"], number>();
  let total = 0;
  for (const finding of [...findings].sort(compareFindings)) {
    if (finding.severity === "info") continue;
    const categoryCount = byCategory.get(finding.category) ?? 0;
    const diminishingFactor = categoryCount === 0 ? 1 : categoryCount === 1 ? 0.6 : categoryCount === 2 ? 0.35 : 0.18;
    const base = clamp(finding.scoreImpact ?? SEVERITY_IMPACT[finding.severity], 0, 60);
    total += base * clamp(finding.confidence, 0, 1) * diminishingFactor;
    byCategory.set(finding.category, categoryCount + 1);
  }
  return Math.round(clamp(total, 0, 100));
}

export function riskLevelForScore(score: number): RiskLevel {
  if (score >= 75) return "critical";
  if (score >= 50) return "high";
  if (score >= 25) return "medium";
  if (score >= 10) return "low";
  return "minimal";
}

function riskLevelForSeverity(severity: FindingSeverity): RiskLevel {
  switch (severity) {
    case "critical":
      return "critical";
    case "high":
      return "high";
    case "medium":
      return "medium";
    case "low":
      return "low";
    default:
      return "minimal";
  }
}

function moreSevereLevel(left: RiskLevel, right: RiskLevel): RiskLevel {
  return LEVEL_RANK[left] >= LEVEL_RANK[right] ? left : right;
}

/** Level follows the stronger of additive score and highest finding severity. */
export function riskLevelForReport(score: number, findings: readonly AnalysisFinding[]): RiskLevel {
  return moreSevereLevel(riskLevelForScore(score), riskLevelForSeverity(highestSeverity(findings)));
}

function article(title: string): string {
  return title ? `${title.charAt(0).toLowerCase()}${title.slice(1)}` : "an unexplained warning";
}

function summaryFor(level: RiskLevel, topFinding?: AnalysisFinding): string {
  const top = topFinding ? article(topFinding.title) : "no strong warning signs in the checks that were available";
  switch (level) {
    case "critical":
      return `PhishLens found a critical warning: ${top}. Do not enter sensitive information on this page.`;
    case "high":
      return `PhishLens found a strong warning: ${top}. Verify the site independently before continuing.`;
    case "medium":
      return `PhishLens found a meaningful reason for caution: ${top}. Review the evidence before trusting this page.`;
    case "low":
      return `PhishLens found a minor reason for caution: ${top}. No single check proves that the page is malicious.`;
    default:
      return "PhishLens found no strong warning signs in the checks that were available. This does not guarantee that the page is safe.";
  }
}

function plainExplanations(findings: readonly AnalysisFinding[]): string[] {
  return findings
    .filter((finding) => finding.severity !== "info")
    .slice(0, 6)
    .map((finding) => `${finding.title}: ${finding.explanation}`);
}

function recommendationsFor(findings: readonly AnalysisFinding[], level: RiskLevel): string[] {
  const recommendations = findings
    .map((finding) => finding.recommendation)
    .filter((value): value is string => Boolean(value));
  if (level === "high" || level === "critical") {
    recommendations.unshift("Do not submit passwords, verification codes, payment details, or recovery phrases on this page.");
  }
  if (!recommendations.length) {
    recommendations.push("Keep checking the address bar before entering sensitive information.");
  }
  return [...new Set(recommendations)].slice(0, 5);
}

export function scoreFindings(input: readonly AnalysisFinding[]): RiskReport {
  const findings = deduplicateFindings(addCompoundFindings(input)).sort(compareFindings);
  const score = scoreValue(findings);
  const level = riskLevelForReport(score, findings);
  const topFinding = findings.find((finding) => finding.severity !== "info");
  return {
    score,
    level,
    summary: summaryFor(level, topFinding),
    explanations: plainExplanations(findings),
    recommendations: recommendationsFor(findings, level),
    findings,
  };
}
