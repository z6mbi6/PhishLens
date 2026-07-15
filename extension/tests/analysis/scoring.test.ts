import { describe, expect, it } from "vitest";
import { analyzePage } from "../../src/analysis/analyze";
import { evaluateCertificate, evaluateDomainAge } from "../../src/analysis/metadata";
import { scoreFindings } from "../../src/analysis/scoring";
import type { AnalysisFinding } from "../../src/analysis/types";

function finding(overrides: Partial<AnalysisFinding>): AnalysisFinding {
  return {
    id: "test.finding",
    category: "page",
    severity: "low",
    title: "Test warning",
    explanation: "A test warning was observed.",
    confidence: 1,
    ...overrides,
  };
}

describe("metadata evaluation", () => {
  it("classifies a domain less than one week old as a high-severity signal", () => {
    const findings = evaluateDomainAge({ createdAt: "2026-07-10T00:00:00.000Z" }, new Date("2026-07-13T00:00:00.000Z"));
    expect(findings[0]).toMatchObject({ id: "domain.very-new", severity: "high", evidence: { ageDays: 3 } });
  });

  it("reports certificate hostname mismatches", () => {
    const findings = evaluateCertificate("https://example.com", { hostnameMatches: false });
    expect(findings).toEqual(
      expect.arrayContaining([expect.objectContaining({ id: "certificate.hostname-mismatch", severity: "critical" })]),
    );
  });
});

describe("risk scoring", () => {
  it("keeps informational observations out of the score", () => {
    const report = scoreFindings([finding({ severity: "info", scoreImpact: 0 })]);
    expect(report.score).toBe(0);
    expect(report.level).toBe("minimal");
  });

  it("does not pin every high finding to 50", () => {
    const single = scoreFindings([
      finding({ id: "script.key-capture", category: "script", severity: "high", confidence: 0.86 }),
    ]);
    expect(single.score).toBeGreaterThanOrEqual(20);
    expect(single.score).toBeLessThan(50);
    expect(single.level).toBe("high");

    const stronger = scoreFindings([
      finding({ id: "script.key-capture", category: "script", severity: "high", confidence: 0.86 }),
      finding({ id: "domain.mixed-script", category: "domain", severity: "high", confidence: 0.92, scoreImpact: 28 }),
      finding({ id: "form.insecure-action:0", category: "form", severity: "medium", confidence: 0.8 }),
    ]);
    expect(stronger.score).toBeGreaterThan(single.score);
    expect(stronger.score).not.toBe(50);
    expect(stronger.level).toBe("high");
  });

  it("explains the compound risk of a lookalike login page", () => {
    const report = scoreFindings([
      finding({ id: "form.login:0", category: "form", severity: "info", scoreImpact: 0 }),
      finding({ id: "domain.lookalike:paypal", category: "domain", severity: "high" }),
    ]);
    expect(report.findings).toEqual(
      expect.arrayContaining([expect.objectContaining({ id: "page.compound.lookalike-login", severity: "critical" })]),
    );
    expect(report.level).toBe("critical");
    expect(report.score).toBeGreaterThanOrEqual(75);
  });

  it("runs a local page analysis without requiring network metadata", () => {
    document.body.innerHTML = '<form><input type="password"></form>';
    const result = analyzePage({ url: "https://paypa1.com/login", document, now: new Date("2026-07-13T00:00:00.000Z") });
    expect(result.level).toBe("critical");
    expect(result.diagnostics.formsInspected).toBe(1);
    expect(result.analyzedAt).toBe("2026-07-13T00:00:00.000Z");
  });
});

