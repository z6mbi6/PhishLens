import { inspectDocument } from "./dom";
import { evaluateNetworkMetadata } from "./metadata";
import { scoreFindings } from "./scoring";
import { evaluateBehaviorIndicators, inspectScripts } from "./scripts";
import type {
  AnalysisDiagnostics,
  AnalysisFinding,
  BehaviorIndicator,
  KnownBrand,
  NetworkMetadata,
  PageAnalysisResult,
} from "./types";
import { inspectDomain } from "./url";

export interface AnalyzePageInput {
  url: string;
  document?: Document;
  brands?: readonly KnownBrand[];
  metadata?: NetworkMetadata;
  behaviorIndicators?: readonly BehaviorIndicator[];
  now?: Date;
  limits?: {
    maxElements?: number;
    maxInlineScripts?: number;
    maxCharactersPerScript?: number;
  };
}

/**
 * Run all available checks without making network requests or mutating the page.
 * Network metadata and runtime observations are optional, sanitized inputs.
 */
export function analyzePage(input: AnalyzePageInput): PageAnalysisResult {
  const domainInspection = inspectDomain(input.url, input.brands);
  const findings: AnalysisFinding[] = [...domainInspection.findings];
  const diagnostics: AnalysisDiagnostics = {
    formsInspected: 0,
    elementsInspected: 0,
    inlineScriptsInspected: 0,
    externalScriptsInspected: 0,
    behaviorIndicatorsObserved: input.behaviorIndicators?.length ?? 0,
    metadataAvailable: input.metadata
      ? (Object.keys(input.metadata).filter(
          (key) => input.metadata?.[key as keyof NetworkMetadata] !== undefined,
        ) as Array<keyof NetworkMetadata>)
      : [],
    truncated: false,
  };

  if (domainInspection.url?.protocol === "http:") {
    findings.push({
      id: "page.unencrypted-connection",
      category: "certificate",
      severity: "medium",
      title: "This page does not use HTTPS",
      explanation: "The connection uses HTTP, so information exchanged with the page is not protected in transit.",
      whyItMatters: "Someone on the network may be able to read or modify the page and any information submitted to it.",
      recommendation: "Do not enter passwords, payment details, or other sensitive information on this page.",
      confidence: 0.99,
      evidence: { protocol: "http:" },
    });
  }

  if (input.document) {
    const dom = inspectDocument(input.document, {
      currentUrl: input.url,
      maxElements: input.limits?.maxElements,
    });
    const scripts = inspectScripts(input.document, {
      currentUrl: input.url,
      maxInlineScripts: input.limits?.maxInlineScripts,
      maxCharactersPerScript: input.limits?.maxCharactersPerScript,
    });
    findings.push(...dom.findings, ...scripts.findings);
    diagnostics.formsInspected = dom.formsInspected;
    diagnostics.elementsInspected = dom.elementsInspected;
    diagnostics.inlineScriptsInspected = scripts.inlineScriptsInspected;
    diagnostics.externalScriptsInspected = scripts.externalScriptsInspected;
    diagnostics.truncated = dom.truncated || scripts.truncated;
  }

  findings.push(...evaluateNetworkMetadata(input.url, input.metadata, input.now));
  findings.push(...evaluateBehaviorIndicators(input.behaviorIndicators ?? [], input.url));
  const report = scoreFindings(findings);
  const analyzedAt = (input.now ?? new Date()).toISOString();

  return {
    ...report,
    url: input.url,
    hostname: domainInspection.hostname,
    analyzedAt,
    diagnostics,
  };
}
