export { analyzePage } from "./analyze";
export type { AnalyzePageInput } from "./analyze";
export { DEFAULT_KNOWN_BRANDS } from "./brands";
export { inspectDocument, selectorForElement } from "./dom";
export type { DOMInspection, DOMInspectionOptions } from "./dom";
export {
  calculateDomainAgeDays,
  evaluateCertificate,
  evaluateDomainAge,
  evaluateNetworkMetadata,
  evaluateRedirects,
} from "./metadata";
export { addCompoundFindings, riskLevelForReport, riskLevelForScore, scoreFindings } from "./scoring";
export { evaluateBehaviorIndicators, inspectScripts } from "./scripts";
export type { ScriptInspection, ScriptInspectionOptions } from "./scripts";
export {
  editDistance,
  getRegistrableDomain,
  hostnameMatchesDomain,
  inspectDomain,
  isIpAddress,
  normalizeHostname,
  parseHttpUrl,
} from "./url";
export type { DomainInspection } from "./url";
export type {
  AnalysisDiagnostics,
  AnalysisFinding,
  BehaviorIndicator,
  BehaviorKind,
  CertificateMetadata,
  DomainAgeMetadata,
  ElementReference,
  FindingCategory,
  FindingSeverity,
  KnownBrand,
  NetworkMetadata,
  PageAnalysisResult,
  RedirectHop,
  RedirectMetadata,
  RiskLevel,
  RiskReport,
} from "./types";

