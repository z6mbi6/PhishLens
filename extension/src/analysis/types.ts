/** Shared, serializable contracts for PhishLens page analysis. */

export type FindingSeverity = "info" | "low" | "medium" | "high" | "critical";

export type FindingCategory =
  | "domain"
  | "redirect"
  | "certificate"
  | "page"
  | "form"
  | "hidden-content"
  | "script"
  | "behavior";

export interface ElementReference {
  /** A best-effort selector. It is intended for highlighting, not persistence. */
  selector: string;
  tagName: string;
  /** Short, value-free context such as "password field" or "submit button". */
  description?: string;
}

export interface AnalysisFinding {
  id: string;
  category: FindingCategory;
  severity: FindingSeverity;
  title: string;
  /** One plain-language sentence describing what was observed. */
  explanation: string;
  /** Why the observation changes the user's risk. */
  whyItMatters?: string;
  recommendation?: string;
  confidence: number;
  /** Optional score override, clamped to 0..60 by the scorer. */
  scoreImpact?: number;
  element?: ElementReference;
  /** Must not contain form values, cookies, page HTML, or script source. */
  evidence?: Record<string, unknown>;
}

export interface KnownBrand {
  name: string;
  /** Domains controlled by the brand, without paths. Subdomains are accepted. */
  domains: string[];
  /** Extra spellings used only for comparison, for example "microsoftonline". */
  aliases?: string[];
}

export interface DomainAgeMetadata {
  createdAt?: string;
  ageDays?: number;
  registrar?: string;
  source?: string;
  fetchedAt?: string;
}

export interface RedirectHop {
  url: string;
  statusCode?: number;
  method?: string;
  source?: "server" | "meta-refresh" | "javascript" | "unknown";
}

export interface RedirectMetadata {
  initialUrl: string;
  finalUrl: string;
  /** Include the initial and final URLs if known. */
  hops: RedirectHop[];
}

export interface CertificateMetadata {
  valid?: boolean;
  hostnameMatches?: boolean;
  isSelfSigned?: boolean;
  issuer?: string;
  subject?: string;
  validFrom?: string;
  validTo?: string;
  protocol?: string;
  fingerprintSha256?: string;
  source?: string;
}

export interface NetworkMetadata {
  domainAge?: DomainAgeMetadata;
  redirects?: RedirectMetadata;
  certificate?: CertificateMetadata;
}

export type BehaviorKind =
  | "credential-read"
  | "clipboard-read"
  | "cross-origin-request"
  | "dynamic-script"
  | "forced-download"
  | "navigation-loop"
  | "popup-loop"
  | "devtools-interference";

/**
 * A sanitized event emitted by optional runtime instrumentation. Never attach
 * request bodies, field values, clipboard contents, cookies, or page source.
 */
export interface BehaviorIndicator {
  kind: BehaviorKind;
  timestamp: number;
  targetUrl?: string;
  elementSelector?: string;
  detail?: string;
}

export type RiskLevel = "minimal" | "low" | "medium" | "high" | "critical";

export interface RiskReport {
  score: number;
  level: RiskLevel;
  summary: string;
  explanations: string[];
  recommendations: string[];
  findings: AnalysisFinding[];
}

export interface AnalysisDiagnostics {
  formsInspected: number;
  elementsInspected: number;
  inlineScriptsInspected: number;
  externalScriptsInspected: number;
  behaviorIndicatorsObserved: number;
  metadataAvailable: Array<keyof NetworkMetadata>;
  truncated: boolean;
}

export interface PageAnalysisResult extends RiskReport {
  url: string;
  hostname: string;
  analyzedAt: string;
  diagnostics: AnalysisDiagnostics;
}
