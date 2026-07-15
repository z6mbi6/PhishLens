import { DEFAULT_KNOWN_BRANDS, scoreFindings } from "../analysis";
import type { AnalysisFinding, FindingCategory, PageAnalysisResult, RiskLevel } from "../analysis/types";
import { deriveCredentialGuardMessage } from "../protection/credential-guard";
import { webext } from "../shared/browser";
import {
  DEFAULT_SETTINGS,
  MESSAGE,
  STORAGE_KEYS,
  type AnalyzePageResponse,
  type CredentialGuardResponse,
  type ExtensionSettings,
  type NetworkContextResponse
} from "../shared/messages";
import { saveStoredReport, type ScanCoverageItem, type StoredReport } from "../shared/reports";
import type { ThreatMatch } from "../threat-intel";
import {
  createPageFingerprint,
  fingerprintScreenshot,
  matchPageTemplates,
  type BrandTemplate,
  type LayoutFingerprint
} from "../vision";

interface SignalDefinition {
  label: string;
  icon: string;
  categories: FindingCategory[];
  cleanText: string;
}

const SIGNALS: SignalDefinition[] = [
  { label: "Web address", icon: "@", categories: ["domain"], cleanText: "No lookalike clues" },
  { label: "Sign-in forms", icon: "□", categories: ["form"], cleanText: "No risky forms" },
  { label: "Hidden content", icon: "○", categories: ["hidden-content"], cleanText: "Nothing suspicious" },
  { label: "Page scripts", icon: "{}", categories: ["script", "behavior"], cleanText: "No capture patterns" },
  { label: "Redirects", icon: "↗", categories: ["redirect"], cleanText: "No unusual hops" },
  { label: "Connection", icon: "◇", categories: ["certificate"], cleanText: "Encrypted transport" }
];

const SEVERITY_RANK: Record<AnalysisFinding["severity"], number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
const byId = <T extends HTMLElement>(id: string): T => {
  const element = document.getElementById(id);
  if (!element) throw new Error(`Missing element #${id}`);
  return element as T;
};

let activeTab: chrome.tabs.Tab | undefined;
let currentReport: StoredReport | undefined;
let currentSettings: ExtensionSettings = DEFAULT_SETTINGS;
let currentLayout: LayoutFingerprint | undefined;
let currentTemplates: BrandTemplate[] = [];
let highlightActive = false;
let visualStatusOverride: string | undefined;
let officialSiteDomain: string | undefined;

function privacySafeUrl(value: string): string {
  try {
    const parsed = new URL(value);
    parsed.username = "";
    parsed.password = "";
    parsed.search = "";
    parsed.hash = "";
    return parsed.toString();
  } catch {
    return value.slice(0, 300);
  }
}

function showError(message: string): void {
  byId("loading").classList.add("hidden");
  byId("results").classList.add("hidden");
  byId("results-footer").classList.add("hidden");
  byId("error-message").textContent = message;
  byId("error").classList.remove("hidden");
}

function riskLabel(level: RiskLevel): string {
  return ({ minimal: "No strong warnings", low: "Low concern", medium: "Use caution", high: "High risk", critical: "Likely dangerous" } as const)[level];
}

function findingTone(findings: readonly AnalysisFinding[]): "clean" | "warn" | "danger" {
  const highest = findings.reduce((rank, finding) => Math.max(rank, SEVERITY_RANK[finding.severity]), 0);
  return highest >= 3 ? "danger" : highest >= 1 ? "warn" : "clean";
}

function addSignalCard(definition: SignalDefinition, findings: readonly AnalysisFinding[], analysis: PageAnalysisResult): HTMLElement {
  const relevant = findings.filter((finding) => definition.categories.includes(finding.category) && finding.severity !== "info");
  const tone = findingTone(relevant);
  const card = document.createElement("div");
  card.className = `signal-card ${tone}`;
  const icon = document.createElement("span");
  icon.className = "signal-icon";
  icon.textContent = tone === "clean" ? "✓" : definition.icon;
  const copy = document.createElement("div");
  copy.className = "signal-copy";
  const title = document.createElement("strong");
  title.textContent = definition.label;
  const detail = document.createElement("small");
  if (relevant[0]) detail.textContent = relevant[0].title;
  else if (definition.label === "Sign-in forms" && analysis.diagnostics.formsInspected > 0) {
    detail.textContent = `${analysis.diagnostics.formsInspected} form${analysis.diagnostics.formsInspected === 1 ? "" : "s"} inspected`;
  } else if (definition.label === "Page scripts") {
    detail.textContent = `${analysis.diagnostics.inlineScriptsInspected + analysis.diagnostics.externalScriptsInspected} scripts checked`;
  } else detail.textContent = definition.cleanText;
  copy.append(title, detail);
  card.append(icon, copy);
  return card;
}

function renderFindings(analysis: PageAnalysisResult): void {
  const list = byId("findings-list");
  list.replaceChildren();
  const meaningful = analysis.findings.filter((finding) => finding.severity !== "info");
  if (!meaningful.length) {
    const empty = document.createElement("div");
    empty.className = "empty-evidence";
    const mark = document.createElement("span");
    mark.textContent = "✓";
    empty.append(mark, document.createTextNode("No notable warning signals were observed."));
    list.append(empty);
    return;
  }
  for (const finding of meaningful.slice(0, 14)) {
    const card = document.createElement("article");
    card.className = "finding-card";
    card.dataset.severity = finding.severity;
    const top = document.createElement("div");
    top.className = "finding-topline";
    const title = document.createElement("strong");
    title.textContent = finding.title;
    const severity = document.createElement("span");
    severity.className = "severity";
    severity.textContent = finding.severity;
    top.append(title, severity);
    const explanation = document.createElement("p");
    explanation.textContent = finding.explanation;
    card.append(top, explanation);
    list.append(card);
  }
}

function renderRecommendations(analysis: PageAnalysisResult): void {
  const list = byId<HTMLOListElement>("recommendations-list");
  list.replaceChildren();
  for (const recommendation of analysis.recommendations) {
    const item = document.createElement("li");
    item.textContent = recommendation;
    list.append(item);
  }
}

function renderCoverage(coverage: readonly ScanCoverageItem[]): void {
  const root = byId("coverage-list");
  root.replaceChildren();
  for (const item of coverage) {
    const row = document.createElement("div");
    row.className = "coverage-item";
    row.dataset.status = item.status;
    row.title = item.detail;
    const label = document.createElement("span");
    label.textContent = item.label;
    row.append(label);
    root.append(row);
  }
}

function officialDomainFromFindings(analysis: PageAnalysisResult): string | undefined {
  for (const finding of analysis.findings) {
    const brandName = typeof finding.evidence?.brand === "string" ? finding.evidence.brand : undefined;
    if (!brandName) continue;
    const brand = DEFAULT_KNOWN_BRANDS.find((item) => item.name.toLowerCase() === brandName.toLowerCase());
    if (brand?.domains[0]) return brand.domains[0];
  }
  return undefined;
}

function renderAnalysis(analysis: PageAnalysisResult): void {
  byId("loading").classList.add("hidden");
  byId("error").classList.add("hidden");
  byId("results").classList.remove("hidden");
  byId("results-footer").classList.remove("hidden");
  byId("site-hostname").textContent = analysis.hostname || "Unknown address";
  byId("site-url").textContent = analysis.url;
  byId("site-monogram").textContent = analysis.hostname.slice(0, 1) || "?";
  const secure = analysis.url.startsWith("https:");
  const transport = byId("transport-badge");
  transport.textContent = secure ? "HTTPS" : "HTTP";
  transport.classList.toggle("insecure", !secure);

  const verdict = byId("verdict-card");
  verdict.dataset.level = analysis.level;
  byId("score-value").textContent = String(analysis.score);
  byId("risk-label").textContent = riskLabel(analysis.level);
  byId("risk-summary").textContent = analysis.summary;
  const ring = byId("score-ring");
  ring.style.setProperty("--score-angle", `${analysis.score * 3.6}deg`);
  ring.style.setProperty("--score-color", analysis.score >= 50 ? "#eb766b" : analysis.score >= 25 ? "#efb453" : "#c8f45d");

  const meaningful = analysis.findings.filter((finding) => finding.severity !== "info");
  byId("finding-count").textContent = String(meaningful.length);
  byId("check-count").textContent = `${analysis.diagnostics.elementsInspected.toLocaleString()} elements`;
  const grid = byId("signal-grid");
  grid.replaceChildren(...SIGNALS.map((signal) => addSignalCard(signal, analysis.findings, analysis)));
  byId("visual-status").textContent = visualStatusOverride ?? "Uses local screenshot and layout fingerprints";
  renderFindings(analysis);
  renderRecommendations(analysis);
  renderCoverage(currentReport?.coverage ?? []);
  officialSiteDomain ??= officialDomainFromFindings(analysis);
  byId("official-site-button").classList.toggle("hidden", !officialSiteDomain);
}

async function loadSettings(): Promise<ExtensionSettings> {
  const stored = await webext.storage.sync.get(STORAGE_KEYS.settings);
  return { ...DEFAULT_SETTINGS, ...(stored[STORAGE_KEYS.settings] as Partial<ExtensionSettings> | undefined) };
}

async function sendToTab<T>(message: unknown): Promise<T> {
  if (activeTab?.id === undefined) throw new Error("The active tab is unavailable.");
  return webext.tabs.sendMessage(activeTab.id, message) as Promise<T>;
}

async function syncCredentialGuard(analysis: PageAnalysisResult): Promise<void> {
  if (!activeTab?.url) return;
  try {
    const message = currentSettings.credentialGuard
      ? deriveCredentialGuardMessage(analysis.findings, activeTab.url)
      : { type: MESSAGE.credentialGuard, command: "clear" as const };
    await sendToTab<CredentialGuardResponse>(message);
  } catch {
    // The content script may be unavailable on restricted pages; scan results still render.
  }
}

async function persistReport(): Promise<void> {
  if (currentReport) await saveStoredReport(currentReport, currentSettings.historyEnabled);
}

function threatFinding(match: ThreatMatch): AnalysisFinding {
  return {
    id: `threat-intel.local-match:${match.matchedScope ?? "hostname"}`,
    category: "domain",
    severity: "critical",
    title: "This domain appears in the local phishing-intelligence pack",
    explanation: `A local hash match was found in ${match.source ?? "the enabled threat-intelligence pack"}. The scanned address was not sent to the feed provider.`,
    whyItMatters: "A recent phishing-feed match is strong independent evidence that the site may be collecting credentials or payment details.",
    recommendation: "Close the page. Reach the expected service from a trusted bookmark, app, or manually typed official address.",
    confidence: 0.98,
    scoreImpact: 60,
    evidence: {
      source: match.source,
      matchedScope: match.matchedScope,
      packGeneratedAt: match.packGeneratedAt,
      signatureVerified: match.signatureVerified ?? false,
      checkedLocally: true
    }
  };
}

function buildCoverage(
  analysis: PageAnalysisResult,
  network: NetworkContextResponse,
  deepArmed: boolean,
  threatAvailable: boolean
): ScanCoverageItem[] {
  const hops = network.metadata.redirects?.hops.length ?? 0;
  return [
    { id: "page", label: "Page content", status: "available", detail: `${analysis.diagnostics.elementsInspected} elements and ${analysis.diagnostics.inlineScriptsInspected + analysis.diagnostics.externalScriptsInspected} scripts inspected locally.` },
    { id: "domain-age", label: "Domain age", status: !currentSettings.domainAgeLookup ? "disabled" : network.domainLookup === "complete" ? "available" : "unavailable", detail: !currentSettings.domainAgeLookup ? "Optional RDAP lookup is off." : network.domainLookup === "complete" ? "Registration age returned through IANA/RDAP." : "The opted-in lookup did not return registration age." },
    { id: "redirects", label: "Redirect chain", status: "available", detail: `${hops} sanitized navigation hop${hops === 1 ? "" : "s"} retained; query strings and fragments were removed.` },
    { id: "tls", label: "Certificate", status: network.tlsLookup === "browser" || network.tlsLookup === "local-helper" ? "available" : "limited", detail: network.tlsLookup === "browser" ? "Parsed Firefox certificate identity, validity, issuer, dates, protocol, and SHA-256 fingerprint." : network.tlsLookup === "local-helper" ? "The explicitly enabled local helper probed public TCP port 443 and returned parsed certificate facts." : currentSettings.detailedTls || currentSettings.localTlsHelper ? "Detailed certificate data was unavailable; transport status is shown." : "Detailed TLS is off; transport status only." },
    { id: "runtime", label: "Runtime behavior", status: !currentSettings.deepScan ? "disabled" : deepArmed ? "available" : "unavailable", detail: !currentSettings.deepScan ? "Optional main-world behavior monitor is off." : deepArmed ? `${analysis.diagnostics.behaviorIndicatorsObserved} sanitized event${analysis.diagnostics.behaviorIndicatorsObserved === 1 ? "" : "s"} observed so far.` : "The browser could not arm main-world monitoring on this page." },
    { id: "threat-intel", label: "Threat intelligence", status: threatAvailable ? "available" : !currentSettings.threatIntel ? "disabled" : "unavailable", detail: threatAvailable ? "The hostname was hashed and checked locally." : !currentSettings.threatIntel ? "Local feed matching is off." : "No verified local threat pack is available." },
    { id: "visual", label: "Visual similarity", status: "disabled", detail: "Choose Compare page appearance to run the local hybrid matcher." }
  ];
}

async function armDeepScan(tabId: number): Promise<boolean> {
  if (!currentSettings.deepScan) return false;
  try {
    await webext.scripting.executeScript({ target: { tabId }, files: ["deep-monitor.js"], world: "MAIN" });
    return true;
  } catch {
    return false;
  }
}

async function runAnalysis(): Promise<void> {
  byId("error").classList.add("hidden");
  byId("results").classList.add("hidden");
  byId("results-footer").classList.add("hidden");
  byId("loading").classList.remove("hidden");
  byId("loading-label").textContent = "Checking the address and visible page signals…";
  officialSiteDomain = undefined;
  visualStatusOverride = undefined;

  [activeTab] = await webext.tabs.query({ active: true, currentWindow: true });
  if (activeTab?.id === undefined || !activeTab.url || !isWebUrl(activeTab.url)) {
    showError("Open a regular HTTP or HTTPS website, then select PhishLens again.");
    return;
  }

  currentSettings = await loadSettings();
  window.setTimeout(() => {
    if (!byId("loading").classList.contains("hidden")) byId("loading-label").textContent = "Inspecting forms, hidden elements, and script patterns…";
  }, 380);

  const networkPromise = webext.runtime.sendMessage({
    type: MESSAGE.networkContext,
    tabId: activeTab.id,
    url: activeTab.url,
    includeDomainAge: currentSettings.domainAgeLookup,
    includeDetailedTls: currentSettings.detailedTls,
    includeLocalTlsHelper: currentSettings.localTlsHelper
  }) as Promise<NetworkContextResponse>;

  await webext.scripting.executeScript({ target: { tabId: activeTab.id }, files: ["content.js"] });
  const deepArmed = await armDeepScan(activeTab.id);
  const network = await networkPromise;
  const response = await sendToTab<AnalyzePageResponse>({
    type: MESSAGE.analyze,
    metadata: network.metadata,
    highlight: currentSettings.autoHighlight
  });
  if (!response.ok || !response.result) throw new Error(response.error ?? "The page did not return an analysis.");
  currentLayout = response.layoutFingerprint;

  let safeAnalysis: PageAnalysisResult = { ...response.result, url: privacySafeUrl(response.result.url) };
  let threatAvailable = false;
  const threat = await webext.runtime.sendMessage({ type: MESSAGE.threatCheck, hostname: safeAnalysis.hostname }) as {
    ok: boolean;
    available?: boolean;
    match?: ThreatMatch;
  };
  threatAvailable = Boolean(threat.ok && threat.available);
  if (threat.match?.matched) {
    const rescored = scoreFindings([...safeAnalysis.findings, threatFinding(threat.match)]);
    safeAnalysis = { ...safeAnalysis, ...rescored };
  }

  currentReport = {
    id: `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 7)}`,
    analysis: safeAnalysis,
    coverage: buildCoverage(safeAnalysis, network, deepArmed, threatAvailable)
  };
  await persistReport();
  await webext.runtime.sendMessage({ type: MESSAGE.analysisComplete, tabId: activeTab.id, analysis: safeAnalysis });
  await syncCredentialGuard(safeAnalysis);
  renderAnalysis(safeAnalysis);

  if (currentSettings.domainAgeLookup && network.domainLookup === "unavailable") {
    const note = byId("privacy-note");
    note.replaceChildren();
    const mark = document.createElement("span");
    mark.className = "shield-mini";
    mark.textContent = "!";
    const copy = document.createElement("span");
    copy.textContent = "Local scan complete. The opted-in domain-age lookup was unavailable.";
    note.append(mark, copy);
  }
}

function isWebUrl(value: string): boolean {
  return /^https?:\/\//i.test(value);
}

async function toggleHighlights(): Promise<void> {
  if (!currentReport) return;
  const button = byId<HTMLButtonElement>("highlight-button");
  button.disabled = true;
  try {
    if (highlightActive) {
      await sendToTab({ type: MESSAGE.clearHighlights });
      button.innerHTML = "<span>⌖</span> Highlight clues";
      highlightActive = false;
    } else {
      const selectors = currentReport.analysis.findings.flatMap((finding) => finding.element?.selector ? [finding.element.selector] : []);
      await sendToTab({ type: MESSAGE.highlight, selectors });
      button.innerHTML = "<span>×</span> Clear highlights";
      highlightActive = true;
    }
  } finally {
    button.disabled = false;
  }
}

function updateVisualCoverage(detail: string): void {
  if (!currentReport?.coverage) return;
  currentReport.coverage = currentReport.coverage.map((item) => item.id === "visual"
    ? { ...item, status: "available", detail }
    : item);
}

async function runVisualScan(): Promise<void> {
  if (!currentReport || !activeTab) return;
  const button = byId<HTMLButtonElement>("visual-scan-button");
  const stored = await webext.storage.local.get(STORAGE_KEYS.visualTemplates);
  currentTemplates = Array.isArray(stored[STORAGE_KEYS.visualTemplates]) ? stored[STORAGE_KEYS.visualTemplates] as BrandTemplate[] : [];
  if (!currentTemplates.length) {
    visualStatusOverride = "Add or import a trusted template in Settings first";
    byId("visual-status").textContent = visualStatusOverride;
    await webext.runtime.openOptionsPage();
    return;
  }

  button.disabled = true;
  byId("visual-status").textContent = "Fingerprinting pixels and login-page geometry locally…";
  try {
    const capture = await webext.runtime.sendMessage({ type: MESSAGE.captureVisibleTab, windowId: activeTab.windowId }) as { ok: boolean; dataUrl?: string; error?: string };
    if (!capture.ok || !capture.dataUrl) throw new Error(capture.error ?? "The screenshot could not be captured.");
    const screenshot = await fingerprintScreenshot(capture.dataUrl);
    const candidate = createPageFingerprint(screenshot, currentLayout);
    const matches = matchPageTemplates(candidate, currentTemplates, {
      pageHostname: currentReport.analysis.hostname,
      minScore: 0,
      maxResults: 1,
      strongThreshold: currentSettings.visualThreshold,
      possibleThreshold: Math.max(0.6, currentSettings.visualThreshold - 0.12)
    });
    const match = matches[0];
    if (!match) throw new Error("No usable templates were found.");
    currentReport.visualMatch = match;
    const mode = match.layout ? "hybrid screenshot + layout" : "screenshot";
    visualStatusOverride = match.score >= currentSettings.visualThreshold
      ? `${Math.round(match.score * 100)}% similar to ${match.brand} · ${mode}${match.domainRelationship === "official" ? " · official domain" : ""}`
      : `No strong match · nearest was ${match.brand} at ${Math.round(match.score * 100)}%`;
    updateVisualCoverage(`${Math.round(match.score * 100)}% nearest similarity using ${mode}; threshold ${Math.round(currentSettings.visualThreshold * 100)}%.`);

    const template = currentTemplates.find((item) => item.id === match.templateId);
    if (match.likelyImpersonation) officialSiteDomain = template?.officialDomains?.[0];
    if (match.likelyImpersonation && !currentReport.analysis.findings.some((finding) => finding.id === `visual.impersonation:${match.templateId}`)) {
      const visualFinding: AnalysisFinding = {
        id: `visual.impersonation:${match.templateId}`,
        category: "page",
        severity: "high",
        title: `The page strongly resembles ${match.brand} on an unrelated domain`,
        explanation: `Local ${mode} fingerprints were ${Math.round(match.score * 100)}% similar to a trusted ${match.brand} template.`,
        whyItMatters: "Visual copying is commonly used to make credential-collection pages feel legitimate.",
        recommendation: `Close this page and navigate to ${match.brand} using a trusted bookmark or official app.`,
        confidence: Math.min(0.97, match.score),
        scoreImpact: 38,
        evidence: {
          brand: match.brand,
          templateId: match.templateId,
          variantId: match.variantId,
          similarity: Number(match.score.toFixed(3)),
          screenshotSimilarity: Number(match.screenshot.score.toFixed(3)),
          layoutSimilarity: match.layout ? Number(match.layout.score.toFixed(3)) : undefined,
          pixelsUploaded: false
        }
      };
      const rescored = scoreFindings([...currentReport.analysis.findings, visualFinding]);
      currentReport.analysis = { ...currentReport.analysis, ...rescored };
    }
    await persistReport();
    if (activeTab.id !== undefined) await webext.runtime.sendMessage({ type: MESSAGE.analysisComplete, tabId: activeTab.id, analysis: currentReport.analysis });
    await syncCredentialGuard(currentReport.analysis);
    renderAnalysis(currentReport.analysis);
  } catch (error) {
    visualStatusOverride = error instanceof Error ? error.message : "Visual comparison failed.";
    byId("visual-status").textContent = visualStatusOverride;
  } finally {
    button.disabled = false;
  }
}

async function copyEvidence(): Promise<void> {
  if (!currentReport) return;
  const sanitized = {
    reportId: currentReport.id,
    analyzedAt: currentReport.analysis.analyzedAt,
    url: currentReport.analysis.url,
    score: currentReport.analysis.score,
    level: currentReport.analysis.level,
    summary: currentReport.analysis.summary,
    findings: currentReport.analysis.findings.map(({ element: _element, ...finding }) => finding),
    coverage: currentReport.coverage,
    visualMatch: currentReport.visualMatch
  };
  await navigator.clipboard.writeText(JSON.stringify(sanitized, null, 2));
  const button = byId<HTMLButtonElement>("copy-evidence-button");
  const original = button.textContent;
  button.textContent = "Copied";
  window.setTimeout(() => { button.textContent = original; }, 1400);
}

document.querySelectorAll<HTMLButtonElement>(".tab").forEach((tab) => {
  tab.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((item) => item.classList.toggle("active", item === tab));
    document.querySelectorAll(".tab-panel").forEach((panel) => panel.classList.toggle("active", panel.id === `tab-${tab.dataset.tab}`));
  });
});

byId("retry-button").addEventListener("click", () => void runAnalysis().catch((error: unknown) => showError(error instanceof Error ? error.message : "Analysis failed.")));
byId("highlight-button").addEventListener("click", () => void toggleHighlights());
byId("visual-scan-button").addEventListener("click", () => void runVisualScan());
byId("copy-evidence-button").addEventListener("click", () => void copyEvidence());
byId("official-site-button").addEventListener("click", () => {
  if (officialSiteDomain) void webext.tabs.create({ url: `https://${officialSiteDomain}/` });
});
byId("history-button").addEventListener("click", () => void webext.tabs.create({ url: webext.runtime.getURL("history.html") }));
byId("report-button").addEventListener("click", () => void webext.tabs.create({ url: webext.runtime.getURL("report.html") }));
byId("settings-button").addEventListener("click", () => void webext.runtime.openOptionsPage());

void runAnalysis().catch((error: unknown) => showError(error instanceof Error ? error.message : "Analysis failed."));
