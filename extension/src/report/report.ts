import { STORAGE_KEYS } from "../shared/messages";
import { webext } from "../shared/browser";
import type { StoredReport } from "../shared/reports";

const byId = <T extends HTMLElement>(id: string): T => {
  const element = document.getElementById(id);
  if (!element) throw new Error(`Missing element #${id}`);
  return element as T;
};

let currentReport: StoredReport | undefined;

function addTextElement(parent: HTMLElement, tag: string, text: string): HTMLElement {
  const element = document.createElement(tag);
  element.textContent = text;
  parent.append(element);
  return element;
}

function renderReport(report: StoredReport): void {
  const analysis = report.analysis;
  currentReport = report;
  byId("report-root").classList.remove("hidden");
  byId("empty-state").classList.add("hidden");
  byId("report-hostname").textContent = analysis.hostname;
  byId("report-url").textContent = analysis.url;
  byId("report-date").textContent = new Intl.DateTimeFormat(undefined, { dateStyle: "long", timeStyle: "short" }).format(new Date(analysis.analyzedAt));
  byId("report-score").textContent = String(analysis.score);
  byId("report-level").textContent = `${analysis.level} risk`;
  byId("report-summary").textContent = analysis.summary;
  byId("report-id").textContent = `Report ${report.id}`;
  byId("report-score-card").dataset.level = analysis.level;
  byId("report-finding-count").textContent = `${analysis.findings.length} finding${analysis.findings.length === 1 ? "" : "s"}`;

  const findingsRoot = byId("report-findings");
  findingsRoot.replaceChildren();
  if (!analysis.findings.length) {
    const empty = document.createElement("div");
    empty.className = "empty-findings";
    empty.textContent = "No notable warning signals were observed in this scan.";
    findingsRoot.append(empty);
  }
  for (const finding of analysis.findings) {
    const row = document.createElement("article");
    row.className = "report-finding";
    row.dataset.severity = finding.severity;
    const category = addTextElement(row, "div", finding.category.replace("-", " "));
    category.className = "finding-category";
    const body = document.createElement("div");
    body.className = "finding-body";
    addTextElement(body, "strong", finding.title);
    addTextElement(body, "p", `${finding.explanation}${finding.whyItMatters ? ` ${finding.whyItMatters}` : ""}`);
    row.append(body);
    const severity = addTextElement(row, "span", finding.severity);
    severity.className = "severity";
    findingsRoot.append(row);
  }

  const recommendations = byId<HTMLOListElement>("report-recommendations");
  recommendations.replaceChildren();
  const items = analysis.recommendations.length
    ? analysis.recommendations
    : ["Keep your browser updated and verify the address before sharing sensitive information."];
  for (const item of items) addTextElement(recommendations, "li", item);

  const diagnostics = byId<HTMLDListElement>("report-diagnostics");
  diagnostics.replaceChildren();
  const rows: Array<[string, string]> = [
    ["Forms inspected", String(analysis.diagnostics.formsInspected)],
    ["Elements inspected", analysis.diagnostics.elementsInspected.toLocaleString()],
    ["Inline scripts", String(analysis.diagnostics.inlineScriptsInspected)],
    ["External scripts", String(analysis.diagnostics.externalScriptsInspected)],
    ["Runtime events", String(analysis.diagnostics.behaviorIndicatorsObserved ?? 0)],
    ["Network context", analysis.diagnostics.metadataAvailable.length ? analysis.diagnostics.metadataAvailable.join(", ") : "Local page only"]
  ];
  for (const item of report.coverage ?? []) rows.push([item.label, `${item.status} · ${item.detail}`]);
  for (const [label, value] of rows) {
    const wrapper = document.createElement("div");
    addTextElement(wrapper, "dt", label);
    addTextElement(wrapper, "dd", value);
    diagnostics.append(wrapper);
  }

  if (report.visualMatch) {
    const visual = byId("visual-section");
    visual.classList.remove("hidden");
    byId("visual-heading").textContent = report.visualMatch.likelyImpersonation
      ? `Strong resemblance to ${report.visualMatch.brand}`
      : `Closest template: ${report.visualMatch.brand}`;
    byId("visual-description").textContent = report.visualMatch.likelyImpersonation
      ? "The layout resembles a saved brand template, but this is not one of its official domains."
      : "Compared locally against fingerprints enrolled on this device.";
    byId("visual-score").textContent = `${Math.round(report.visualMatch.score * 100)}% similar`;
  }
}

function saveJson(): void {
  if (!currentReport) return;
  const safeName = currentReport.analysis.hostname.replace(/[^a-z0-9.-]/gi, "-");
  const blob = new Blob([JSON.stringify(currentReport, null, 2)], { type: "application/json" });
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = `phishlens-${safeName}-${currentReport.id}.json`;
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

byId("print-button").addEventListener("click", () => window.print());
byId("json-button").addEventListener("click", saveJson);
byId("history-button").addEventListener("click", () => void webext.tabs.create({ url: webext.runtime.getURL("history.html") }));

void webext.storage.local.get(STORAGE_KEYS.lastReport).then((stored) => {
  const report = stored[STORAGE_KEYS.lastReport] as StoredReport | undefined;
  if (report?.analysis) renderReport(report);
  else byId("empty-state").classList.remove("hidden");
});
