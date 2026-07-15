import { webext } from "../shared/browser";
import { STORAGE_KEYS } from "../shared/messages";
import { getStoredReportHistory, type StoredReport } from "../shared/reports";

const byId = <T extends HTMLElement>(id: string): T => {
  const element = document.getElementById(id);
  if (!element) throw new Error(`Missing #${id}`);
  return element as T;
};

let reports: StoredReport[] = [];
const selected = new Set<string>();

function formatDate(value: string): string {
  return new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" }).format(new Date(value));
}

function updateSelection(): void {
  byId("selected-count").textContent = `${selected.size} / 2`;
  byId<HTMLButtonElement>("compare-button").disabled = selected.size !== 2;
  document.querySelectorAll<HTMLElement>(".history-row").forEach((row) => row.classList.toggle("selected", selected.has(row.dataset.id ?? "")));
}

function toggleReport(id: string): void {
  if (selected.has(id)) selected.delete(id);
  else if (selected.size < 2) selected.add(id);
  updateSelection();
}

function renderList(): void {
  const root = byId("history-list");
  root.replaceChildren();
  for (const report of reports) {
    const row = document.createElement("label");
    row.className = "history-row";
    row.dataset.id = report.id;
    const score = document.createElement("span");
    score.className = `mini-score ${report.analysis.level}`;
    score.textContent = String(report.analysis.score);
    const host = document.createElement("strong");
    host.textContent = report.analysis.hostname;
    const url = document.createElement("small");
    url.textContent = report.analysis.url;
    const meta = document.createElement("div");
    meta.className = "row-meta";
    meta.textContent = `${formatDate(report.analysis.analyzedAt)} · ${report.analysis.findings.length} findings`;
    const checkbox = document.createElement("input");
    checkbox.type = "checkbox";
    checkbox.checked = selected.has(report.id);
    checkbox.addEventListener("change", () => toggleReport(report.id));
    row.append(score, host, url, meta, checkbox);
    root.append(row);
  }
}

function metric(parent: HTMLElement, left: string, label: string, right: string): void {
  const row = document.createElement("div");
  row.className = "metric-row";
  const leftValue = document.createElement("b");
  leftValue.textContent = left;
  const name = document.createElement("span");
  name.textContent = label;
  const rightValue = document.createElement("b");
  rightValue.textContent = right;
  row.append(leftValue, name, rightValue);
  parent.append(row);
}

function uniqueTitles(report: StoredReport, other: StoredReport): string[] {
  const otherIds = new Set(other.analysis.findings.map((finding) => finding.id));
  return report.analysis.findings.filter((finding) => !otherIds.has(finding.id)).map((finding) => finding.title).slice(0, 8);
}

function evidenceBox(parent: HTMLElement, heading: string, items: string[]): void {
  const box = document.createElement("div");
  box.className = "evidence-box";
  const title = document.createElement("h4");
  title.textContent = heading;
  const list = document.createElement("ul");
  const values = items.length ? items : ["No unique findings"];
  for (const value of values) {
    const item = document.createElement("li");
    item.textContent = value;
    list.append(item);
  }
  box.append(title, list);
  parent.append(box);
}

function compareReports(): void {
  const chosen = reports
    .filter((report) => selected.has(report.id))
    .sort((left, right) => new Date(left.analysis.analyzedAt).getTime() - new Date(right.analysis.analyzedAt).getTime());
  const [left, right] = chosen;
  if (!left || !right) return;
  const root = byId("detail-panel");
  root.replaceChildren();
  const head = document.createElement("div");
  head.className = "comparison-head";
  const leftSite = document.createElement("div");
  leftSite.className = "compare-site";
  const leftHost = document.createElement("strong"); leftHost.textContent = left.analysis.hostname;
  const leftDate = document.createElement("small"); leftDate.textContent = formatDate(left.analysis.analyzedAt);
  leftSite.append(leftHost, leftDate);
  const change = document.createElement("div"); change.className = "score-change";
  const delta = right.analysis.score - left.analysis.score;
  const deltaValue = document.createElement("strong"); deltaValue.textContent = `${delta > 0 ? "+" : ""}${delta}`;
  const deltaLabel = document.createElement("span"); deltaLabel.textContent = "score change";
  change.append(deltaValue, deltaLabel);
  const rightSite = document.createElement("div"); rightSite.className = "compare-site";
  const rightHost = document.createElement("strong"); rightHost.textContent = right.analysis.hostname;
  const rightDate = document.createElement("small"); rightDate.textContent = formatDate(right.analysis.analyzedAt);
  rightSite.append(rightHost, rightDate);
  head.append(leftSite, change, rightSite);
  root.append(head);
  const metrics = document.createElement("section"); metrics.className = "compare-section";
  const metricsTitle = document.createElement("h3"); metricsTitle.textContent = "Scan comparison"; metrics.append(metricsTitle);
  metric(metrics, String(left.analysis.score), "Risk score", String(right.analysis.score));
  metric(metrics, left.analysis.level, "Risk level", right.analysis.level);
  metric(metrics, String(left.analysis.findings.length), "Findings", String(right.analysis.findings.length));
  metric(metrics, String(left.analysis.diagnostics.elementsInspected), "Elements", String(right.analysis.diagnostics.elementsInspected));
  metric(metrics, String(left.analysis.diagnostics.behaviorIndicatorsObserved ?? 0), "Runtime events", String(right.analysis.diagnostics.behaviorIndicatorsObserved ?? 0));
  metric(
    metrics,
    `${left.coverage?.filter((item) => item.status === "available").length ?? 0}/${left.coverage?.length ?? 0}`,
    "Available checks",
    `${right.coverage?.filter((item) => item.status === "available").length ?? 0}/${right.coverage?.length ?? 0}`
  );
  root.append(metrics);
  const evidence = document.createElement("section"); evidence.className = "compare-section";
  const evidenceTitle = document.createElement("h3"); evidenceTitle.textContent = "Unique evidence";
  const columns = document.createElement("div"); columns.className = "evidence-columns";
  evidenceBox(columns, "Only in earlier scan", uniqueTitles(left, right));
  evidenceBox(columns, "Only in later scan", uniqueTitles(right, left));
  evidence.append(evidenceTitle, columns);
  root.append(evidence);
  const open = document.createElement("button");
  open.className = "primary open-report";
  open.textContent = "Open later investigation report";
  open.addEventListener("click", () => void webext.storage.local.set({ [STORAGE_KEYS.lastReport]: right }).then(() => webext.tabs.create({ url: webext.runtime.getURL("report.html") })));
  root.append(open);
}

byId("compare-button").addEventListener("click", compareReports);
byId("clear-button").addEventListener("click", () => {
  if (!window.confirm("Delete all locally saved PhishLens investigation history?")) return;
  void webext.storage.local.remove(STORAGE_KEYS.reportHistory).then(() => {
    reports = [];
    selected.clear();
    byId("history-layout").classList.add("hidden");
    byId("empty-state").classList.remove("hidden");
    byId("history-count").textContent = "0";
  });
});

void getStoredReportHistory().then((history) => {
  reports = history;
  byId("history-count").textContent = String(reports.length);
  byId(reports.length ? "history-layout" : "empty-state").classList.remove("hidden");
  renderList();
});
