import type { PageAnalysisResult } from "../analysis/types";
import type { BrandMatch, PageBrandMatch } from "../vision";
import { webext } from "./browser";
import { STORAGE_KEYS } from "./messages";

export type CoverageStatus = "available" | "limited" | "disabled" | "unavailable";

export interface ScanCoverageItem {
  id: "page" | "domain-age" | "redirects" | "tls" | "runtime" | "threat-intel" | "visual";
  label: string;
  status: CoverageStatus;
  detail: string;
}

export interface StoredReport {
  id: string;
  analysis: PageAnalysisResult;
  visualMatch?: BrandMatch | PageBrandMatch;
  coverage?: ScanCoverageItem[];
}

export const MAX_REPORT_HISTORY = 50;

export async function saveStoredReport(report: StoredReport, includeInHistory: boolean): Promise<void> {
  const update: Record<string, unknown> = { [STORAGE_KEYS.lastReport]: report };
  if (includeInHistory) {
    const stored = await webext.storage.local.get(STORAGE_KEYS.reportHistory);
    const current = Array.isArray(stored[STORAGE_KEYS.reportHistory])
      ? stored[STORAGE_KEYS.reportHistory] as StoredReport[]
      : [];
    update[STORAGE_KEYS.reportHistory] = [report, ...current.filter((item) => item.id !== report.id)].slice(0, MAX_REPORT_HISTORY);
  }
  await webext.storage.local.set(update);
}

export async function getStoredReportHistory(): Promise<StoredReport[]> {
  const stored = await webext.storage.local.get(STORAGE_KEYS.reportHistory);
  return Array.isArray(stored[STORAGE_KEYS.reportHistory])
    ? stored[STORAGE_KEYS.reportHistory] as StoredReport[]
    : [];
}
