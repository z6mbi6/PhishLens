import { analyzePage } from "./analysis";
import type { AnalysisFinding, BehaviorIndicator, BehaviorKind } from "./analysis/types";
import {
  CredentialSubmissionGuard,
} from "./protection/credential-guard";
import {
  MESSAGE,
  type AnalyzePageMessage,
  type AnalyzePageResponse,
  type CredentialGuardMessage,
  type HighlightMessage,
} from "./shared/messages";
import { webext } from "./shared/browser";
import { fingerprintDomLayout } from "./vision";

declare global {
  interface Window {
    __phishlensLoaded?: boolean;
  }
}

const HIGHLIGHT_ATTRIBUTE = "data-phishlens-highlight";
const STYLE_ID = "phishlens-highlight-style";
const TOAST_ID = "phishlens-toast-host";

function ensureHighlightStyle(): void {
  if (document.getElementById(STYLE_ID)) return;
  const style = document.createElement("style");
  style.id = STYLE_ID;
  style.textContent = `
    [${HIGHLIGHT_ATTRIBUTE}] {
      outline: 3px solid #d95555 !important;
      outline-offset: 3px !important;
      box-shadow: 0 0 0 7px rgba(217, 85, 85, .16) !important;
      transition: outline-color .15s ease, box-shadow .15s ease !important;
    }
    [${HIGHLIGHT_ATTRIBUTE}="medium"], [${HIGHLIGHT_ATTRIBUTE}="low"] {
      outline-color: #e5a33f !important;
      box-shadow: 0 0 0 7px rgba(229, 163, 63, .16) !important;
    }
  `;
  (document.head ?? document.documentElement).append(style);
}

function clearHighlights(): void {
  document.querySelectorAll(`[${HIGHLIGHT_ATTRIBUTE}]`).forEach((element) => element.removeAttribute(HIGHLIGHT_ATTRIBUTE));
  document.getElementById(TOAST_ID)?.remove();
}

function showToast(count: number): void {
  document.getElementById(TOAST_ID)?.remove();
  const host = document.createElement("div");
  host.id = TOAST_ID;
  host.style.cssText = "all:initial;position:fixed;right:20px;bottom:20px;z-index:2147483647;pointer-events:none";
  const shadow = host.attachShadow({ mode: "closed" });
  const toast = document.createElement("div");
  toast.textContent = count
    ? `PhishLens highlighted ${count} visible clue${count === 1 ? "" : "s"}`
    : "PhishLens found no visible elements to highlight";
  toast.style.cssText = "font:600 12px/1.3 Inter,system-ui,sans-serif;color:#fff;background:#102a2a;border:1px solid rgba(255,255,255,.14);border-radius:10px;padding:11px 14px;box-shadow:0 8px 30px rgba(0,0,0,.2)";
  shadow.append(toast);
  document.documentElement.append(host);
  window.setTimeout(() => host.remove(), 3200);
}

function highlightFindings(findings: readonly AnalysisFinding[], requestedSelectors?: readonly string[]): number {
  ensureHighlightStyle();
  clearHighlights();
  const requested = requestedSelectors ? new Set(requestedSelectors) : undefined;
  let count = 0;
  for (const finding of findings) {
    const selector = finding.element?.selector;
    if (!selector || (requested && !requested.has(selector))) continue;
    try {
      const element = document.querySelector(selector);
      if (!(element instanceof HTMLElement) && !(element instanceof SVGElement)) continue;
      const rect = element.getBoundingClientRect();
      if (rect.width <= 1 || rect.height <= 1) continue;
      element.setAttribute(HIGHLIGHT_ATTRIBUTE, finding.severity);
      count += 1;
    } catch {
      // Selectors are best-effort references and may become stale as the page changes.
    }
  }
  showToast(count);
  return count;
}

let lastFindings: AnalysisFinding[] = [];
const behaviorIndicators: BehaviorIndicator[] = [];
const behaviorKinds = new Set<BehaviorKind>([
  "credential-read",
  "clipboard-read",
  "cross-origin-request",
  "dynamic-script",
  "forced-download",
  "navigation-loop",
  "popup-loop",
  "devtools-interference",
]);
const credentialGuard = new CredentialSubmissionGuard(document, window);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function safeBehaviorTarget(value: unknown): string | undefined {
  if (typeof value !== "string" || value.length > 300) return undefined;
  try {
    const parsed = new URL(value, window.location.href);
    return parsed.protocol === "http:" || parsed.protocol === "https:" ? `${parsed.origin}/` : undefined;
  } catch {
    return undefined;
  }
}

function acceptDeepScanEvent(event: MessageEvent): void {
  if (event.source !== window || event.origin !== window.location.origin || !isRecord(event.data)) return;
  if (event.data.channel !== "PHISHLENS_DEEP_SCAN_V1" || !isRecord(event.data.event)) return;
  const candidate = event.data.event;
  if (typeof candidate.kind !== "string" || !behaviorKinds.has(candidate.kind as BehaviorKind)) return;
  const targetUrl = safeBehaviorTarget(candidate.targetUrl);
  const detail = typeof candidate.detail === "string" && /^[a-z0-9-]{1,64}$/i.test(candidate.detail)
    ? candidate.detail
    : undefined;
  const indicator: BehaviorIndicator = {
    kind: candidate.kind as BehaviorKind,
    timestamp: Date.now(),
    ...(targetUrl ? { targetUrl } : {}),
    ...(detail ? { detail } : {}),
  };
  behaviorIndicators.push(indicator);
  if (behaviorIndicators.length > 120) behaviorIndicators.splice(0, behaviorIndicators.length - 120);
  void webext.runtime.sendMessage({ type: MESSAGE.deepEvent, indicator }).catch(() => undefined);
}

if (!window.__phishlensLoaded) {
  window.__phishlensLoaded = true;
  credentialGuard.install();
  window.addEventListener("message", acceptDeepScanEvent);
  webext.runtime.onMessage.addListener((message: unknown, sender, sendResponse) => {
    const request = message as AnalyzePageMessage | HighlightMessage | CredentialGuardMessage | { type?: string };
    if (sender.id !== webext.runtime.id) {
      sendResponse({ ok: false, error: "Untrusted message sender." });
      return false;
    }
    if (request.type === MESSAGE.credentialGuard) {
      sendResponse(credentialGuard.handleMessage(message));
      return false;
    }

    if (request.type === MESSAGE.analyze) {
      try {
        const analysis = analyzePage({
          url: window.location.href,
          document,
          metadata: (request as AnalyzePageMessage).metadata,
          behaviorIndicators,
          limits: { maxElements: 6000, maxInlineScripts: 100, maxCharactersPerScript: 80_000 }
        });
        lastFindings = analysis.findings;
        if ((request as AnalyzePageMessage).highlight) highlightFindings(lastFindings);
        const response: AnalyzePageResponse = {
          ok: true,
          result: analysis,
          layoutFingerprint: fingerprintDomLayout(document, { maxElements: 512 })
        };
        sendResponse(response);
      } catch (error) {
        credentialGuard.clear();
        const response: AnalyzePageResponse = {
          ok: false,
          error: error instanceof Error ? error.message : "The page could not be analyzed."
        };
        sendResponse(response);
      }
      return false;
    }

    if (request.type === MESSAGE.highlight) {
      const count = highlightFindings(lastFindings, (request as HighlightMessage).selectors);
      sendResponse({ ok: true, count });
      return false;
    }

    if (request.type === MESSAGE.clearHighlights) {
      clearHighlights();
      sendResponse({ ok: true });
      return false;
    }
    return false;
  });
}
