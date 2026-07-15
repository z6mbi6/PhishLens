import { DEFAULT_KNOWN_BRANDS } from "../analysis/brands";
import type { AnalysisFinding } from "../analysis/types";
import { getRegistrableDomain, normalizeHostname } from "../analysis/url";
import {
  MESSAGE,
  type ClearCredentialGuardMessage,
  type CredentialGuardMessage,
  type CredentialGuardResponse,
  type CredentialGuardSignal,
  type ReplaceCredentialGuardMessage,
} from "../shared/messages";

export const CREDENTIAL_GUARD_HOST_ATTRIBUTE = "data-phishlens-credential-guard";

/**
 * Calling HTMLFormElement.prototype.submit() does not emit a submit event.
 * An isolated-world content script cannot safely replace a MAIN-world native
 * method, so this guard covers user and requestSubmit() submission paths only.
 */
export const CREDENTIAL_GUARD_LIMITATION =
  "Native form.submit() calls do not emit submit events and cannot be blocked by the isolated-world guard.";

const STATIC_BRAND_FINDING_PREFIXES = [
  "domain.lookalike:",
  "domain.brand-in-subdomain:",
  "domain.brand-with-extra-words:",
] as const;

const MAX_SCANNED_URL_LENGTH = 4_096;
const MAX_SIGNALS = 6;
const DEFAULT_ALLOWANCE_TTL_MS = 12_000;
const DEFAULT_NAVIGATION_POLL_MS = 500;

type ContentWindow = Window & typeof globalThis;

interface GuardState {
  scannedUrl: string;
  signals: readonly CredentialGuardSignal[];
}

interface AllowOnceState {
  form: HTMLFormElement;
  actionKey: string;
  expiresAt: number;
}

interface PendingSubmission {
  form: HTMLFormElement;
  action: SafeFormAction;
  submitter: HTMLElement | null;
  view: CredentialConfirmationView;
}

export interface SafeFormAction {
  valid: boolean;
  url?: string;
  hostname?: string;
  registrableDomain?: string;
  sameRegistrableDomain: boolean;
  method: string;
  key: string;
}

export interface CredentialConfirmationModel {
  reason: string;
  actionDescription: string;
  officialUrl?: string;
}

export interface CredentialConfirmationView {
  host: HTMLElement;
  dialog: HTMLElement;
  cancelButton: HTMLButtonElement;
  allowButton: HTMLButtonElement;
  officialButton?: HTMLButtonElement;
  destroy(): void;
}

export interface CredentialConfirmationCallbacks {
  cancel(): void;
  allowOnce(): void;
  openOfficialSite?(url: string): void;
}

export interface CredentialSubmissionGuardOptions {
  now?: () => number;
  allowanceTtlMs?: number;
  navigationPollMs?: number;
  requestSubmit?: (form: HTMLFormElement, submitter: HTMLElement | null) => void;
  openOfficialSite?: (url: string) => void;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function documentUrl(value: string): string | null {
  if (value.length > MAX_SCANNED_URL_LENGTH) return null;
  try {
    const parsed = new URL(value);
    return parsed.protocol === "http:" || parsed.protocol === "https:" ? parsed.href : null;
  } catch {
    return null;
  }
}

function safeOfficialUrl(value: unknown): string | undefined {
  if (typeof value !== "string" || value.length > 1_024) return undefined;
  try {
    const parsed = new URL(value);
    if (parsed.protocol !== "https:" || parsed.username || parsed.password || !parsed.hostname) return undefined;
    parsed.hash = "";
    return parsed.href;
  } catch {
    return undefined;
  }
}

function safeBrand(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const brand = value.trim();
  return brand.length >= 1 && brand.length <= 80 && /^[\p{L}\p{N} .&'’-]+$/u.test(brand) ? brand : null;
}

function validateSignal(value: unknown, currentHostname: string): CredentialGuardSignal | null {
  if (!isRecord(value) || typeof value.kind !== "string") return null;
  if (value.kind === "trusted-exact-threat-match") {
    if (
      value.exact !== true ||
      value.checkedLocally !== true ||
      value.signatureVerified !== true ||
      typeof value.hostname !== "string" ||
      normalizeHostname(value.hostname) !== currentHostname
    ) return null;
    return {
      kind: "trusted-exact-threat-match",
      hostname: currentHostname,
      exact: true,
      checkedLocally: true,
      signatureVerified: true,
    };
  }

  if (value.kind !== "brand-impersonation") return null;
  const brand = safeBrand(value.brand);
  if (!brand || (value.source !== "static-lookalike-login" && value.source !== "visual-login")) return null;
  const officialUrl = value.officialUrl === undefined ? undefined : safeOfficialUrl(value.officialUrl);
  if (value.officialUrl !== undefined && !officialUrl) return null;
  return {
    kind: "brand-impersonation",
    brand,
    source: value.source,
    ...(officialUrl ? { officialUrl } : {}),
  };
}

export function validateCredentialGuardMessage(
  value: unknown,
  currentUrl: string,
): CredentialGuardMessage | null {
  if (!isRecord(value) || value.type !== MESSAGE.credentialGuard) return null;
  if (value.command === "clear") {
    return { type: MESSAGE.credentialGuard, command: "clear" };
  }
  if (
    value.command !== "replace" ||
    typeof value.scannedUrl !== "string" ||
    !Array.isArray(value.signals) ||
    value.signals.length < 1 ||
    value.signals.length > MAX_SIGNALS
  ) return null;

  const scannedUrl = documentUrl(value.scannedUrl);
  const activeUrl = documentUrl(currentUrl);
  if (!scannedUrl || !activeUrl || scannedUrl !== activeUrl) return null;
  const currentHostname = normalizeHostname(new URL(activeUrl).hostname);
  const signals: CredentialGuardSignal[] = [];
  for (const candidate of value.signals) {
    const signal = validateSignal(candidate, currentHostname);
    if (!signal) return null;
    const key = signal.kind === "trusted-exact-threat-match"
      ? `${signal.kind}:${signal.hostname}`
      : `${signal.kind}:${signal.source}:${signal.brand.toLowerCase()}`;
    if (!signals.some((item) => {
      const itemKey = item.kind === "trusted-exact-threat-match"
        ? `${item.kind}:${item.hostname}`
        : `${item.kind}:${item.source}:${item.brand.toLowerCase()}`;
      return itemKey === key;
    })) signals.push(signal);
  }
  return { type: MESSAGE.credentialGuard, command: "replace", scannedUrl, signals };
}

function officialUrlForBrand(brand: string): string | undefined {
  const known = DEFAULT_KNOWN_BRANDS.find((item) => item.name.toLowerCase() === brand.toLowerCase());
  const domain = known?.domains[0];
  return domain ? `https://${domain}/` : undefined;
}

function findingBrand(finding: AnalysisFinding): string | null {
  return safeBrand(finding.evidence?.brand);
}

/** Convert only deterministic scan evidence into an arm/clear command. */
export function deriveCredentialGuardMessage(
  findings: readonly AnalysisFinding[],
  currentUrl: string,
): CredentialGuardMessage {
  const scannedUrl = documentUrl(currentUrl);
  if (!scannedUrl) return { type: MESSAGE.credentialGuard, command: "clear" };
  const currentHostname = normalizeHostname(new URL(scannedUrl).hostname);
  const signals: CredentialGuardSignal[] = [];

  const exactThreat = findings.some((finding) =>
    finding.id === "threat-intel.local-match:hostname" &&
    finding.evidence?.matchedScope === "hostname" &&
    finding.evidence?.checkedLocally === true &&
    finding.evidence?.signatureVerified === true
  );
  if (exactThreat) {
    signals.push({
      kind: "trusted-exact-threat-match",
      hostname: currentHostname,
      exact: true,
      checkedLocally: true,
      signatureVerified: true,
    });
  }

  const hasLogin = findings.some((finding) => finding.id.startsWith("form.login:"));
  if (hasLogin) {
    for (const finding of findings) {
      const isStatic = STATIC_BRAND_FINDING_PREFIXES.some((prefix) => finding.id.startsWith(prefix));
      const isVisual = finding.id.startsWith("visual.impersonation:");
      if (!isStatic && !isVisual) continue;
      const brand = findingBrand(finding);
      if (!brand) continue;
      const source: "static-lookalike-login" | "visual-login" = isVisual
        ? "visual-login"
        : "static-lookalike-login";
      if (signals.some((signal) => signal.kind === "brand-impersonation" && signal.brand === brand && signal.source === source)) {
        continue;
      }
      const officialUrl = officialUrlForBrand(brand);
      signals.push({
        kind: "brand-impersonation",
        brand,
        source,
        ...(officialUrl ? { officialUrl } : {}),
      });
      if (signals.length >= MAX_SIGNALS) break;
    }
  }

  return signals.length
    ? { type: MESSAGE.credentialGuard, command: "replace", scannedUrl, signals }
    : { type: MESSAGE.credentialGuard, command: "clear" };
}

export function parseSafeFormAction(
  form: HTMLFormElement,
  pageUrl: string,
  submitter: HTMLElement | null = null,
): SafeFormAction {
  const ownsSubmitter = submitter instanceof HTMLButtonElement || submitter instanceof HTMLInputElement
    ? submitter.form === form
    : false;
  const typedSubmitter = ownsSubmitter ? submitter as HTMLButtonElement | HTMLInputElement : null;
  const rawAction = (typedSubmitter?.getAttribute("formaction") ?? null)?.trim()
    ?? form.getAttribute("action")?.trim()
    ?? "";
  const rawMethod = (typedSubmitter?.getAttribute("formmethod") ?? null)?.trim()
    ?? form.getAttribute("method")?.trim()
    ?? "get";
  const method = rawMethod.toUpperCase().slice(0, 12);
  const page = documentUrl(pageUrl);
  if (!page) return { valid: false, sameRegistrableDomain: false, method, key: `invalid|${method}` };

  try {
    const parsed = new URL(rawAction || page, page);
    if ((parsed.protocol !== "http:" && parsed.protocol !== "https:") || parsed.username || parsed.password) {
      return { valid: false, sameRegistrableDomain: false, method, key: `invalid|${method}|${rawAction.slice(0, 256)}` };
    }
    parsed.hash = "";
    const pageHost = new URL(page).hostname;
    const registrableDomain = getRegistrableDomain(parsed.hostname);
    const pageDomain = getRegistrableDomain(pageHost);
    const sameRegistrableDomain = Boolean(
      registrableDomain && pageDomain && registrableDomain === pageDomain,
    );
    return {
      valid: true,
      url: parsed.href,
      hostname: normalizeHostname(parsed.hostname),
      registrableDomain,
      sameRegistrableDomain,
      method,
      key: `${method}|${parsed.href}`,
    };
  } catch {
    return { valid: false, sameRegistrableDomain: false, method, key: `invalid|${method}|${rawAction.slice(0, 256)}` };
  }
}

function addText(parent: Element, tag: string, text: string, className?: string): HTMLElement {
  const element = parent.ownerDocument.createElement(tag);
  element.textContent = text;
  if (className) element.className = className;
  parent.append(element);
  return element;
}

export function createCredentialConfirmation(
  document: Document,
  model: CredentialConfirmationModel,
  callbacks: CredentialConfirmationCallbacks,
): CredentialConfirmationView {
  const host = document.createElement("div");
  host.setAttribute(CREDENTIAL_GUARD_HOST_ATTRIBUTE, "");
  host.style.cssText = "all:initial;position:fixed;inset:0;z-index:2147483647;display:block";
  const shadow = host.attachShadow({ mode: "closed" });
  const style = document.createElement("style");
  style.textContent = `
    :host{all:initial}*{box-sizing:border-box}.backdrop{position:fixed;inset:0;display:grid;place-items:center;padding:20px;background:rgba(5,18,18,.58);font-family:Inter,ui-sans-serif,system-ui,-apple-system,sans-serif;color:#142f2f}
    .dialog{width:min(480px,100%);border:1px solid #d9e2df;border-radius:16px;background:#fff;box-shadow:0 24px 70px rgba(0,0,0,.32);padding:22px;outline:none}.eyebrow{margin:0 0 8px;color:#a94740;font-size:11px;font-weight:800;letter-spacing:.08em;text-transform:uppercase}
    h2{margin:0;font-size:21px;line-height:1.25}p{margin:10px 0 0;color:#526a66;font-size:14px;line-height:1.5}.actions{display:flex;flex-wrap:wrap;justify-content:flex-end;gap:9px;margin-top:20px}button{min-height:40px;border:1px solid #bccbc7;border-radius:9px;background:#fff;color:#183a37;padding:8px 14px;font:700 13px/1.2 inherit;cursor:pointer}button:hover,button:focus-visible{outline:3px solid rgba(37,112,101,.24);outline-offset:1px}.allow{border-color:#a94740;color:#8d302b}.official{margin-right:auto;border-color:#447a70;background:#edf5f2}`;

  const backdrop = document.createElement("div");
  backdrop.className = "backdrop";
  const dialog = document.createElement("section");
  dialog.className = "dialog";
  dialog.setAttribute("role", "alertdialog");
  dialog.setAttribute("aria-modal", "true");
  dialog.setAttribute("aria-labelledby", "phishlens-guard-title");
  dialog.setAttribute("aria-describedby", "phishlens-guard-description");
  dialog.tabIndex = -1;
  addText(dialog, "p", "PhishLens submission check", "eyebrow");
  const title = addText(dialog, "h2", "Pause before sending this password");
  title.id = "phishlens-guard-title";
  const description = addText(dialog, "p", `${model.reason} ${model.actionDescription}`);
  description.id = "phishlens-guard-description";
  const actions = document.createElement("div");
  actions.className = "actions";

  let officialButton: HTMLButtonElement | undefined;
  if (model.officialUrl && callbacks.openOfficialSite) {
    officialButton = document.createElement("button");
    officialButton.type = "button";
    officialButton.className = "official";
    officialButton.textContent = "Open official site";
    officialButton.addEventListener("click", () => callbacks.openOfficialSite?.(model.officialUrl!));
    actions.append(officialButton);
  }
  const cancelButton = document.createElement("button");
  cancelButton.type = "button";
  cancelButton.textContent = "Cancel";
  cancelButton.addEventListener("click", callbacks.cancel);
  const allowButton = document.createElement("button");
  allowButton.type = "button";
  allowButton.className = "allow";
  allowButton.textContent = "Allow once";
  allowButton.addEventListener("click", callbacks.allowOnce);
  actions.append(cancelButton, allowButton);
  dialog.append(actions);
  backdrop.append(dialog);
  shadow.append(style, backdrop);
  document.documentElement.append(host);

  const focusable = [officialButton, cancelButton, allowButton].filter((item): item is HTMLButtonElement => Boolean(item));
  const onKeyDown = (event: KeyboardEvent): void => {
    if (event.key === "Escape") {
      event.preventDefault();
      event.stopPropagation();
      callbacks.cancel();
      return;
    }
    if (event.key !== "Tab" || focusable.length < 2) return;
    const activeIndex = focusable.indexOf(shadow.activeElement as HTMLButtonElement);
    const nextIndex = event.shiftKey
      ? (activeIndex <= 0 ? focusable.length - 1 : activeIndex - 1)
      : (activeIndex >= focusable.length - 1 ? 0 : activeIndex + 1);
    event.preventDefault();
    focusable[nextIndex]?.focus();
  };
  dialog.addEventListener("keydown", onKeyDown);
  (document.defaultView ?? window).queueMicrotask(() => cancelButton.focus());

  return {
    host,
    dialog,
    cancelButton,
    allowButton,
    ...(officialButton ? { officialButton } : {}),
    destroy(): void {
      dialog.removeEventListener("keydown", onKeyDown);
      host.remove();
    },
  };
}

function submitterFromEvent(event: Event, form: HTMLFormElement): HTMLElement | null {
  const candidate = "submitter" in event ? (event as SubmitEvent).submitter : null;
  if (!(candidate instanceof HTMLElement)) return null;
  if (candidate instanceof HTMLButtonElement && candidate.form === form) return candidate;
  if (candidate instanceof HTMLInputElement && candidate.form === form && ["submit", "image"].includes(candidate.type)) {
    return candidate;
  }
  return null;
}

function modelFor(state: GuardState, action: SafeFormAction): CredentialConfirmationModel {
  const threat = state.signals.find((signal) => signal.kind === "trusted-exact-threat-match");
  const brand = state.signals.find((signal): signal is Extract<CredentialGuardSignal, { kind: "brand-impersonation" }> =>
    signal.kind === "brand-impersonation"
  );
  const reason = threat
    ? "The scanned hostname exactly matched a signed local phishing-intelligence entry."
    : brand
      ? `The scan found evidence that this page may be impersonating ${brand.brand}.`
      : "The scan found deterministic impersonation evidence on this page.";
  const actionDescription = !action.valid
    ? "The form destination cannot be safely interpreted."
    : action.sameRegistrableDomain
      ? `The form would submit to ${action.registrableDomain}.`
      : `The form would send the submission to ${action.registrableDomain}, a different registered domain.`;
  return {
    reason,
    actionDescription,
    ...(brand?.officialUrl ? { officialUrl: brand.officialUrl } : {}),
  };
}

export class CredentialSubmissionGuard {
  private readonly now: () => number;
  private readonly allowanceTtlMs: number;
  private readonly navigationPollMs: number;
  private readonly requestSubmit: (form: HTMLFormElement, submitter: HTMLElement | null) => void;
  private readonly openOfficialSite: (url: string) => void;
  private installed = false;
  private state: GuardState | null = null;
  private allowOnce: AllowOnceState | null = null;
  private pending: PendingSubmission | null = null;
  private navigationTimer: number | null = null;
  private readonly navigationTarget: EventTarget | null;

  constructor(
    private readonly document: Document,
    private readonly window: ContentWindow,
    options: CredentialSubmissionGuardOptions = {},
  ) {
    this.now = options.now ?? (() => Date.now());
    this.allowanceTtlMs = Math.min(30_000, Math.max(1_000, options.allowanceTtlMs ?? DEFAULT_ALLOWANCE_TTL_MS));
    this.navigationPollMs = Math.min(5_000, Math.max(100, options.navigationPollMs ?? DEFAULT_NAVIGATION_POLL_MS));
    this.requestSubmit = options.requestSubmit ?? ((form, submitter) => {
      const nativeRequestSubmit = HTMLFormElement.prototype.requestSubmit;
      Reflect.apply(nativeRequestSubmit, form, submitter ? [submitter] : []);
    });
    this.openOfficialSite = options.openOfficialSite ?? ((url) => {
      this.window.open(url, "_blank", "noopener,noreferrer");
    });
    this.navigationTarget = (this.window as unknown as { navigation?: EventTarget }).navigation ?? null;
  }

  private readonly onSubmit = (event: Event): void => {
    if (!this.state) return;
    const currentUrl = documentUrl(this.window.location.href);
    if (!currentUrl || currentUrl !== this.state.scannedUrl) {
      this.clear();
      return;
    }
    if (!(event.target instanceof HTMLFormElement)) return;
    const form = event.target;
    if (!form.querySelector('input[type="password" i]')) return;
    const submitter = submitterFromEvent(event, form);
    const action = parseSafeFormAction(form, currentUrl, submitter);
    if (this.allowOnce) {
      if (this.allowOnce.expiresAt < this.now()) {
        this.allowOnce = null;
      } else if (this.allowOnce.form === form && this.allowOnce.actionKey === action.key) {
        this.allowOnce = null;
        return;
      }
    }

    event.preventDefault();
    event.stopImmediatePropagation();
    if (this.pending?.form === form && this.pending.action.key === action.key) return;
    this.presentConfirmation(form, action, submitter);
  };

  private readonly onNavigation = (): void => this.clear();

  install(): void {
    if (this.installed) return;
    this.installed = true;
    this.document.addEventListener("submit", this.onSubmit, true);
    this.window.addEventListener("pagehide", this.onNavigation);
    this.window.addEventListener("popstate", this.onNavigation);
    this.window.addEventListener("hashchange", this.onNavigation);
    this.navigationTarget?.addEventListener("navigate", this.onNavigation);
  }

  uninstall(): void {
    if (!this.installed) return;
    this.clear();
    this.installed = false;
    this.document.removeEventListener("submit", this.onSubmit, true);
    this.window.removeEventListener("pagehide", this.onNavigation);
    this.window.removeEventListener("popstate", this.onNavigation);
    this.window.removeEventListener("hashchange", this.onNavigation);
    this.navigationTarget?.removeEventListener("navigate", this.onNavigation);
  }

  handleMessage(value: unknown): CredentialGuardResponse {
    const message = validateCredentialGuardMessage(value, this.window.location.href);
    if (!message) return { ok: false, armed: this.isArmed(), error: "Invalid credential-guard message." };
    if (message.command === "clear") {
      this.clear();
      return { ok: true, armed: false };
    }
    this.replace(message);
    return { ok: true, armed: true };
  }

  private replace(message: ReplaceCredentialGuardMessage): void {
    this.clear();
    this.state = { scannedUrl: message.scannedUrl, signals: [...message.signals] };
    this.navigationTimer = this.window.setInterval(() => {
      if (this.state && documentUrl(this.window.location.href) !== this.state.scannedUrl) this.clear();
    }, this.navigationPollMs);
  }

  clear(): void {
    this.pending?.view.destroy();
    this.pending = null;
    this.allowOnce = null;
    this.state = null;
    if (this.navigationTimer !== null) {
      this.window.clearInterval(this.navigationTimer);
      this.navigationTimer = null;
    }
  }

  isArmed(): boolean {
    return this.state !== null;
  }

  hasPendingConfirmation(): boolean {
    return this.pending !== null;
  }

  cancelPending(): void {
    const pending = this.pending;
    if (!pending) return;
    pending.view.destroy();
    this.pending = null;
    pending.submitter?.focus();
  }

  allowPendingOnce(): void {
    const pending = this.pending;
    if (!pending || !this.state) return;
    const currentAction = parseSafeFormAction(pending.form, this.window.location.href, pending.submitter);
    if (currentAction.key !== pending.action.key) {
      const { form, submitter } = pending;
      pending.view.destroy();
      this.pending = null;
      this.presentConfirmation(form, currentAction, submitter);
      return;
    }

    pending.view.destroy();
    this.pending = null;
    this.allowOnce = {
      form: pending.form,
      actionKey: pending.action.key,
      expiresAt: this.now() + this.allowanceTtlMs,
    };
    try {
      this.requestSubmit(pending.form, pending.submitter);
    } catch {
      this.allowOnce = null;
      this.presentConfirmation(pending.form, currentAction, pending.submitter);
    }
  }

  private presentConfirmation(
    form: HTMLFormElement,
    action: SafeFormAction,
    submitter: HTMLElement | null,
  ): void {
    if (!this.state) return;
    this.pending?.view.destroy();
    const model = modelFor(this.state, action);
    const view = createCredentialConfirmation(this.document, model, {
      cancel: () => this.cancelPending(),
      allowOnce: () => this.allowPendingOnce(),
      ...(model.officialUrl ? {
        openOfficialSite: (url: string) => {
          this.openOfficialSite(url);
          this.cancelPending();
        },
      } : {}),
    });
    this.pending = { form, action, submitter, view };
  }
}
