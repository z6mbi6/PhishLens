import type { BehaviorKind } from "../analysis/types";

declare global {
  interface Window {
    __phishlensDeepScanV1?: boolean;
  }
}

const CHANNEL = "PHISHLENS_DEEP_SCAN_V1";
const MAX_EVENTS = 120;
let eventCount = 0;
const lastEventAt = new Map<string, number>();

function safeOrigin(value: unknown): string | undefined {
  try {
    const raw = value instanceof Request ? value.url : String(value ?? "");
    if (!raw) return undefined;
    const parsed = new URL(raw, location.href);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return undefined;
    return `${parsed.origin}/`;
  } catch {
    return undefined;
  }
}

function emit(kind: BehaviorKind, target: unknown, detail: string): void {
  if (eventCount >= MAX_EVENTS) return;
  const targetUrl = safeOrigin(target);
  const key = `${kind}|${targetUrl ?? ""}|${detail}`;
  const now = Date.now();
  if (now - (lastEventAt.get(key) ?? 0) < 300) return;
  lastEventAt.set(key, now);
  eventCount += 1;
  window.postMessage({ channel: CHANNEL, event: { kind, targetUrl, detail } }, "*");
}

function isCrossOrigin(target: unknown): boolean {
  const origin = safeOrigin(target);
  return Boolean(origin && origin !== `${location.origin}/`);
}

function installFetchMonitor(): void {
  const original = window.fetch;
  if (typeof original !== "function") return;
  window.fetch = function phishLensFetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
    if (isCrossOrigin(input)) emit("cross-origin-request", input, "fetch");
    return original.call(this, input, init);
  };
}

function installXhrMonitor(): void {
  const original = XMLHttpRequest.prototype.open;
  XMLHttpRequest.prototype.open = function phishLensXhrOpen(
    this: XMLHttpRequest,
    method: string,
    url: string | URL,
    async = true,
    username?: string | null,
    password?: string | null,
  ): void {
    if (isCrossOrigin(url)) emit("cross-origin-request", url, `xhr-${method.toUpperCase().slice(0, 10)}`);
    Reflect.apply(original, this, [method, String(url), Boolean(async), username ?? null, password ?? null]);
  };
}

function installCredentialReadMonitor(): void {
  const descriptor = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value");
  if (!descriptor?.get || !descriptor.set || descriptor.configurable === false) return;
  try {
    Object.defineProperty(HTMLInputElement.prototype, "value", {
      configurable: descriptor.configurable,
      enumerable: descriptor.enumerable,
      get(this: HTMLInputElement): string {
        if (this.type.toLowerCase() === "password") emit("credential-read", location.origin, "password-value-read");
        return descriptor.get!.call(this) as string;
      },
      set(this: HTMLInputElement, value: string): void {
        descriptor.set!.call(this, value);
      },
    });
  } catch {
    // Some pages freeze DOM prototypes. The scan remains useful without this signal.
  }
}

function installClipboardMonitor(): void {
  const clipboard = navigator.clipboard as (Clipboard & { read?: () => Promise<ClipboardItems> }) | undefined;
  if (!clipboard) return;
  for (const method of ["read", "readText"] as const) {
    const original = clipboard[method];
    if (typeof original !== "function") continue;
    try {
      Object.defineProperty(clipboard, method, {
        configurable: true,
        value: function phishLensClipboardRead(...args: unknown[]) {
          emit("clipboard-read", location.origin, method);
          return Reflect.apply(original, clipboard, args);
        },
      });
    } catch {
      // Permission-backed browser objects may not allow method replacement.
    }
  }
}

function installPopupMonitor(): void {
  const original = window.open;
  if (typeof original !== "function") return;
  const openedAt: number[] = [];
  window.open = function phishLensWindowOpen(this: Window, ...args: Parameters<typeof window.open>): WindowProxy | null {
    const now = Date.now();
    openedAt.push(now);
    while (openedAt.length && now - (openedAt[0] ?? now) > 10_000) openedAt.shift();
    if (openedAt.length >= 3) emit("popup-loop", args[0], "three-popups-in-ten-seconds");
    return original.apply(this, args);
  } as typeof window.open;
}

function inspectForm(form: HTMLFormElement, detail: string): void {
  const destination = safeOrigin(form.action || location.href);
  if (destination && destination !== `${location.origin}/`) {
    const hasPassword = Boolean(form.querySelector('input[type="password"]'));
    emit("cross-origin-request", destination, hasPassword ? `${detail}-with-password` : detail);
  }
}

function installFormMonitor(): void {
  document.addEventListener("submit", (event) => {
    if (event.target instanceof HTMLFormElement) inspectForm(event.target, "form-submit");
  }, true);
  const originalSubmit = HTMLFormElement.prototype.submit;
  HTMLFormElement.prototype.submit = function phishLensFormSubmit(): void {
    inspectForm(this, "programmatic-form-submit");
    originalSubmit.call(this);
  };
}

function installDynamicContentMonitor(): void {
  const observer = new MutationObserver((records) => {
    for (const record of records) {
      for (const node of record.addedNodes) {
        if (!(node instanceof Element)) continue;
        const scripts = node.matches("script") ? [node] : Array.from(node.querySelectorAll("script"));
        for (const candidate of scripts) {
          if (!(candidate instanceof HTMLScriptElement)) continue;
          emit("dynamic-script", candidate.src || location.origin, candidate.src ? "external-script-added" : "inline-script-added");
        }
      }
    }
  });
  observer.observe(document.documentElement, { childList: true, subtree: true });

  const originalClick = HTMLAnchorElement.prototype.click;
  HTMLAnchorElement.prototype.click = function phishLensAnchorClick(): void {
    if (this.hasAttribute("download")) emit("forced-download", this.href, "programmatic-download-click");
    originalClick.call(this);
  };
}

if (!window.__phishlensDeepScanV1) {
  window.__phishlensDeepScanV1 = true;
  try { installFetchMonitor(); } catch { /* isolated signal failure */ }
  try { installXhrMonitor(); } catch { /* isolated signal failure */ }
  try { installCredentialReadMonitor(); } catch { /* isolated signal failure */ }
  try { installClipboardMonitor(); } catch { /* isolated signal failure */ }
  try { installPopupMonitor(); } catch { /* isolated signal failure */ }
  try { installFormMonitor(); } catch { /* isolated signal failure */ }
  try { installDynamicContentMonitor(); } catch { /* isolated signal failure */ }
  window.postMessage({ channel: CHANNEL, status: "armed" }, "*");
}
