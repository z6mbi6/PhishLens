import type { RedirectHop, RedirectMetadata } from "../analysis/types";

interface NavigationDetails {
  tabId: number;
  frameId: number;
  url: string;
  transitionQualifiers?: string[];
}

interface ServerRedirectDetails {
  tabId: number;
  frameId: number;
  url: string;
  redirectUrl: string;
  statusCode?: number;
  method?: string;
}

interface TabRemovedDetails {
  tabId: number;
}

interface BrowserEvent<Listener extends (...args: never[]) => unknown> {
  addListener(listener: Listener, ...args: unknown[]): void;
  removeListener?(listener: Listener): void;
}

export interface RedirectObservationApis {
  webNavigation?: {
    onBeforeNavigate?: BrowserEvent<(details: NavigationDetails) => void>;
    onCommitted?: BrowserEvent<(details: NavigationDetails) => void>;
    onHistoryStateUpdated?: BrowserEvent<(details: NavigationDetails) => void>;
  };
  webRequest?: {
    onBeforeRedirect?: BrowserEvent<(details: ServerRedirectDetails) => void>;
  };
  tabs?: {
    onRemoved?: BrowserEvent<(tabId: number) => void>;
  };
}

interface NavigationState {
  initialUrl: string;
  hops: RedirectHop[];
  updatedAt: number;
}

export interface RedirectObserverOptions {
  maxHops?: number;
  staleAfterMs?: number;
  now?: () => number;
}

export interface InstalledRedirectObserver {
  observer: RedirectObserver;
  dispose(): void;
}

/**
 * Keep useful navigation identity while dropping credentials, query values,
 * and fragments that may contain private tokens. Non-web URLs are ignored.
 */
export function sanitizeObservedUrl(value: string): string | undefined {
  try {
    const parsed = new URL(value);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return undefined;
    parsed.username = "";
    parsed.password = "";
    parsed.search = "";
    parsed.hash = "";
    return parsed.toString();
  } catch {
    return undefined;
  }
}

function sourceFromQualifiers(qualifiers: string[] | undefined): RedirectHop["source"] {
  if (qualifiers?.includes("server_redirect")) return "server";
  if (qualifiers?.includes("client_redirect")) return "javascript";
  return "unknown";
}

export class RedirectObserver {
  readonly #states = new Map<number, NavigationState>();
  readonly #maxHops: number;
  readonly #staleAfterMs: number;
  readonly #now: () => number;

  constructor(options: RedirectObserverOptions = {}) {
    this.#maxHops = Math.max(2, Math.min(options.maxHops ?? 12, 50));
    this.#staleAfterMs = Math.max(1_000, options.staleAfterMs ?? 90_000);
    this.#now = options.now ?? Date.now;
  }

  begin(tabId: number, url: string): void {
    const safeUrl = sanitizeObservedUrl(url);
    if (!safeUrl || tabId < 0) return;
    this.#states.set(tabId, {
      initialUrl: safeUrl,
      hops: [{ url: safeUrl, source: "unknown" }],
      updatedAt: this.#now()
    });
  }

  record(tabId: number, url: string, hop: Omit<RedirectHop, "url"> = {}): void {
    const safeUrl = sanitizeObservedUrl(url);
    if (!safeUrl || tabId < 0) return;
    const now = this.#now();
    let state = this.#states.get(tabId);
    if (!state || now - state.updatedAt > this.#staleAfterMs) {
      this.begin(tabId, safeUrl);
      state = this.#states.get(tabId);
    }
    if (!state) return;

    const previous = state.hops.at(-1);
    if (previous?.url === safeUrl) {
      if (hop.statusCode !== undefined) previous.statusCode = hop.statusCode;
      if (hop.method !== undefined) previous.method = hop.method;
      if (hop.source !== undefined && hop.source !== "unknown") previous.source = hop.source;
    } else {
      state.hops.push({ url: safeUrl, ...hop });
    }
    if (state.hops.length > this.#maxHops) {
      state.hops = [state.hops[0]!, ...state.hops.slice(-(this.#maxHops - 1))];
    }
    state.updatedAt = now;
  }

  recordServerRedirect(details: ServerRedirectDetails): void {
    if (details.frameId !== 0 || details.tabId < 0) return;
    this.record(details.tabId, details.url, {
      source: "server",
      statusCode: details.statusCode,
      method: details.method
    });
    this.record(details.tabId, details.redirectUrl, { source: "server" });
  }

  metadata(tabId: number | undefined, fallbackUrl: string): RedirectMetadata {
    const safeFallback = sanitizeObservedUrl(fallbackUrl) ?? fallbackUrl;
    const state = tabId === undefined ? undefined : this.#states.get(tabId);
    const fresh = state && this.#now() - state.updatedAt <= this.#staleAfterMs ? state : undefined;
    if (tabId !== undefined && state && !fresh) this.#states.delete(tabId);
    const hops = fresh?.hops.length
      ? fresh.hops.map((hop) => ({ ...hop }))
      : [{ url: safeFallback, source: "unknown" as const }];
    return {
      initialUrl: fresh?.initialUrl ?? safeFallback,
      finalUrl: hops.at(-1)?.url ?? safeFallback,
      hops
    };
  }

  forget(tabId: number): void {
    this.#states.delete(tabId);
  }
}

/**
 * Attach browser listeners when present. webNavigation provides the portable
 * baseline; Firefox/Chromium webRequest.onBeforeRedirect enriches server hops.
 */
export function installRedirectObserver(
  apis: RedirectObservationApis,
  observer = new RedirectObserver()
): InstalledRedirectObserver {
  const removers: Array<() => void> = [];

  const attach = <Listener extends (...args: never[]) => unknown>(
    event: BrowserEvent<Listener> | undefined,
    listener: Listener,
    ...registrationArgs: unknown[]
  ): void => {
    if (!event?.addListener) return;
    event.addListener(listener, ...registrationArgs);
    if (event.removeListener) removers.push(() => event.removeListener?.(listener));
  };

  const onBeforeNavigate = (details: NavigationDetails): void => {
    if (details.frameId === 0) observer.begin(details.tabId, details.url);
  };
  const onCommitted = (details: NavigationDetails): void => {
    if (details.frameId === 0) {
      observer.record(details.tabId, details.url, { source: sourceFromQualifiers(details.transitionQualifiers) });
    }
  };
  const onHistoryStateUpdated = (details: NavigationDetails): void => {
    if (details.frameId === 0) observer.record(details.tabId, details.url, { source: "javascript" });
  };
  const onBeforeRedirect = (details: ServerRedirectDetails): void => observer.recordServerRedirect(details);
  const onRemoved = (tabId: number): void => observer.forget(tabId);

  attach(apis.webNavigation?.onBeforeNavigate, onBeforeNavigate);
  attach(apis.webNavigation?.onCommitted, onCommitted);
  attach(apis.webNavigation?.onHistoryStateUpdated, onHistoryStateUpdated);
  attach(
    apis.webRequest?.onBeforeRedirect,
    onBeforeRedirect,
    { urls: ["http://*/*", "https://*/*"], types: ["main_frame"] }
  );
  attach(apis.tabs?.onRemoved, onRemoved);

  return {
    observer,
    dispose(): void {
      for (const remove of removers.splice(0)) remove();
    }
  };
}
