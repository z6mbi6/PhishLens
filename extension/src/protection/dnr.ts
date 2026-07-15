/**
 * Privacy-preserving navigation protection built on WebExtensions DNR.
 *
 * This module deliberately has no reputation, hash, similarity, or heuristic
 * input. Callers must explicitly assert that every supplied hostname is an
 * exact, verified domain before it can enter the blocking API.
 */

declare const verifiedExactDomainBrand: unique symbol;

export type VerifiedExactDomain = string & {
  readonly [verifiedExactDomainBrand]: "caller-verified-exact-domain";
};

export type ShieldRuleAction = "block" | "allow";

export interface ShieldRule {
  id: number;
  priority: number;
  action: { type: ShieldRuleAction };
  condition: {
    regexFilter: string;
    isUrlFilterCaseSensitive: boolean;
    resourceTypes: ["main_frame"];
    tabIds?: number[];
  };
}

export interface ShieldRuleUpdate {
  addRules?: ShieldRule[];
  removeRuleIds?: number[];
}

/** Minimal Promise-based surface shared by current Chrome and Firefox APIs. */
export interface ShieldDnrApi {
  getDynamicRules(): Promise<ShieldRule[]>;
  updateDynamicRules(update: ShieldRuleUpdate): Promise<void>;
  getSessionRules?(): Promise<ShieldRule[]>;
  updateSessionRules?(update: ShieldRuleUpdate): Promise<void>;
  isRegexSupported?(options: {
    regex: string;
    isCaseSensitive?: boolean;
    requireCapturing?: boolean;
  }): Promise<{ isSupported: boolean; reason?: string }>;
}

export interface ShieldSessionStorage {
  get(key: string): Promise<Record<string, unknown>>;
  set(items: Record<string, unknown>): Promise<void>;
  remove?(key: string): Promise<void>;
}

export interface ShieldBrowserApi {
  declarativeNetRequest?: ShieldDnrApi;
  storage?: { session?: ShieldSessionStorage };
}

export interface TemporaryAllow {
  ruleId: number;
  domain: VerifiedExactDomain;
  tabId: number;
  createdAt: number;
  expiresAt: number;
}

export interface AllowOnceOptions {
  /** A real browser tab ID. Exceptions are never installed globally. */
  tabId: number;
  /** Defaults to one minute and cannot exceed fifteen minutes. */
  ttlMs?: number;
}

export interface DnrShieldStatus {
  supported: boolean;
  temporaryAllowSupported: boolean;
  blockedDomainCount: number;
  temporaryAllowCount: number;
  maximumBlockedDomains: number;
  maximumTemporaryAllows: number;
  lastChangedAt?: number;
}

export interface DnrShieldOptions {
  now?: () => number;
  /** Disable only in deterministic tests; runtime cleanup is enabled by default. */
  scheduleExpirationCleanup?: boolean;
}

export const MAX_BLOCKED_DOMAINS = 512;
export const MAX_TEMPORARY_ALLOWS = 32;
export const DEFAULT_ALLOW_ONCE_TTL_MS = 60_000;
export const MIN_ALLOW_ONCE_TTL_MS = 1_000;
export const MAX_ALLOW_ONCE_TTL_MS = 15 * 60_000;

/** Reserved, deterministic rule-ID spaces owned exclusively by this module. */
export const SHIELD_DYNAMIC_RULE_ID_START = 1_600_000_000;
export const SHIELD_DYNAMIC_RULE_ID_RANGE = 65_521;
export const SHIELD_SESSION_RULE_ID_START = 1_600_100_000;
export const SHIELD_SESSION_RULE_ID_RANGE = 8_191;
export const SHIELD_ALLOW_METADATA_KEY = "phishlens.dnr.temporaryAllows.v1";

const BLOCK_PRIORITY = 1_000;
const ALLOW_PRIORITY = 10_000;

function fail(message: string): never {
  throw new TypeError(message);
}

function isIpv4(hostname: string): boolean {
  const labels = hostname.split(".");
  return labels.length === 4 && labels.every((label) => /^\d{1,3}$/.test(label) && Number(label) <= 255);
}

/**
 * Normalize DNS spelling only. This does not establish that a domain is
 * malicious or trustworthy; the caller remains responsible for verification.
 */
export function normalizeExactDomain(input: string): string {
  if (typeof input !== "string") fail("An exact domain must be a string.");
  const candidate = input.trim().toLowerCase().replace(/\.$/, "");
  if (!candidate || candidate.length > 253) fail("The exact domain is empty or too long.");
  if (/[\s/@:?#\\*]/u.test(candidate)) fail("Supply a hostname only, without a URL, port, path, or wildcard.");

  let hostname: string;
  try {
    hostname = new URL(`https://${candidate}/`).hostname.toLowerCase().replace(/\.$/, "");
  } catch {
    return fail("The exact domain is not a valid DNS hostname.");
  }
  if (!hostname.includes(".") || isIpv4(hostname)) fail("Supply a public DNS domain, not an IP address or single label.");
  const labels = hostname.split(".");
  if (labels.some((label) => !label || label.length > 63 || !/^[a-z0-9-]+$/u.test(label) || label.startsWith("-") || label.endsWith("-"))) {
    fail("The exact domain contains an invalid DNS label.");
  }
  return hostname;
}

/**
 * Explicit caller assertion used to enter the shield API. The function checks
 * syntax and canonicalizes IDNs, but does not perform a reputation lookup.
 */
export function callerVerifiedExactDomain(input: string): VerifiedExactDomain {
  return normalizeExactDomain(input) as VerifiedExactDomain;
}

function regexEscape(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/** Anchored to the complete HTTP(S) authority, including DNS trailing-dot equivalence. */
export function exactDomainRegex(domain: VerifiedExactDomain): string {
  const normalized = normalizeExactDomain(domain);
  return `^https?://${regexEscape(normalized)}\\.?(:[0-9]{1,5})?([/?#]|$)`;
}

function stableHash(value: string): number {
  let hash = 0x811c9dc5;
  for (let index = 0; index < value.length; index += 1) {
    hash ^= value.charCodeAt(index);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash;
}

function reserveRuleId(key: string, start: number, range: number, used: Set<number>): number {
  const initialOffset = stableHash(key) % range;
  for (let attempt = 0; attempt < range; attempt += 1) {
    const id = start + ((initialOffset + attempt) % range);
    if (!used.has(id)) {
      used.add(id);
      return id;
    }
  }
  throw new Error("The reserved PhishLens DNR rule-ID range is exhausted.");
}

function isOwnedDynamicRule(id: number): boolean {
  return id >= SHIELD_DYNAMIC_RULE_ID_START && id < SHIELD_DYNAMIC_RULE_ID_START + SHIELD_DYNAMIC_RULE_ID_RANGE;
}

function isOwnedSessionRule(id: number): boolean {
  return id >= SHIELD_SESSION_RULE_ID_START && id < SHIELD_SESSION_RULE_ID_START + SHIELD_SESSION_RULE_ID_RANGE;
}

function uniqueVerifiedDomains(input: readonly VerifiedExactDomain[]): VerifiedExactDomain[] {
  const normalized = [...new Set(input.map((domain) => normalizeExactDomain(domain)))].sort();
  if (normalized.length > MAX_BLOCKED_DOMAINS) {
    throw new RangeError(`PhishLens Shield accepts at most ${MAX_BLOCKED_DOMAINS} exact domains.`);
  }
  return normalized as VerifiedExactDomain[];
}

export function buildExactBlockRules(input: readonly VerifiedExactDomain[]): ShieldRule[] {
  const domains = uniqueVerifiedDomains(input);
  const used = new Set<number>();
  return domains.map((domain) => ({
    id: reserveRuleId(`block:${domain}`, SHIELD_DYNAMIC_RULE_ID_START, SHIELD_DYNAMIC_RULE_ID_RANGE, used),
    priority: BLOCK_PRIORITY,
    action: { type: "block" },
    condition: {
      regexFilter: exactDomainRegex(domain),
      isUrlFilterCaseSensitive: false,
      resourceTypes: ["main_frame"]
    }
  }));
}

function validTemporaryAllow(value: unknown): TemporaryAllow | undefined {
  if (!value || typeof value !== "object") return undefined;
  const candidate = value as Partial<TemporaryAllow>;
  if (!Number.isInteger(candidate.ruleId) || !isOwnedSessionRule(candidate.ruleId ?? -1)) return undefined;
  if (!Number.isInteger(candidate.tabId) || (candidate.tabId ?? -1) < 0) return undefined;
  if (!Number.isFinite(candidate.createdAt) || !Number.isFinite(candidate.expiresAt)) return undefined;
  try {
    const domain = callerVerifiedExactDomain(String(candidate.domain ?? ""));
    return {
      ruleId: candidate.ruleId!,
      domain,
      tabId: candidate.tabId!,
      createdAt: candidate.createdAt!,
      expiresAt: candidate.expiresAt!
    };
  } catch {
    return undefined;
  }
}

export class DnrShield {
  readonly #browser: ShieldBrowserApi;
  readonly #now: () => number;
  readonly #scheduleExpirationCleanup: boolean;
  readonly #allows = new Map<number, TemporaryAllow>();
  #metadataLoaded = false;
  #lastChangedAt: number | undefined;
  #cleanupTimer: ReturnType<typeof setTimeout> | undefined;
  #operationQueue: Promise<void> = Promise.resolve();

  constructor(browser: ShieldBrowserApi, options: DnrShieldOptions = {}) {
    this.#browser = browser;
    this.#now = options.now ?? Date.now;
    this.#scheduleExpirationCleanup = options.scheduleExpirationCleanup ?? true;
  }

  #enqueue<T>(operation: () => Promise<T>): Promise<T> {
    const result = this.#operationQueue.then(operation, operation);
    this.#operationQueue = result.then(() => undefined, () => undefined);
    return result;
  }

  #dnr(): ShieldDnrApi {
    const api = this.#browser.declarativeNetRequest;
    if (!api?.getDynamicRules || !api.updateDynamicRules) {
      throw new Error("declarativeNetRequest is unavailable. Add the DNR permission before enabling PhishLens Shield.");
    }
    return api;
  }

  async installBlockedDomains(domains: readonly VerifiedExactDomain[]): Promise<DnrShieldStatus> {
    return this.#enqueue(async () => {
      const api = this.#dnr();
      const desired = buildExactBlockRules(domains);
      if (desired.length && api.isRegexSupported) {
        const longest = desired.reduce((current, rule) =>
          rule.condition.regexFilter.length > current.condition.regexFilter.length ? rule : current
        );
        const support = await api.isRegexSupported({
          regex: longest.condition.regexFilter,
          isCaseSensitive: false,
          requireCapturing: false
        });
        if (!support.isSupported) {
          throw new Error(`The browser rejected the exact-domain DNR filter${support.reason ? `: ${support.reason}` : "."}`);
        }
      }
      const current = await api.getDynamicRules();
      const removeRuleIds = current.filter((rule) => isOwnedDynamicRule(rule.id)).map((rule) => rule.id);
      if (removeRuleIds.length || desired.length) {
        await api.updateDynamicRules({ removeRuleIds, addRules: desired });
      }
      this.#lastChangedAt = this.#now();
      return this.#statusInternal(false);
    });
  }

  async clearBlockedDomains(): Promise<DnrShieldStatus> {
    return this.#enqueue(async () => {
      const api = this.#dnr();
      const current = await api.getDynamicRules();
      const removeRuleIds = current.filter((rule) => isOwnedDynamicRule(rule.id)).map((rule) => rule.id);
      if (removeRuleIds.length) await api.updateDynamicRules({ removeRuleIds });
      this.#lastChangedAt = this.#now();
      return this.#statusInternal(false);
    });
  }

  async #loadMetadata(): Promise<void> {
    if (this.#metadataLoaded) return;
    this.#metadataLoaded = true;
    const storage = this.#browser.storage?.session;
    if (!storage) return;
    const stored = await storage.get(SHIELD_ALLOW_METADATA_KEY);
    const raw = stored[SHIELD_ALLOW_METADATA_KEY];
    if (!Array.isArray(raw)) return;
    for (const item of raw) {
      const allow = validTemporaryAllow(item);
      if (allow) this.#allows.set(allow.ruleId, allow);
    }
  }

  async #persistMetadata(): Promise<void> {
    const storage = this.#browser.storage?.session;
    if (!storage) return;
    if (!this.#allows.size && storage.remove) {
      await storage.remove(SHIELD_ALLOW_METADATA_KEY);
      return;
    }
    await storage.set({ [SHIELD_ALLOW_METADATA_KEY]: [...this.#allows.values()] });
  }

  #scheduleCleanup(): void {
    if (this.#cleanupTimer) clearTimeout(this.#cleanupTimer);
    this.#cleanupTimer = undefined;
    if (!this.#scheduleExpirationCleanup || !this.#allows.size) return;
    const nextExpiry = Math.min(...[...this.#allows.values()].map((allow) => allow.expiresAt));
    const delay = Math.max(0, Math.min(nextExpiry - this.#now(), 2_147_000_000));
    this.#cleanupTimer = setTimeout(() => {
      this.#cleanupTimer = undefined;
      void this.cleanupExpiredAllows();
    }, delay);
  }

  async #cleanupExpiredAllowsInternal(): Promise<number> {
    await this.#loadMetadata();
    const api = this.#browser.declarativeNetRequest;
    const now = this.#now();
    const expiredIds = [...this.#allows.values()].filter((allow) => allow.expiresAt <= now).map((allow) => allow.ruleId);
    let existingOwnedIds: Set<number> | undefined;
    if (api?.getSessionRules) {
      existingOwnedIds = new Set((await api.getSessionRules()).filter((rule) => isOwnedSessionRule(rule.id)).map((rule) => rule.id));
    }
    const knownIds = new Set(this.#allows.keys());
    const orphanIds = existingOwnedIds ? [...existingOwnedIds].filter((id) => !knownIds.has(id)) : [];
    const removeRuleIds = [...new Set([...expiredIds, ...orphanIds])];
    if (removeRuleIds.length && api?.updateSessionRules) await api.updateSessionRules({ removeRuleIds });

    let metadataChanged = false;
    for (const id of expiredIds) metadataChanged = this.#allows.delete(id) || metadataChanged;
    if (existingOwnedIds) {
      for (const [id] of this.#allows) {
        if (!existingOwnedIds.has(id)) metadataChanged = this.#allows.delete(id) || metadataChanged;
      }
    }
    if (metadataChanged) await this.#persistMetadata();
    this.#scheduleCleanup();
    return removeRuleIds.length;
  }

  async allowOnce(domain: VerifiedExactDomain, options: AllowOnceOptions): Promise<TemporaryAllow> {
    return this.#enqueue(async () => {
      const api = this.#dnr();
      if (!api.updateSessionRules) throw new Error("Temporary session rules are unavailable in this browser.");
      if (!Number.isInteger(options.tabId) || options.tabId < 0) throw new TypeError("A non-negative browser tab ID is required.");
      const ttlMs = options.ttlMs ?? DEFAULT_ALLOW_ONCE_TTL_MS;
      if (!Number.isFinite(ttlMs) || ttlMs < MIN_ALLOW_ONCE_TTL_MS || ttlMs > MAX_ALLOW_ONCE_TTL_MS) {
        throw new RangeError(`Temporary allows must last between ${MIN_ALLOW_ONCE_TTL_MS} and ${MAX_ALLOW_ONCE_TTL_MS} milliseconds.`);
      }
      const normalized = callerVerifiedExactDomain(domain);
      const expectedRegex = exactDomainRegex(normalized);
      const dynamicRules = await api.getDynamicRules();
      const isBlocked = dynamicRules.some((rule) => isOwnedDynamicRule(rule.id) && rule.action.type === "block" && rule.condition.regexFilter === expectedRegex);
      if (!isBlocked) throw new Error("A temporary exception can only be created for a currently blocked exact domain.");

      await this.#cleanupExpiredAllowsInternal();
      const existing = [...this.#allows.values()].find((allow) => allow.domain === normalized && allow.tabId === options.tabId);
      if (!existing && this.#allows.size >= MAX_TEMPORARY_ALLOWS) {
        throw new RangeError(`PhishLens Shield accepts at most ${MAX_TEMPORARY_ALLOWS} temporary allows.`);
      }
      const used = new Set(this.#allows.keys());
      if (existing) used.delete(existing.ruleId);
      const ruleId = existing?.ruleId ?? reserveRuleId(
        `allow:${normalized}:tab:${options.tabId}`,
        SHIELD_SESSION_RULE_ID_START,
        SHIELD_SESSION_RULE_ID_RANGE,
        used
      );
      const createdAt = this.#now();
      const allow: TemporaryAllow = {
        ruleId,
        domain: normalized,
        tabId: options.tabId,
        createdAt,
        expiresAt: createdAt + ttlMs
      };
      const rule: ShieldRule = {
        id: ruleId,
        priority: ALLOW_PRIORITY,
        action: { type: "allow" },
        condition: {
          regexFilter: expectedRegex,
          isUrlFilterCaseSensitive: false,
          resourceTypes: ["main_frame"],
          tabIds: [options.tabId]
        }
      };
      await api.updateSessionRules({ removeRuleIds: existing ? [ruleId] : undefined, addRules: [rule] });
      this.#allows.set(ruleId, allow);
      await this.#persistMetadata();
      this.#lastChangedAt = createdAt;
      this.#scheduleCleanup();
      return { ...allow };
    });
  }

  async revokeAllowOnce(domain: VerifiedExactDomain, tabId: number): Promise<boolean> {
    return this.#enqueue(async () => {
      await this.#loadMetadata();
      const normalized = callerVerifiedExactDomain(domain);
      const match = [...this.#allows.values()].find((allow) => allow.domain === normalized && allow.tabId === tabId);
      if (!match) return false;
      const api = this.#browser.declarativeNetRequest;
      if (api?.updateSessionRules) await api.updateSessionRules({ removeRuleIds: [match.ruleId] });
      this.#allows.delete(match.ruleId);
      await this.#persistMetadata();
      this.#lastChangedAt = this.#now();
      this.#scheduleCleanup();
      return true;
    });
  }

  async clearTemporaryAllows(): Promise<number> {
    return this.#enqueue(async () => {
      await this.#loadMetadata();
      const api = this.#browser.declarativeNetRequest;
      let ids = [...this.#allows.keys()];
      if (api?.getSessionRules) {
        ids = [...new Set([
          ...ids,
          ...(await api.getSessionRules()).filter((rule) => isOwnedSessionRule(rule.id)).map((rule) => rule.id)
        ])];
      }
      if (ids.length && api?.updateSessionRules) await api.updateSessionRules({ removeRuleIds: ids });
      this.#allows.clear();
      await this.#persistMetadata();
      this.#lastChangedAt = this.#now();
      this.#scheduleCleanup();
      return ids.length;
    });
  }

  async cleanupExpiredAllows(): Promise<number> {
    return this.#enqueue(() => this.#cleanupExpiredAllowsInternal());
  }

  async listTemporaryAllows(): Promise<TemporaryAllow[]> {
    return this.#enqueue(async () => {
      await this.#cleanupExpiredAllowsInternal();
      return [...this.#allows.values()].map((allow) => ({ ...allow }));
    });
  }

  async #statusInternal(cleanup: boolean): Promise<DnrShieldStatus> {
    const api = this.#browser.declarativeNetRequest;
    if (!api?.getDynamicRules || !api.updateDynamicRules) {
      return {
        supported: false,
        temporaryAllowSupported: false,
        blockedDomainCount: 0,
        temporaryAllowCount: 0,
        maximumBlockedDomains: MAX_BLOCKED_DOMAINS,
        maximumTemporaryAllows: MAX_TEMPORARY_ALLOWS
      };
    }
    if (cleanup) await this.#cleanupExpiredAllowsInternal();
    const dynamicRules = await api.getDynamicRules();
    let temporaryAllowCount = this.#allows.size;
    if (api.getSessionRules) {
      temporaryAllowCount = (await api.getSessionRules()).filter((rule) => isOwnedSessionRule(rule.id)).length;
    }
    return {
      supported: true,
      temporaryAllowSupported: typeof api.updateSessionRules === "function",
      blockedDomainCount: dynamicRules.filter((rule) => isOwnedDynamicRule(rule.id) && rule.action.type === "block").length,
      temporaryAllowCount,
      maximumBlockedDomains: MAX_BLOCKED_DOMAINS,
      maximumTemporaryAllows: MAX_TEMPORARY_ALLOWS,
      ...(this.#lastChangedAt === undefined ? {} : { lastChangedAt: this.#lastChangedAt })
    };
  }

  async getStatus(): Promise<DnrShieldStatus> {
    return this.#enqueue(() => this.#statusInternal(true));
  }

  dispose(): void {
    if (this.#cleanupTimer) clearTimeout(this.#cleanupTimer);
    this.#cleanupTimer = undefined;
  }
}
