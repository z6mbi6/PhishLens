import { describe, expect, it, vi } from "vitest";

import {
  DnrShield,
  MAX_BLOCKED_DOMAINS,
  SHIELD_ALLOW_METADATA_KEY,
  SHIELD_DYNAMIC_RULE_ID_START,
  buildExactBlockRules,
  callerVerifiedExactDomain,
  exactDomainRegex,
  normalizeExactDomain,
  type ShieldBrowserApi,
  type ShieldRule,
  type ShieldRuleUpdate
} from "./dnr";

function applyUpdate(current: ShieldRule[], update: ShieldRuleUpdate): ShieldRule[] {
  const removed = new Set(update.removeRuleIds ?? []);
  const retained = current.filter((rule) => !removed.has(rule.id));
  return [...retained, ...(update.addRules ?? [])];
}

function mockBrowser(sessionRules = true): {
  browser: ShieldBrowserApi;
  dynamic: () => ShieldRule[];
  session: () => ShieldRule[];
  metadata: Record<string, unknown>;
  updateDynamicRules: ReturnType<typeof vi.fn>;
  isRegexSupported: ReturnType<typeof vi.fn>;
  updateSessionRules: ReturnType<typeof vi.fn> | undefined;
} {
  let dynamicRules: ShieldRule[] = [{
    id: 42,
    priority: 1,
    action: { type: "block" },
    condition: {
      regexFilter: "^https://unrelated\\.test/",
      isUrlFilterCaseSensitive: false,
      resourceTypes: ["main_frame"]
    }
  }];
  let temporaryRules: ShieldRule[] = [];
  const metadata: Record<string, unknown> = {};
  const updateDynamicRules = vi.fn(async (update: ShieldRuleUpdate) => {
    dynamicRules = applyUpdate(dynamicRules, update);
  });
  const isRegexSupported = vi.fn(async () => ({ isSupported: true }));
  const updateSessionRules = sessionRules ? vi.fn(async (update: ShieldRuleUpdate) => {
    temporaryRules = applyUpdate(temporaryRules, update);
  }) : undefined;
  const browser: ShieldBrowserApi = {
    declarativeNetRequest: {
      getDynamicRules: vi.fn(async () => dynamicRules.map((rule) => structuredClone(rule))),
      updateDynamicRules,
      isRegexSupported,
      getSessionRules: sessionRules ? vi.fn(async () => temporaryRules.map((rule) => structuredClone(rule))) : undefined,
      updateSessionRules
    },
    storage: {
      session: {
        get: vi.fn(async (key: string) => ({ [key]: metadata[key] })),
        set: vi.fn(async (items: Record<string, unknown>) => { Object.assign(metadata, structuredClone(items)); }),
        remove: vi.fn(async (key: string) => { delete metadata[key]; })
      }
    }
  };
  return {
    browser,
    dynamic: () => dynamicRules,
    session: () => temporaryRules,
    metadata,
    updateDynamicRules,
    isRegexSupported,
    updateSessionRules
  };
}

describe("exact DNR domain input", () => {
  it("normalizes DNS spelling and rejects URLs, wildcards, IPs, and hashes", () => {
    expect(normalizeExactDomain(" Ex\u00e4mple.COM. ")).toBe("xn--exmple-cua.com");
    expect(() => callerVerifiedExactDomain("https://example.com/login")).toThrow(/hostname only/i);
    expect(() => callerVerifiedExactDomain("*.example.com")).toThrow(/wildcard/i);
    expect(() => callerVerifiedExactDomain("127.0.0.1")).toThrow(/IP address/i);
    expect(() => callerVerifiedExactDomain("a".repeat(64))).toThrow(/single label/i);
  });

  it("generates an authority-anchored exact matcher", () => {
    const domain = callerVerifiedExactDomain("example.com");
    const regex = new RegExp(exactDomainRegex(domain), "i");
    expect(regex.test("https://example.com/login")).toBe(true);
    expect(regex.test("http://example.com.:8080/?continue=1")).toBe(true);
    expect(regex.test("https://sub.example.com/login")).toBe(false);
    expect(regex.test("https://example.com.evil.test/login")).toBe(false);
    expect(regex.test("https://user@example.com/login")).toBe(false);
  });
});

describe("dynamic exact-domain blocking", () => {
  it("uses deterministic reserved IDs and main-frame-only block rules", async () => {
    const first = buildExactBlockRules([
      callerVerifiedExactDomain("second.test"),
      callerVerifiedExactDomain("first.test")
    ]);
    const second = buildExactBlockRules([
      callerVerifiedExactDomain("first.test"),
      callerVerifiedExactDomain("second.test")
    ]);
    expect(first.map((rule) => rule.id)).toEqual(second.map((rule) => rule.id));
    expect(first.every((rule) => rule.id >= SHIELD_DYNAMIC_RULE_ID_START)).toBe(true);
    expect(first.every((rule) => rule.action.type === "block")).toBe(true);
    expect(first.every((rule) => rule.condition.resourceTypes[0] === "main_frame")).toBe(true);

    const mock = mockBrowser();
    const shield = new DnrShield(mock.browser, { scheduleExpirationCleanup: false });
    const status = await shield.installBlockedDomains([
      callerVerifiedExactDomain("first.test"),
      callerVerifiedExactDomain("second.test")
    ]);
    expect(status.blockedDomainCount).toBe(2);
    expect(mock.dynamic().some((rule) => rule.id === 42)).toBe(true);
    expect(mock.isRegexSupported).toHaveBeenCalledWith(expect.objectContaining({ requireCapturing: false }));
    expect(mock.updateDynamicRules).toHaveBeenCalledOnce();

    await shield.clearBlockedDomains();
    expect(mock.dynamic()).toHaveLength(1);
    expect(mock.dynamic()[0]?.id).toBe(42);
  });

  it("rejects oversized lists instead of silently weakening protection", () => {
    const domains = Array.from({ length: MAX_BLOCKED_DOMAINS + 1 }, (_, index) => callerVerifiedExactDomain(`host-${index}.example`));
    expect(() => buildExactBlockRules(domains)).toThrow(RangeError);
  });

  it("does not change dynamic rules when the browser rejects the filter", async () => {
    const mock = mockBrowser();
    mock.isRegexSupported.mockResolvedValueOnce({ isSupported: false, reason: "syntaxError" });
    const shield = new DnrShield(mock.browser, { scheduleExpirationCleanup: false });
    await expect(shield.installBlockedDomains([callerVerifiedExactDomain("blocked.test")])).rejects.toThrow(/syntaxError/);
    expect(mock.updateDynamicRules).not.toHaveBeenCalled();
    expect(mock.dynamic()).toHaveLength(1);
  });
});

describe("temporary tab-scoped exceptions", () => {
  it("installs a higher-priority session rule and removes it on expiry", async () => {
    let now = 1_000_000;
    const mock = mockBrowser();
    const shield = new DnrShield(mock.browser, { now: () => now, scheduleExpirationCleanup: false });
    const domain = callerVerifiedExactDomain("blocked.test");
    await shield.installBlockedDomains([domain]);

    const allow = await shield.allowOnce(domain, { tabId: 17, ttlMs: 2_000 });
    expect(mock.session()).toHaveLength(1);
    expect(mock.session()[0]).toMatchObject({
      id: allow.ruleId,
      priority: 10_000,
      action: { type: "allow" },
      condition: { resourceTypes: ["main_frame"], tabIds: [17] }
    });
    expect(mock.metadata[SHIELD_ALLOW_METADATA_KEY]).toEqual([allow]);
    expect((await shield.getStatus()).temporaryAllowCount).toBe(1);

    now += 2_001;
    expect(await shield.cleanupExpiredAllows()).toBe(1);
    expect(mock.session()).toHaveLength(0);
    expect(mock.metadata[SHIELD_ALLOW_METADATA_KEY]).toBeUndefined();
    expect((await shield.getStatus()).temporaryAllowCount).toBe(0);
  });

  it("restores session metadata after a worker restart and cleans stale exceptions", async () => {
    let now = 50_000;
    const mock = mockBrowser();
    const domain = callerVerifiedExactDomain("restart.test");
    const first = new DnrShield(mock.browser, { now: () => now, scheduleExpirationCleanup: false });
    await first.installBlockedDomains([domain]);
    await first.allowOnce(domain, { tabId: 8, ttlMs: 1_000 });
    first.dispose();

    now += 1_001;
    const restarted = new DnrShield(mock.browser, { now: () => now, scheduleExpirationCleanup: false });
    expect(await restarted.cleanupExpiredAllows()).toBe(1);
    expect(mock.session()).toHaveLength(0);
  });

  it("never creates global exceptions or exceptions for unblocked domains", async () => {
    const mock = mockBrowser();
    const shield = new DnrShield(mock.browser, { scheduleExpirationCleanup: false });
    await expect(shield.allowOnce(callerVerifiedExactDomain("not-blocked.test"), { tabId: 3 })).rejects.toThrow(/currently blocked/i);
    await expect(shield.allowOnce(callerVerifiedExactDomain("not-blocked.test"), { tabId: -1 })).rejects.toThrow(/tab ID/i);
    expect(mock.session()).toHaveLength(0);
  });

  it("reports when the browser lacks session-rule support", async () => {
    const mock = mockBrowser(false);
    const shield = new DnrShield(mock.browser, { scheduleExpirationCleanup: false });
    const domain = callerVerifiedExactDomain("blocked.test");
    await shield.installBlockedDomains([domain]);
    expect((await shield.getStatus()).temporaryAllowSupported).toBe(false);
    await expect(shield.allowOnce(domain, { tabId: 1 })).rejects.toThrow(/unavailable/i);
  });
});
