import { expect, test, chromium, type BrowserContext, type Page, type Worker } from "@playwright/test";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const extensionPath = resolve(here, "..", "dist");
const requiredBuildFiles = [
  "manifest.json",
  "background.js",
  "content.js",
  "blocked.html",
  "popup.html",
  "options.html",
  "history.html",
  "report.html"
];

const windowsBraveCandidates = [
  "C:\\Program Files\\BraveSoftware\\Brave-Browser\\Application\\brave.exe",
  "C:\\Program Files (x86)\\BraveSoftware\\Brave-Browser\\Application\\brave.exe",
  process.env.LOCALAPPDATA
    ? join(process.env.LOCALAPPDATA, "BraveSoftware", "Brave-Browser", "Application", "brave.exe")
    : ""
].filter(Boolean);

function resolveBrowserExecutable(): string {
  const override = process.env.PHISHLENS_BROWSER_PATH ?? process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH;
  const candidates = override ? [override] : windowsBraveCandidates;
  const executable = candidates.find((candidate) => existsSync(candidate));
  if (!executable) {
    throw new Error(
      "Brave was not found. Set PHISHLENS_BROWSER_PATH to a Chromium-family browser executable. " +
      `Checked: ${candidates.join(", ") || "no paths"}`
    );
  }
  return executable;
}

function assertBuiltExtension(): void {
  const missing = requiredBuildFiles.filter((file) => !existsSync(join(extensionPath, file)));
  if (missing.length) {
    throw new Error(`The extension is not built (missing ${missing.join(", ")}). Run npm run build first.`);
  }
  const manifest = JSON.parse(readFileSync(join(extensionPath, "manifest.json"), "utf8")) as { name?: string; manifest_version?: number };
  if (manifest.name !== "PhishLens" || manifest.manifest_version !== 3) {
    throw new Error("extension/dist does not contain the expected PhishLens MV3 build.");
  }
}

async function extensionIdFromManager(context: BrowserContext): Promise<string | undefined> {
  const manager = await context.newPage();
  try {
    await manager.goto("chrome://extensions/");
    const item = manager.locator("extensions-manager extensions-item").filter({ hasText: "PhishLens" }).first();
    await item.waitFor({ state: "attached", timeout: 5_000 });
    return (await item.getAttribute("id")) ?? await item.evaluate((element) => element.id);
  } catch {
    return undefined;
  } finally {
    await manager.close();
  }
}

async function discoverExtension(context: BrowserContext): Promise<{ id: string; worker: Worker }> {
  let worker = context.serviceWorkers().find((candidate) => candidate.url().includes("background.js"));
  if (!worker) {
    worker = await context.waitForEvent("serviceworker", {
      predicate: (candidate) => candidate.url().includes("background.js"),
      timeout: 15_000
    }).catch(() => undefined);
  }

  if (worker) return { id: new URL(worker.url()).hostname, worker };

  const id = await extensionIdFromManager(context);
  if (!id) throw new Error("Brave started, but the unpacked PhishLens extension was not loaded.");
  const wakePage = await context.newPage();
  await wakePage.goto(`chrome-extension://${id}/options.html`);
  await wakePage.close();
  worker = context.serviceWorkers().find((candidate) => new URL(candidate.url()).hostname === id);
  if (!worker) throw new Error("PhishLens loaded, but its service worker did not start.");
  return { id, worker };
}

function makeReport(id: string, hostname: string, score: number, analyzedAt: string) {
  const level = score >= 75 ? "critical" : score >= 50 ? "high" : score >= 25 ? "medium" : score >= 10 ? "low" : "minimal";
  return {
    id,
    analysis: {
      url: `https://${hostname}/login`,
      hostname,
      analyzedAt,
      score,
      level,
      summary: `A sanitized browser-test investigation for ${hostname}.`,
      explanations: ["The test fixture contains no private browsing data."],
      recommendations: ["Verify the address before entering a password."],
      findings: score > 0 ? [{
        id: `e2e.finding.${id}`,
        category: "domain",
        severity: score >= 50 ? "high" : "low",
        title: "Browser-test warning signal",
        explanation: "This deterministic finding verifies that report evidence renders.",
        confidence: 0.9,
        scoreImpact: score
      }] : [],
      diagnostics: {
        formsInspected: 1,
        elementsInspected: 12,
        inlineScriptsInspected: 1,
        externalScriptsInspected: 2,
        behaviorIndicatorsObserved: 0,
        metadataAvailable: ["redirects"],
        truncated: false
      }
    },
    coverage: [
      { id: "page", label: "Page structure", status: "available", detail: "Browser-test fixture" },
      { id: "runtime", label: "Runtime behavior", status: "disabled", detail: "Optional deep scan disabled" }
    ]
  };
}

test.describe.serial("PhishLens unpacked extension in Brave", () => {
  let context: BrowserContext;
  let worker: Worker;
  let extensionId: string;
  let profilePath: string;

  test.beforeAll(async ({}, testInfo) => {
    assertBuiltExtension();
    profilePath = mkdtempSync(join(tmpdir(), "phishlens-playwright-"));
    const headed = process.env.PHISHLENS_HEADED === "1" || testInfo.project.use.headless === false;
    context = await chromium.launchPersistentContext(profilePath, {
      executablePath: resolveBrowserExecutable(),
      headless: !headed,
      ignoreDefaultArgs: ["--disable-extensions"],
      args: [
        `--disable-extensions-except=${extensionPath}`,
        `--load-extension=${extensionPath}`,
        "--no-first-run",
        "--no-default-browser-check"
      ],
      viewport: { width: 1280, height: 900 }
    });
    ({ id: extensionId, worker } = await discoverExtension(context));

    const earlier = makeReport("e2e-earlier", "signin-example.test", 18, "2026-07-12T19:00:00.000Z");
    const later = makeReport("e2e-later", "signin-example.test", 62, "2026-07-13T19:00:00.000Z");
    await worker.evaluate(async ({ lastReport, history }) => {
      await chrome.storage.local.set({
        "phishlens.lastReport": lastReport,
        "phishlens.reportHistory": history
      });
    }, { lastReport: later, history: [later, earlier] });
  });

  test.afterAll(async () => {
    await context?.close();
    if (profilePath?.startsWith(tmpdir())) rmSync(profilePath, { recursive: true, force: true });
  });

  async function openExtensionPage(path: string): Promise<Page> {
    const page = await context.newPage();
    await page.goto(`chrome-extension://${extensionId}/${path}`);
    return page;
  }

  test("popup renders at its intended minimum width", async () => {
    const popup = await openExtensionPage("popup.html");
    await expect(popup.locator(".brand")).toContainText("PhishLens");
    await expect(popup.locator(".app-shell")).toBeVisible();

    const dimensions = await popup.locator(".app-shell").evaluate((element) => {
      const bounds = element.getBoundingClientRect();
      return {
        width: bounds.width,
        scrollWidth: element.scrollWidth,
        bodyWidth: document.body.getBoundingClientRect().width
      };
    });
    expect(dimensions.width).toBeGreaterThanOrEqual(420);
    expect(dimensions.bodyWidth).toBeGreaterThanOrEqual(420);
    expect(dimensions.scrollWidth).toBeLessThanOrEqual(dimensions.width + 1);
    await popup.close();
  });

  test("settings page renders and persists local-only switches", async () => {
    const options = await openExtensionPage("options.html");
    await expect(options.getByRole("heading", { name: /Protection you can see/i })).toBeVisible();
    await expect(options.locator("#domain-age")).toBeAttached();
    await expect(options.locator("#deep-scan")).toBeAttached();
    await expect(options.locator("#detailed-tls")).toBeAttached();
    await expect(options.locator("#threat-intel")).toBeAttached();
    await expect(options.locator("#shield-mode")).toBeAttached();
    await expect(options.locator("#credential-guard")).toBeChecked();
    await expect(options.locator("#history-enabled")).toBeAttached();
    await expect(options.locator("#update-threat")).toBeDisabled();

    await options.locator("#deep-scan").check();
    await expect.poll(() => options.evaluate(async () => {
      const stored = await chrome.storage.sync.get("phishlens.settings");
      const settings = stored["phishlens.settings"] as { deepScan?: boolean } | undefined;
      return settings?.deepScan;
    })).toBe(true);
    await options.locator("#history-enabled").check();
    await expect.poll(() => options.evaluate(async () => {
      const stored = await chrome.storage.sync.get("phishlens.settings");
      const settings = stored["phishlens.settings"] as { deepScan?: boolean; historyEnabled?: boolean } | undefined;
      return Boolean(settings?.deepScan && settings.historyEnabled);
    })).toBe(true);
    await options.close();
  });

  test("Shield interstitial does not reveal an untrusted URL", async () => {
    const blocked = await openExtensionPage("blocked.html?token=invalid-test-token");
    await expect(blocked.getByRole("heading", { name: /blocked this site/i })).toBeVisible();
    await expect(blocked.locator("#hostname")).toContainText(/expired|unavailable/i);
    await expect(blocked.locator("#allow")).toBeDisabled();
    await expect(blocked.locator("body")).not.toContainText("invalid-test-token");
    await blocked.close();
  });

  test("history renders saved scans and compares two investigations", async () => {
    const history = await openExtensionPage("history.html");
    await expect(history.getByRole("heading", { name: "See what changed." })).toBeVisible();
    await expect(history.locator("#history-count")).toHaveText("2");
    await expect(history.locator(".history-row")).toHaveCount(2);
    await history.locator(".history-row input[type=checkbox]").nth(0).check();
    await history.locator(".history-row input[type=checkbox]").nth(1).check();
    await history.locator("#compare-button").click();
    await expect(history.locator(".score-change")).toContainText("44");
    await expect(history.getByRole("heading", { name: "Scan comparison" })).toBeVisible();
    await history.close();
  });

  test("report renders sanitized evidence and scan coverage", async () => {
    const report = await openExtensionPage("report.html");
    await expect(report.locator("#report-root")).toBeVisible();
    await expect(report.locator("#report-hostname")).toHaveText("signin-example.test");
    await expect(report.locator("#report-score")).toHaveText("62");
    await expect(report.locator("#report-findings .report-finding")).toHaveCount(1);
    await expect(report.locator("#report-diagnostics")).toContainText("Page structure");
    await report.close();
  });

  test("optionally scans a locally fulfilled HTTP page through the real action popup", async () => {
    test.skip(
      process.env.PHISHLENS_E2E_ACTION_SCAN !== "1",
      "Set PHISHLENS_E2E_ACTION_SCAN=1 to exercise chrome.action.openPopup when the local Brave build permits it."
    );

    await context.route("http://phishlens.test/**", async (route) => {
      await route.fulfill({
        status: 200,
        contentType: "text/html",
        body: "<!doctype html><title>Local PhishLens fixture</title><form><input type=password><button>Sign in</button></form>"
      });
    });
    const target = await context.newPage();
    await target.goto("http://phishlens.test/login");
    await target.bringToFront();

    const popupPromise = context.waitForEvent("page", {
      predicate: (page) => page.url().includes(`chrome-extension://${extensionId}/popup.html`),
      timeout: 5_000
    }).catch(() => undefined);
    const openResult = await worker.evaluate(async () => {
      try {
        if (typeof chrome.action.openPopup !== "function") return { ok: false, error: "chrome.action.openPopup is unavailable" };
        await chrome.action.openPopup();
        return { ok: true };
      } catch (error) {
        return { ok: false, error: error instanceof Error ? error.message : String(error) };
      }
    });
    test.skip(!openResult.ok, `Brave declined programmatic action activation: ${openResult.error ?? "unknown reason"}`);
    const popup = await popupPromise;
    test.skip(!popup, "The browser action popup was not exposed as a Playwright page target.");
    await expect(popup!.locator("#results")).toBeVisible({ timeout: 15_000 });
    await expect(popup!.locator("#site-hostname")).toHaveText("phishlens.test");
    await target.close();
  });
});
