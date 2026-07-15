import { DEFAULT_SETTINGS, MESSAGE, STORAGE_KEYS, type ExtensionSettings, type ShieldStatus, type StoredThreatTrustedKey } from "../shared/messages";
import { webext } from "../shared/browser";
import { type ThreatIntelPack, type ThreatPackStatus } from "../threat-intel";
import {
  exportTemplatePack,
  fingerprintScreenshot,
  importTemplatePack,
  type BrandTemplate
} from "../vision";

const byId = <T extends HTMLElement>(id: string): T => {
  const element = document.getElementById(id);
  if (!element) throw new Error(`Missing element #${id}`);
  return element as T;
};

const autoHighlight = byId<HTMLInputElement>("auto-highlight");
const credentialGuard = byId<HTMLInputElement>("credential-guard");
const domainAge = byId<HTMLInputElement>("domain-age");
const deepScan = byId<HTMLInputElement>("deep-scan");
const detailedTls = byId<HTMLInputElement>("detailed-tls");
const localTlsHelper = byId<HTMLInputElement>("local-tls-helper");
const historyEnabled = byId<HTMLInputElement>("history-enabled");
const threatIntel = byId<HTMLInputElement>("threat-intel");
const shieldMode = byId<HTMLInputElement>("shield-mode");
const updateThreat = byId<HTMLButtonElement>("update-threat");
const threatPackFile = byId<HTMLInputElement>("threat-pack-file");
const threatKeyFile = byId<HTMLInputElement>("threat-key-file");
const clearThreatKeys = byId<HTMLButtonElement>("clear-threat-keys");
const visualThreshold = byId<HTMLInputElement>("visual-threshold");
const brandName = byId<HTMLInputElement>("brand-name");
const officialDomains = byId<HTMLInputElement>("official-domains");
const templateFile = byId<HTMLInputElement>("template-file");
const templatePackFile = byId<HTMLInputElement>("template-pack-file");
const templateKeyFile = byId<HTMLInputElement>("template-key-file");
const addTemplate = byId<HTMLButtonElement>("add-template");
const exportTemplates = byId<HTMLButtonElement>("export-templates");
const templateList = byId<HTMLDivElement>("template-list");
const status = byId<HTMLDivElement>("status");
const rdapRoute = byId<HTMLSpanElement>("rdap-route");

let templates: BrandTemplate[] = [];
interface TrustedTemplateKey { keyId: string; jwk: JsonWebKey }
let trustedTemplateKeys: TrustedTemplateKey[] = [];
let threatTrustedKeys: StoredThreatTrustedKey[] = [];
let statusTimer: number | undefined;

function showStatus(message: string, error = false): void {
  status.textContent = message;
  status.classList.toggle("error", error);
  status.classList.remove("hidden");
  if (statusTimer) window.clearTimeout(statusTimer);
  statusTimer = window.setTimeout(() => status.classList.add("hidden"), 4200);
}

async function getSettings(): Promise<ExtensionSettings> {
  const stored = await webext.storage.sync.get(STORAGE_KEYS.settings);
  return { ...DEFAULT_SETTINGS, ...(stored[STORAGE_KEYS.settings] as Partial<ExtensionSettings> | undefined) };
}

async function saveSettings(update: Partial<ExtensionSettings>): Promise<void> {
  const next = { ...(await getSettings()), ...update };
  await webext.storage.sync.set({ [STORAGE_KEYS.settings]: next });
}

async function requestOptional(request: chrome.permissions.Permissions): Promise<boolean> {
  try { return await webext.permissions.request(request); } catch { return false; }
}

function normalizedDomains(): string[] {
  return officialDomains.value
    .split(",")
    .map((domain) => domain.trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0] ?? "")
    .filter(Boolean);
}

function renderTemplates(): void {
  templateList.replaceChildren();
  for (const template of templates) {
    const row = document.createElement("div");
    row.className = "template-item";
    const mark = document.createElement("div");
    mark.className = "template-mark";
    mark.textContent = template.brand.slice(0, 1).toUpperCase();
    const copy = document.createElement("div");
    copy.className = "template-copy";
    const title = document.createElement("strong");
    title.textContent = template.brand;
    const detail = document.createElement("small");
    const layoutCount = template.variants.filter((variant) => variant.layoutFingerprint).length;
    detail.textContent = `${template.variants.length} variant${template.variants.length === 1 ? "" : "s"}${layoutCount ? ` · ${layoutCount} with layout` : ""} · ${(template.officialDomains ?? []).join(", ") || "No official domain"}`;
    copy.append(title, detail);
    const remove = document.createElement("button");
    remove.className = "remove-template";
    remove.type = "button";
    remove.setAttribute("aria-label", `Remove ${template.brand} template`);
    remove.textContent = "×";
    remove.addEventListener("click", () => void removeTemplate(template.id));
    row.append(mark, copy, remove);
    templateList.append(row);
  }
  exportTemplates.disabled = templates.length === 0;
}

async function storeTemplates(): Promise<void> {
  await webext.storage.local.set({ [STORAGE_KEYS.visualTemplates]: templates });
}

async function removeTemplate(id: string): Promise<void> {
  templates = templates.filter((template) => template.id !== id);
  await storeTemplates();
  renderTemplates();
  showStatus("Local visual template removed.");
}

async function enrollTemplate(): Promise<void> {
  const brand = brandName.value.trim();
  const file = templateFile.files?.[0];
  if (!brand || !file) {
    showStatus("Add a brand name and choose a reference screenshot.", true);
    return;
  }
  addTemplate.disabled = true;
  addTemplate.textContent = "Creating fingerprint…";
  try {
    const fingerprint = await fingerprintScreenshot(file);
    const domains = normalizedDomains();
    const now = Date.now().toString(36);
    const existingIndex = templates.findIndex((item) => item.brand.toLowerCase() === brand.toLowerCase());
    if (existingIndex >= 0) {
      const existing = templates[existingIndex]!;
      const updated: BrandTemplate = {
        ...existing,
        officialDomains: [...new Set([...(existing.officialDomains ?? []), ...domains])],
        revision: new Date().toISOString(),
        variants: [{ id: `reference-${now}`, fingerprint }, ...existing.variants].slice(0, 20)
      };
      templates = [updated, ...templates.filter((_, index) => index !== existingIndex)];
    } else {
      const slug = brand.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || "brand";
      templates = [{
        id: `${slug}-${now}`,
        brand,
        officialDomains: domains,
        revision: new Date().toISOString(),
        variants: [{ id: `reference-${now}`, fingerprint }]
      }, ...templates];
    }
    await storeTemplates();
    brandName.value = "";
    officialDomains.value = "";
    templateFile.value = "";
    renderTemplates();
    showStatus(`Added a local visual variant for ${brand}. The screenshot was not stored.`);
  } catch (error) {
    showStatus(error instanceof Error ? error.message : "Could not fingerprint that image.", true);
  } finally {
    addTemplate.disabled = false;
    addTemplate.textContent = "Create local fingerprint";
  }
}

function downloadJson(text: string, filename: string): void {
  const blob = new Blob([text], { type: "application/json" });
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = filename;
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

async function exportTemplateLibrary(): Promise<void> {
  const revision = new Date().toISOString();
  const serialized = await exportTemplatePack({
    id: "phishlens-local-template-library",
    revision,
    createdAt: revision,
    templates
  });
  downloadJson(serialized, `phishlens-template-pack-${revision.slice(0, 10)}.json`);
  showStatus("Exported an integrity-checked local template pack.");
}

async function importTemplateLibrary(file: File): Promise<void> {
  const verificationKeys: Record<string, CryptoKey> = {};
  for (const trusted of trustedTemplateKeys) {
    verificationKeys[trusted.keyId] = await crypto.subtle.importKey(
      "jwk",
      trusted.jwk,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"]
    );
  }
  const imported = await importTemplatePack(await file.text(), { verificationKeys });
  const merged = new Map(templates.map((template) => [template.id, template]));
  for (const template of imported.payload.templates) merged.set(template.id, template);
  templates = [...merged.values()];
  await storeTemplates();
  renderTemplates();
  showStatus(`Imported ${imported.payload.templates.length} ${imported.signatureVerified ? "trusted signed" : "integrity-checked"} template${imported.payload.templates.length === 1 ? "" : "s"}.`);
}

async function trustTemplateSigningKey(file: File): Promise<void> {
  const value = JSON.parse(await file.text()) as Partial<TrustedTemplateKey>;
  if (typeof value.keyId !== "string" || !value.keyId.trim() || value.keyId.length > 200 || !value.jwk || typeof value.jwk !== "object") {
    throw new TypeError("Signing-key files must contain { keyId, jwk }.");
  }
  await crypto.subtle.importKey("jwk", value.jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  const trusted: TrustedTemplateKey = { keyId: value.keyId.trim(), jwk: value.jwk };
  trustedTemplateKeys = [trusted, ...trustedTemplateKeys.filter((item) => item.keyId !== trusted.keyId)];
  await webext.storage.local.set({ [STORAGE_KEYS.visualTrustedKeys]: trustedTemplateKeys });
  showStatus(`Trusted template-pack signing key “${trusted.keyId}”.`);
}

function renderThreatStatus(value: ThreatPackStatus | undefined): void {
  byId("threat-summary").textContent = value?.available
    ? `${(value.entryCount ?? 0).toLocaleString()} hashed hostnames available`
    : "No local threat pack";
  byId("threat-detail").textContent = value?.generatedAt
    ? `${value.source ?? "Local pack"} · updated ${new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" }).format(new Date(value.generatedAt))}${value.signatureVerified ? " · signed" : ""}${value.lastError ? ` · last update failed: ${value.lastError}` : ""}`
    : value?.lastError ?? "Enable the feature or import an integrity-checked pack.";
  updateThreat.disabled = !threatIntel.checked;
}

function renderShieldStatus(value: ShieldStatus | undefined): void {
  const enabled = shieldMode.checked;
  if (!enabled) {
    byId("shield-summary").textContent = "Shield Mode is off";
    byId("shield-detail").textContent = threatTrustedKeys.length
      ? `${threatTrustedKeys.length} trusted publisher key${threatTrustedKeys.length === 1 ? "" : "s"} · import a signed pack, then enable blocking.`
      : "Trust a publisher key, import its signed pack, then enable blocking.";
    return;
  }
  if (value?.lastError) {
    byId("shield-summary").textContent = "Shield Mode needs attention";
    byId("shield-detail").textContent = value.lastError;
    return;
  }
  if (value?.enforcementEligible) {
    byId("shield-summary").textContent = `Blocking ${value.blockedDomainCount} exact domain${value.blockedDomainCount === 1 ? "" : "s"}`;
    byId("shield-detail").textContent = `${value.source ?? "Trusted pack"}${value.revision !== undefined ? ` · revision ${value.revision}` : ""}${value.lastSyncedAt ? ` · synced ${new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" }).format(new Date(value.lastSyncedAt))}` : ""}`;
    return;
  }
  byId("shield-summary").textContent = "Shield Mode is on";
  byId("shield-detail").textContent = "Waiting for an enforcement-eligible signed pack with exact block domains.";
}

async function refreshThreatStatus(): Promise<void> {
  const response = await webext.runtime.sendMessage({ type: MESSAGE.threatStatus }) as { status?: ThreatPackStatus };
  renderThreatStatus(response.status);
}

async function refreshShieldStatus(): Promise<void> {
  const stored = await webext.storage.local.get(STORAGE_KEYS.shieldStatus);
  renderShieldStatus(stored[STORAGE_KEYS.shieldStatus] as ShieldStatus | undefined);
}

async function updateThreatNow(): Promise<void> {
  updateThreat.disabled = true;
  updateThreat.textContent = "Updating…";
  try {
    const response = await webext.runtime.sendMessage({ type: MESSAGE.threatUpdate, enabled: true }) as { ok: boolean; status?: ThreatPackStatus };
    renderThreatStatus(response.status);
    showStatus(response.status?.available ? "Local threat-intelligence pack updated." : "The threat feed could not be updated.", !response.status?.available);
  } finally {
    updateThreat.textContent = "Update now";
    updateThreat.disabled = !threatIntel.checked;
  }
}

async function importThreatPack(file: File): Promise<void> {
  const pack = JSON.parse(await file.text()) as ThreatIntelPack;
  const response = await webext.runtime.sendMessage({ type: MESSAGE.threatImport, pack }) as {
    ok: boolean;
    mode?: "trusted" | "community";
    status?: ThreatPackStatus;
    updateReason?: string;
    error?: string;
  };
  if (!response.ok || !response.status) throw new Error(response.error ?? "Threat-pack import failed.");
  renderThreatStatus(response.status);
  await refreshShieldStatus();
  if (response.mode === "trusted") {
    showStatus(`Imported signed pack (${response.updateReason ?? "installed"}). Rollback-protected revisions are enforced.`);
  } else {
    showStatus("Imported an integrity-checked local threat pack for warnings only.");
  }
}

async function trustThreatPublisherKey(file: File): Promise<void> {
  const value = JSON.parse(await file.text()) as Partial<StoredThreatTrustedKey>;
  if (typeof value.keyId !== "string" || !value.keyId.trim() || value.keyId.length > 200 || typeof value.publicKey !== "string" || !value.publicKey.trim()) {
    throw new TypeError("Publisher-key files must contain { keyId, publicKey } with a base64 Ed25519 public key.");
  }
  const keyId = value.keyId.trim();
  const binary = atob(value.publicKey.trim());
  if (binary.length !== 32) throw new TypeError("Ed25519 public keys must decode to exactly 32 bytes.");
  const publicKey = btoa(binary);
  await crypto.subtle.importKey("raw", Uint8Array.from(binary, (character) => character.charCodeAt(0)), { name: "Ed25519" }, false, ["verify"]);
  const trusted: StoredThreatTrustedKey = { keyId, publicKey };
  threatTrustedKeys = [trusted, ...threatTrustedKeys.filter((item) => item.keyId !== trusted.keyId)];
  await webext.storage.local.set({ [STORAGE_KEYS.threatTrustedKeys]: threatTrustedKeys });
  await webext.runtime.sendMessage({ type: MESSAGE.shieldSync });
  await refreshShieldStatus();
  showStatus(`Trusted threat-pack publisher key “${trusted.keyId}”.`);
}

async function clearTrustedThreatKeys(): Promise<void> {
  threatTrustedKeys = [];
  await webext.storage.local.set({ [STORAGE_KEYS.threatTrustedKeys]: [] });
  await webext.runtime.sendMessage({ type: MESSAGE.shieldSync });
  await refreshShieldStatus();
  showStatus("Removed all trusted threat-pack publisher keys. Shield Mode cannot enforce until a key is trusted again.");
}

autoHighlight.addEventListener("change", () => void saveSettings({ autoHighlight: autoHighlight.checked }));
credentialGuard.addEventListener("change", () => void saveSettings({ credentialGuard: credentialGuard.checked }));
deepScan.addEventListener("change", () => void saveSettings({ deepScan: deepScan.checked }));
historyEnabled.addEventListener("change", () => void saveSettings({ historyEnabled: historyEnabled.checked }));

domainAge.addEventListener("change", () => {
  void (async () => {
    if (domainAge.checked) {
      const granted = await requestOptional({ origins: ["https://data.iana.org/*", "https://rdap.org/*"] });
      if (!granted) {
        domainAge.checked = false;
        showStatus("Domain-age permission was not granted. Local checks are unchanged.", true);
      }
    } else {
      await webext.permissions.remove({ origins: ["https://data.iana.org/*", "https://rdap.org/*"] });
    }
    await saveSettings({ domainAgeLookup: domainAge.checked });
    rdapRoute.textContent = domainAge.checked ? "IANA/RDAP only when scanning" : "Never leaves device";
  })();
});

detailedTls.addEventListener("change", () => {
  void (async () => {
    if (detailedTls.checked) {
      const granted = await requestOptional({
        permissions: ["webRequest", "webRequestBlocking"],
        origins: ["https://*/*"]
      });
      if (!granted) {
        detailedTls.checked = false;
        showStatus("Detailed TLS permission was not granted. Transport status remains available.", true);
      }
    } else {
      await webext.permissions.remove({ permissions: ["webRequest", "webRequestBlocking"], origins: ["https://*/*"] });
    }
    await saveSettings({ detailedTls: detailedTls.checked });
  })();
});

localTlsHelper.addEventListener("change", () => {
  void (async () => {
    if (localTlsHelper.checked) {
      const granted = await requestOptional({ origins: ["http://127.0.0.1:8000/*"] });
      if (!granted) {
        localTlsHelper.checked = false;
        showStatus("Local-helper access was not granted.", true);
      }
    } else {
      await webext.permissions.remove({ origins: ["http://127.0.0.1:8000/*"] });
    }
    await saveSettings({ localTlsHelper: localTlsHelper.checked });
  })();
});

threatIntel.addEventListener("change", () => {
  void (async () => {
    if (threatIntel.checked) {
      const granted = await requestOptional({ origins: ["https://raw.githubusercontent.com/*"] });
      if (!granted) {
        threatIntel.checked = false;
        showStatus("Threat-feed download permission was not granted.", true);
      }
    } else {
      await webext.permissions.remove({ origins: ["https://raw.githubusercontent.com/*"] });
    }
    await saveSettings({ threatIntel: threatIntel.checked });
    await webext.runtime.sendMessage({ type: MESSAGE.threatUpdate, enabled: threatIntel.checked });
    await refreshThreatStatus();
  })();
});

shieldMode.addEventListener("change", () => {
  void (async () => {
    await saveSettings({ shieldMode: shieldMode.checked });
    const response = await webext.runtime.sendMessage({ type: MESSAGE.shieldSync }) as { ok: boolean; shield?: ShieldStatus; error?: string };
    if (!response.ok) {
      showStatus(response.error ?? "Shield Mode could not be synchronized.", true);
    } else if (response.shield?.lastError) {
      showStatus(response.shield.lastError, true);
    } else {
      showStatus(shieldMode.checked ? "Shield Mode enabled for exact signed block domains only." : "Shield Mode disabled. Blocking rules were cleared.");
    }
    renderShieldStatus(response.shield);
  })();
});

visualThreshold.addEventListener("input", () => {
  byId("visual-threshold-value").textContent = `${visualThreshold.value}%`;
});
visualThreshold.addEventListener("change", () => void saveSettings({ visualThreshold: Number(visualThreshold.value) / 100 }));
templateFile.addEventListener("change", () => {
  const drop = document.querySelector<HTMLElement>(".file-drop b");
  if (drop) drop.textContent = templateFile.files?.[0]?.name ?? "Choose a screenshot";
});
templatePackFile.addEventListener("change", () => {
  const file = templatePackFile.files?.[0];
  if (file) void importTemplateLibrary(file).catch((error: unknown) => showStatus(error instanceof Error ? error.message : "Template import failed.", true));
  templatePackFile.value = "";
});
templateKeyFile.addEventListener("change", () => {
  const file = templateKeyFile.files?.[0];
  if (file) void trustTemplateSigningKey(file).catch((error: unknown) => showStatus(error instanceof Error ? error.message : "Signing-key import failed.", true));
  templateKeyFile.value = "";
});
threatPackFile.addEventListener("change", () => {
  const file = threatPackFile.files?.[0];
  if (file) void importThreatPack(file).catch((error: unknown) => showStatus(error instanceof Error ? error.message : "Threat-pack import failed.", true));
  threatPackFile.value = "";
});
threatKeyFile.addEventListener("change", () => {
  const file = threatKeyFile.files?.[0];
  if (file) void trustThreatPublisherKey(file).catch((error: unknown) => showStatus(error instanceof Error ? error.message : "Publisher-key import failed.", true));
  threatKeyFile.value = "";
});
clearThreatKeys.addEventListener("click", () => void clearTrustedThreatKeys().catch((error: unknown) => showStatus(error instanceof Error ? error.message : "Could not clear trusted keys.", true)));
addTemplate.addEventListener("click", () => void enrollTemplate());
exportTemplates.addEventListener("click", () => void exportTemplateLibrary().catch((error: unknown) => showStatus(error instanceof Error ? error.message : "Template export failed.", true)));
updateThreat.addEventListener("click", () => void updateThreatNow());

void (async () => {
  const [current, stored, domainGranted, tlsGranted, threatGranted, helperGranted] = await Promise.all([
    getSettings(),
    webext.storage.local.get([STORAGE_KEYS.visualTemplates, STORAGE_KEYS.visualTrustedKeys, STORAGE_KEYS.threatTrustedKeys, STORAGE_KEYS.shieldStatus]),
    webext.permissions.contains({ origins: ["https://data.iana.org/*", "https://rdap.org/*"] }),
    webext.permissions.contains({ permissions: ["webRequest", "webRequestBlocking"], origins: ["https://*/*"] }),
    webext.permissions.contains({ origins: ["https://raw.githubusercontent.com/*"] }),
    webext.permissions.contains({ origins: ["http://127.0.0.1:8000/*"] })
  ]);
  autoHighlight.checked = current.autoHighlight;
  credentialGuard.checked = current.credentialGuard;
  domainAge.checked = current.domainAgeLookup && domainGranted;
  deepScan.checked = current.deepScan;
  detailedTls.checked = current.detailedTls && tlsGranted;
  localTlsHelper.checked = current.localTlsHelper && helperGranted;
  historyEnabled.checked = current.historyEnabled;
  threatIntel.checked = current.threatIntel && threatGranted;
  shieldMode.checked = current.shieldMode;
  visualThreshold.value = String(Math.round(Math.min(0.96, Math.max(0.72, current.visualThreshold)) * 100));
  byId("visual-threshold-value").textContent = `${visualThreshold.value}%`;
  rdapRoute.textContent = domainAge.checked ? "IANA/RDAP only when scanning" : "Never leaves device";
  templates = Array.isArray(stored[STORAGE_KEYS.visualTemplates]) ? stored[STORAGE_KEYS.visualTemplates] as BrandTemplate[] : [];
  trustedTemplateKeys = Array.isArray(stored[STORAGE_KEYS.visualTrustedKeys]) ? stored[STORAGE_KEYS.visualTrustedKeys] as TrustedTemplateKey[] : [];
  threatTrustedKeys = Array.isArray(stored[STORAGE_KEYS.threatTrustedKeys]) ? stored[STORAGE_KEYS.threatTrustedKeys] as StoredThreatTrustedKey[] : [];
  renderTemplates();
  renderShieldStatus(stored[STORAGE_KEYS.shieldStatus] as ShieldStatus | undefined);
  await refreshThreatStatus();
})();
