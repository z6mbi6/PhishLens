import { analyzePage, scoreFindings } from "./analysis";
import type { AnalysisFinding, CertificateMetadata, DomainAgeMetadata, PageAnalysisResult } from "./analysis/types";
import { installFirefoxCertificateObserver } from "./network";
import { RedirectObserver } from "./network/redirects";
import { callerVerifiedExactDomain, DnrShield, type ShieldBrowserApi } from "./protection/dnr";
import { webext } from "./shared/browser";
import {
  DEFAULT_SETTINGS,
  MESSAGE,
  STORAGE_KEYS,
  type ExtensionSettings,
  type NetworkContextResponse,
  type ShieldBlockTokenRecord,
  type ShieldStatus,
  type StoredThreatTrustedKey,
  type ThreatRevisionLedger
} from "./shared/messages";
import { saveStoredReport, type ScanCoverageItem, type StoredReport } from "./shared/reports";
import {
  assertThreatPackUpdate,
  checkThreatPack,
  createThreatPackFromText,
  THREAT_PACK_SCHEMA_VERSION,
  verifyThreatPack,
  type ThreatIntelPack,
  type ThreatIntelPackV2,
  type ThreatMatch,
  type ThreatPackStatus
} from "./threat-intel";

const OPENPHISH_FEED_URL = "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt";
const THREAT_ALARM = "phishlens-threat-update";
const CONTEXT_MENU_ID = "phishlens-inspect-link";
const RDAP_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json";
const SHIELD_BLOCK_TOKEN_TTL_MS = 30 * 60_000;

interface RdapEvent { eventAction?: string; eventDate?: string }
interface RdapEntity { roles?: string[]; vcardArray?: [string, Array<[string, Record<string, unknown>, string, unknown]>] }
interface RdapResponse { events?: RdapEvent[]; entities?: RdapEntity[] }
interface IanaBootstrap { services?: Array<[string[], string[]]> }

const redirects = new RedirectObserver({ maxHops: 16, staleAfterMs: 120_000 });
const domainAgeCache = new Map<string, { value: DomainAgeMetadata; expiresAt: number }>();
const certificateByTab = new Map<number, { hostname: string; value: CertificateMetadata; observedAt: number }>();
const dnrShield = new DnrShield(webext as unknown as ShieldBrowserApi);
let ianaBootstrapCache: { data: IanaBootstrap; expiresAt: number } | undefined;
let serverRedirectListenerInstalled = false;
let certificateListenerInstalled = false;
let threatPackMemory: ThreatIntelPack | undefined;
let trustedThreatPackMemory: ThreatIntelPackV2 | undefined;

function isWebUrl(value: string | undefined): value is string {
  return Boolean(value && /^https?:\/\//i.test(value));
}

function safeHostname(value: string): string {
  try { return new URL(value).hostname.toLowerCase(); } catch { return ""; }
}

function registrarName(entities: RdapEntity[] | undefined): string | undefined {
  const properties = entities?.find((entity) => entity.roles?.includes("registrar"))?.vcardArray?.[1];
  const value = properties?.find(([name]) => name === "fn")?.[3];
  return typeof value === "string" ? value.slice(0, 200) : undefined;
}

function registrationMetadata(data: RdapResponse, source: string): DomainAgeMetadata | undefined {
  const registration = data.events?.find((event) =>
    ["registration", "registered"].includes(event.eventAction?.toLowerCase() ?? "")
  );
  if (!registration?.eventDate) return undefined;
  const created = new Date(registration.eventDate);
  if (Number.isNaN(created.getTime())) return undefined;
  return {
    createdAt: created.toISOString(),
    ageDays: Math.max(0, Math.floor((Date.now() - created.getTime()) / 86_400_000)),
    registrar: registrarName(data.entities),
    source,
    fetchedAt: new Date().toISOString()
  };
}

async function loadIanaBootstrap(): Promise<IanaBootstrap> {
  if (ianaBootstrapCache && ianaBootstrapCache.expiresAt > Date.now()) return ianaBootstrapCache.data;
  const response = await fetch(RDAP_BOOTSTRAP_URL, { cache: "no-store" });
  if (!response.ok) throw new Error(`IANA bootstrap returned ${response.status}`);
  const data = await response.json() as IanaBootstrap;
  ianaBootstrapCache = { data, expiresAt: Date.now() + 86_400_000 };
  return data;
}

async function registryRdapUrl(hostname: string): Promise<string | undefined> {
  const tld = hostname.toLowerCase().split(".").at(-1);
  if (!tld) return undefined;
  const bootstrap = await loadIanaBootstrap();
  const service = bootstrap.services?.find(([labels]) => labels.some((label) => label.toLowerCase() === tld));
  const base = service?.[1]?.[0];
  if (!base) return undefined;
  return new URL(`domain/${encodeURIComponent(hostname)}`, base.endsWith("/") ? base : `${base}/`).toString();
}

async function canFetchOrigin(url: string): Promise<boolean> {
  const parsed = new URL(url);
  return webext.permissions.contains({ origins: [`${parsed.origin}/*`] });
}

async function domainAge(hostname: string): Promise<DomainAgeMetadata | undefined> {
  const cached = domainAgeCache.get(hostname);
  if (cached && cached.expiresAt > Date.now()) return cached.value;

  let response: Response | undefined;
  let source = "RDAP.org (IANA-routed, opt-in)";
  try {
    const directUrl = await registryRdapUrl(hostname);
    if (directUrl && await canFetchOrigin(directUrl)) {
      response = await fetch(directUrl, { headers: { Accept: "application/rdap+json, application/json" }, redirect: "follow" });
      source = "IANA bootstrap + registry RDAP (opt-in)";
    }
  } catch {
    // The privacy-preserving opt-in proxy below remains available if bootstrap discovery fails.
  }
  if (!response?.ok) {
    source = "RDAP.org (IANA-routed, opt-in)";
    response = await fetch(`https://rdap.org/domain/${encodeURIComponent(hostname)}`, {
      headers: { Accept: "application/rdap+json, application/json" },
      redirect: "follow"
    });
  }
  if (!response.ok) return undefined;
  const value = registrationMetadata(await response.json() as RdapResponse, source);
  if (value) domainAgeCache.set(hostname, { value, expiresAt: Date.now() + 3_600_000 });
  return value;
}

async function settings(): Promise<ExtensionSettings> {
  const stored = await webext.storage.sync.get(STORAGE_KEYS.settings);
  return { ...DEFAULT_SETTINGS, ...(stored[STORAGE_KEYS.settings] as Partial<ExtensionSettings> | undefined) };
}

function installNavigationObservers(): void {
  webext.webNavigation.onBeforeNavigate.addListener((details) => {
    if (details.frameId === 0) {
      redirects.begin(details.tabId, details.url);
      certificateByTab.delete(details.tabId);
      void webext.action.setBadgeText({ tabId: details.tabId, text: "" });
    }
  });
  webext.webNavigation.onCommitted.addListener((details) => {
    if (details.frameId !== 0) return;
    const qualifiers = details.transitionQualifiers ?? [];
    redirects.record(details.tabId, details.url, {
      source: qualifiers.includes("server_redirect") ? "server" : qualifiers.includes("client_redirect") ? "javascript" : "unknown"
    });
  });
  webext.webNavigation.onHistoryStateUpdated.addListener((details) => {
    if (details.frameId === 0) redirects.record(details.tabId, details.url, { source: "javascript" });
  });
  webext.tabs.onRemoved.addListener((tabId) => {
    redirects.forget(tabId);
    certificateByTab.delete(tabId);
  });
}

async function detailedNetworkPermission(): Promise<boolean> {
  return webext.permissions.contains({
    permissions: ["webRequest", "webRequestBlocking"],
    origins: ["https://*/*"]
  });
}

function installServerRedirectListener(): void {
  if (serverRedirectListenerInstalled || !webext.webRequest?.onBeforeRedirect) return;
  try {
    webext.webRequest.onBeforeRedirect.addListener(
      (details) => redirects.recordServerRedirect(details),
      { urls: ["http://*/*", "https://*/*"], types: ["main_frame"] }
    );
    serverRedirectListenerInstalled = true;
  } catch {
    // Portable webNavigation evidence remains available.
  }
}

function installCertificateListener(): void {
  if (certificateListenerInstalled) return;
  try {
    const dispose = installFirefoxCertificateObserver(webext, {
      onObservation: ({ tabId, url, metadata }) => {
        certificateByTab.set(tabId, { hostname: safeHostname(url), value: metadata, observedAt: Date.now() });
      }
    });
    certificateListenerInstalled = Boolean(dispose);
  } catch {
    // Brave/Chrome do not expose Firefox's parsed certificate API.
  }
}

async function refreshOptionalNetworkListeners(): Promise<void> {
  if (!await detailedNetworkPermission()) return;
  installServerRedirectListener();
  installCertificateListener();
}

function transportMetadata(url: string): CertificateMetadata {
  const protocol = new URL(url).protocol;
  return { protocol: protocol === "https:" ? "HTTPS" : "Unencrypted HTTP", source: "Browser transport indicator" };
}

function certificateForTab(tabId: number | undefined, url: string, detailed: boolean): CertificateMetadata {
  const observed = tabId === undefined ? undefined : certificateByTab.get(tabId);
  return detailed && observed && observed.hostname === safeHostname(url) && Date.now() - observed.observedAt < 120_000
    ? observed.value
    : transportMetadata(url);
}

interface LocalTlsProbeResponse {
  valid?: boolean;
  hostname_matches?: boolean;
  is_self_signed?: boolean;
  issuer?: string;
  subject?: string;
  valid_from?: string;
  valid_to?: string;
  protocol?: string;
  fingerprint_sha256?: string;
}

async function localTlsCertificate(hostname: string): Promise<CertificateMetadata | undefined> {
  const allowed = await webext.permissions.contains({ origins: ["http://127.0.0.1:8000/*"] });
  if (!allowed) return undefined;
  const response = await fetch("http://127.0.0.1:8000/api/v1/network/tls", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ hostname, port: 443, timeout: 4 }),
    signal: AbortSignal.timeout(5_000)
  });
  if (!response.ok) return undefined;
  const value = await response.json() as LocalTlsProbeResponse;
  return {
    valid: value.valid,
    hostnameMatches: value.hostname_matches,
    isSelfSigned: value.is_self_signed,
    issuer: value.issuer,
    subject: value.subject,
    validFrom: value.valid_from,
    validTo: value.valid_to,
    protocol: value.protocol,
    fingerprintSha256: value.fingerprint_sha256,
    source: "PhishLens opt-in local TLS helper"
  };
}

async function currentThreatPack(): Promise<ThreatIntelPack | undefined> {
  if (threatPackMemory) return threatPackMemory;
  const stored = await webext.storage.local.get(STORAGE_KEYS.threatPack);
  const candidate = stored[STORAGE_KEYS.threatPack] as ThreatIntelPack | undefined;
  if (!candidate) return undefined;
  const verification = await verifyThreatPack(candidate);
  if (!verification.valid) return undefined;
  threatPackMemory = candidate;
  return candidate;
}

async function loadStoredThreatKeys(): Promise<StoredThreatTrustedKey[]> {
  const stored = await webext.storage.local.get(STORAGE_KEYS.threatTrustedKeys);
  const raw = stored[STORAGE_KEYS.threatTrustedKeys];
  if (!Array.isArray(raw)) return [];
  return raw.filter((item): item is StoredThreatTrustedKey =>
    Boolean(item)
    && typeof item === "object"
    && typeof (item as StoredThreatTrustedKey).keyId === "string"
    && typeof (item as StoredThreatTrustedKey).publicKey === "string"
  );
}

async function trustedKeyMap(): Promise<Map<string, string>> {
  const keys = await loadStoredThreatKeys();
  return new Map(keys.map((item) => [item.keyId, item.publicKey]));
}

async function currentTrustedThreatPack(): Promise<ThreatIntelPackV2 | undefined> {
  if (trustedThreatPackMemory) return trustedThreatPackMemory;
  const [stored, trustedKeys] = await Promise.all([
    webext.storage.local.get(STORAGE_KEYS.trustedThreatPack),
    trustedKeyMap()
  ]);
  const candidate = stored[STORAGE_KEYS.trustedThreatPack] as ThreatIntelPack | undefined;
  if (!candidate || candidate.schemaVersion !== THREAT_PACK_SCHEMA_VERSION) return undefined;
  const verification = await verifyThreatPack(candidate, { trustedKeys });
  if (!verification.valid || !verification.signatureVerified) return undefined;
  trustedThreatPackMemory = candidate;
  return candidate;
}

async function loadRevisionLedger(): Promise<ThreatRevisionLedger> {
  const stored = await webext.storage.local.get(STORAGE_KEYS.threatRevisionLedger);
  const raw = stored[STORAGE_KEYS.threatRevisionLedger];
  return raw && typeof raw === "object" && !Array.isArray(raw) ? raw as ThreatRevisionLedger : {};
}

function preferThreatMatch(left: ThreatMatch | undefined, right: ThreatMatch | undefined): ThreatMatch | undefined {
  if (!left?.matched) return right?.matched ? right : left ?? right;
  if (!right?.matched) return left;
  if (left.signatureVerified !== right.signatureVerified) return left.signatureVerified ? left : right;
  if (left.matchedScope === "hostname" && right.matchedScope !== "hostname") return left;
  if (right.matchedScope === "hostname" && left.matchedScope !== "hostname") return right;
  return left;
}

async function checkLocalThreats(hostname: string): Promise<{ available: boolean; match?: ThreatMatch }> {
  const [community, trusted, trustedKeys] = await Promise.all([
    currentThreatPack(),
    currentTrustedThreatPack(),
    trustedKeyMap()
  ]);
  let match: ThreatMatch | undefined;
  if (trusted) {
    match = preferThreatMatch(match, await checkThreatPack(hostname, trusted, { trustedKeys }));
  }
  if (community) {
    match = preferThreatMatch(match, await checkThreatPack(hostname, community));
  }
  return { available: Boolean(community || trusted), match };
}

function randomToken(): string {
  const bytes = new Uint8Array(18);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

async function persistShieldBlockTokens(domains: readonly string[], source: string): Promise<void> {
  const now = Date.now();
  const records: ShieldBlockTokenRecord[] = domains.map((hostname) => ({
    token: randomToken(),
    hostname,
    source,
    createdAt: now
  }));
  const session = webext.storage.session;
  if (!session) return;
  await session.set({ [STORAGE_KEYS.shieldBlockTokens]: records });
}

async function lookupShieldBlockToken(token: string): Promise<ShieldBlockTokenRecord | undefined> {
  if (!token || token.length > 128) return undefined;
  const session = webext.storage.session;
  if (!session) return undefined;
  const stored = await session.get(STORAGE_KEYS.shieldBlockTokens);
  const raw = stored[STORAGE_KEYS.shieldBlockTokens];
  if (!Array.isArray(raw)) return undefined;
  const now = Date.now();
  const alive = raw.filter((item): item is ShieldBlockTokenRecord =>
    Boolean(item)
    && typeof item === "object"
    && typeof (item as ShieldBlockTokenRecord).token === "string"
    && typeof (item as ShieldBlockTokenRecord).hostname === "string"
    && typeof (item as ShieldBlockTokenRecord).createdAt === "number"
    && now - (item as ShieldBlockTokenRecord).createdAt < SHIELD_BLOCK_TOKEN_TTL_MS
  );
  if (alive.length !== raw.length) await session.set({ [STORAGE_KEYS.shieldBlockTokens]: alive });
  return alive.find((item) => item.token === token);
}

async function writeShieldStatus(status: ShieldStatus): Promise<ShieldStatus> {
  await webext.storage.local.set({ [STORAGE_KEYS.shieldStatus]: status });
  return status;
}

async function syncShieldMode(): Promise<ShieldStatus> {
  const current = await settings();
  const base: ShieldStatus = {
    enabled: current.shieldMode,
    supported: Boolean(webext.declarativeNetRequest?.updateDynamicRules),
    temporaryAllowSupported: typeof webext.declarativeNetRequest?.updateSessionRules === "function",
    blockedDomainCount: 0,
    enforcementEligible: false,
    lastSyncedAt: new Date().toISOString()
  };

  try {
    if (!current.shieldMode) {
      const cleared = await dnrShield.clearBlockedDomains();
      const session = webext.storage.session;
      if (session?.remove) await session.remove(STORAGE_KEYS.shieldBlockTokens);
      else if (session) await session.set({ [STORAGE_KEYS.shieldBlockTokens]: [] });
      return writeShieldStatus({
        ...base,
        supported: cleared.supported,
        temporaryAllowSupported: cleared.temporaryAllowSupported,
        blockedDomainCount: 0
      });
    }

    const [pack, trustedKeys] = await Promise.all([currentTrustedThreatPack(), trustedKeyMap()]);
    if (!pack) {
      await dnrShield.clearBlockedDomains();
      return writeShieldStatus({
        ...base,
        lastError: "Import a fresh Ed25519-signed pack from a publisher key you trusted before enabling Shield Mode."
      });
    }

    const verification = await verifyThreatPack(pack, { trustedKeys });
    base.source = pack.source;
    base.feedId = pack.feedId;
    base.revision = pack.revision;
    base.enforcementEligible = verification.enforcementEligible;

    if (!verification.enforcementEligible) {
      await dnrShield.clearBlockedDomains();
      return writeShieldStatus({
        ...base,
        lastError: "The trusted pack is not enforcement-eligible (signature, expiry, or schema)."
      });
    }

    const verifiedDomains = [];
    for (const domain of pack.blockDomains) {
      try {
        verifiedDomains.push(callerVerifiedExactDomain(domain));
      } catch {
        // Skip non-canonical entries; pack verification already rejects most of these.
      }
    }
    const installed = await dnrShield.installBlockedDomains(verifiedDomains);
    await persistShieldBlockTokens(verifiedDomains, pack.source);
    return writeShieldStatus({
      ...base,
      supported: installed.supported,
      temporaryAllowSupported: installed.temporaryAllowSupported,
      blockedDomainCount: installed.blockedDomainCount
    });
  } catch (error) {
    return writeShieldStatus({
      ...base,
      lastError: error instanceof Error ? error.message : String(error)
    });
  }
}

async function installTrustedThreatPack(pack: ThreatIntelPack): Promise<{
  ok: boolean;
  mode: "trusted" | "community";
  status: ThreatPackStatus;
  updateReason?: string;
  shield?: ShieldStatus;
  error?: string;
}> {
  const trustedKeys = await trustedKeyMap();
  const verification = await verifyThreatPack(pack, { trustedKeys });
  if (!verification.valid) {
    throw new Error(`Threat pack integrity or signature verification failed (${verification.errors.join(", ") || "invalid"}).`);
  }

  const signedV2 = pack.schemaVersion === THREAT_PACK_SCHEMA_VERSION && verification.signatureVerified;
  if (signedV2) {
    const [previous, ledger] = await Promise.all([currentTrustedThreatPack(), loadRevisionLedger()]);
    const ledgerEntry = ledger[pack.feedId];
    const previousIdentity = previous
      ? { feedId: previous.feedId, revision: previous.revision, digest: previous.digest }
      : ledgerEntry
        ? { feedId: ledgerEntry.feedId, revision: ledgerEntry.revision, digest: ledgerEntry.digest }
        : undefined;
    const decision = assertThreatPackUpdate(previousIdentity, {
      feedId: pack.feedId,
      revision: pack.revision,
      digest: pack.digest
    });
    ledger[pack.feedId] = {
      feedId: pack.feedId,
      revision: pack.revision,
      digest: pack.digest,
      installedAt: new Date().toISOString(),
      source: pack.source
    };
    trustedThreatPackMemory = pack;
    const packStatus: ThreatPackStatus = {
      available: true,
      source: pack.source,
      entryCount: pack.entryCount,
      generatedAt: pack.generatedAt,
      expiresAt: pack.expiresAt,
      digest: pack.digest,
      signatureVerified: true
    };
    await webext.storage.local.set({
      [STORAGE_KEYS.trustedThreatPack]: pack,
      [STORAGE_KEYS.threatRevisionLedger]: ledger,
      [STORAGE_KEYS.threatStatus]: packStatus
    });
    const shield = await syncShieldMode();
    return { ok: true, mode: "trusted", status: packStatus, updateReason: decision.reason, shield };
  }

  threatPackMemory = pack;
  const packStatus: ThreatPackStatus = {
    available: true,
    source: pack.source,
    entryCount: pack.entryCount,
    generatedAt: pack.generatedAt,
    expiresAt: pack.expiresAt,
    digest: pack.digest,
    signatureVerified: verification.signatureVerified
  };
  await webext.storage.local.set({ [STORAGE_KEYS.threatPack]: pack, [STORAGE_KEYS.threatStatus]: packStatus });
  return { ok: true, mode: "community", status: packStatus };
}

async function setThreatStatus(status: ThreatPackStatus): Promise<void> {
  await webext.storage.local.set({ [STORAGE_KEYS.threatStatus]: status });
}

async function updateThreatFeed(): Promise<ThreatPackStatus> {
  try {
    const response = await fetch(OPENPHISH_FEED_URL, { cache: "no-store", redirect: "follow" });
    if (!response.ok) throw new Error(`Community feed returned ${response.status}`);
    const text = await response.text();
    const generatedAt = new Date();
    const pack = await createThreatPackFromText(text, "OpenPhish community feed", {
      generatedAt,
      expiresAt: new Date(generatedAt.getTime() + 13 * 60 * 60 * 1000)
    });
    threatPackMemory = pack;
    const status: ThreatPackStatus = {
      available: true,
      source: pack.source,
      entryCount: pack.entryCount,
      generatedAt: pack.generatedAt,
      expiresAt: pack.expiresAt,
      digest: pack.digest,
      signatureVerified: false
    };
    await webext.storage.local.set({ [STORAGE_KEYS.threatPack]: pack, [STORAGE_KEYS.threatStatus]: status });
    return status;
  } catch (error) {
    const previous = await currentThreatPack();
    const status: ThreatPackStatus = {
      available: Boolean(previous),
      source: previous?.source,
      entryCount: previous?.entryCount,
      generatedAt: previous?.generatedAt,
      expiresAt: previous?.expiresAt,
      digest: previous?.digest,
      lastError: error instanceof Error ? error.message : String(error)
    };
    await setThreatStatus(status);
    return status;
  }
}

function configureThreatAlarm(enabled: boolean): void {
  if (enabled) webext.alarms.create(THREAT_ALARM, { delayInMinutes: 1, periodInMinutes: 12 * 60 });
  else void webext.alarms.clear(THREAT_ALARM);
}

async function badgeForAnalysis(tabId: number, analysis: Pick<PageAnalysisResult, "score" | "level">): Promise<void> {
  const colors: Record<PageAnalysisResult["level"], string> = {
    minimal: "#477459", low: "#6f8848", medium: "#b6792d", high: "#b94f48", critical: "#8f2424"
  };
  await Promise.all([
    webext.action.setBadgeText({ tabId, text: String(analysis.score) }),
    webext.action.setBadgeBackgroundColor({ tabId, color: colors[analysis.level] }),
    webext.action.setTitle({ tabId, title: `PhishLens: ${analysis.score}/100 · ${analysis.level} risk` })
  ]);
}

async function inspectLink(linkUrl: string): Promise<void> {
  const safe = (() => {
    const parsed = new URL(linkUrl);
    parsed.username = ""; parsed.password = ""; parsed.search = ""; parsed.hash = "";
    return parsed.toString();
  })();
  const currentSettings = await settings();
  const hostname = new URL(safe).hostname;
  let registration: DomainAgeMetadata | undefined;
  if (currentSettings.domainAgeLookup && await webext.permissions.contains({ origins: ["https://data.iana.org/*", "https://rdap.org/*"] })) {
    try { registration = await domainAge(hostname); } catch { /* represented in coverage */ }
  }
  let analysis = analyzePage({ url: safe, metadata: registration ? { domainAge: registration } : undefined });
  let threatAvailable = false;
  const threat = await checkLocalThreats(hostname);
  threatAvailable = threat.available;
  if (threat.match?.matched) {
    const finding: AnalysisFinding = {
      id: `threat-intel.local-match:${threat.match.matchedScope ?? "hostname"}`,
      category: "domain",
      severity: "critical",
      title: "This link's domain appears in the local phishing-intelligence pack",
      explanation: `A local hash match was found in ${threat.match.source ?? "the enabled threat-intelligence pack"}; the link was not opened or sent to the feed provider.`,
      whyItMatters: "A recent phishing-feed match is strong independent evidence of a dangerous destination.",
      recommendation: "Do not open the link. Navigate to the expected service independently.",
      confidence: 0.98,
      scoreImpact: 60,
      evidence: {
        source: threat.match.source,
        matchedScope: threat.match.matchedScope,
        packGeneratedAt: threat.match.packGeneratedAt,
        signatureVerified: threat.match.signatureVerified ?? false,
        checkedLocally: true
      }
    };
    analysis = { ...analysis, ...scoreFindings([...analysis.findings, finding]) };
  }
  const coverage: ScanCoverageItem[] = [
    { id: "page", label: "Page content", status: "limited", detail: "Link-only inspection; the destination was not opened." },
    { id: "domain-age", label: "Domain age", status: !currentSettings.domainAgeLookup ? "disabled" : registration ? "available" : "unavailable", detail: !currentSettings.domainAgeLookup ? "Optional RDAP lookup is off." : registration ? "Registration age returned through IANA/RDAP." : "The opted-in lookup was unavailable." },
    { id: "redirects", label: "Redirect chain", status: "unavailable", detail: "No navigation was performed." },
    { id: "tls", label: "Certificate", status: "unavailable", detail: "No connection was made." },
    { id: "runtime", label: "Runtime behavior", status: "unavailable", detail: "The page was not executed." },
    { id: "threat-intel", label: "Local threat intelligence", status: threatAvailable ? "available" : !currentSettings.threatIntel ? "disabled" : "unavailable", detail: threatAvailable ? "The hostname was hashed and checked locally." : !currentSettings.threatIntel ? "Local matching is off." : "No verified local pack is available." },
    { id: "visual", label: "Visual similarity", status: "unavailable", detail: "The page was not rendered." }
  ];
  const report: StoredReport = { id: `link-${Date.now().toString(36)}`, analysis, coverage };
  await saveStoredReport(report, currentSettings.historyEnabled);
  await webext.tabs.create({ url: webext.runtime.getURL("report.html") });
}

installNavigationObservers();
void refreshOptionalNetworkListeners();
void settings().then((value) => {
  configureThreatAlarm(value.threatIntel);
  void syncShieldMode();
});

webext.permissions.onAdded.addListener(() => void refreshOptionalNetworkListeners());
webext.storage.onChanged.addListener((changes, area) => {
  if (area === "sync" && changes[STORAGE_KEYS.settings]) void syncShieldMode();
  if (area === "local" && (changes[STORAGE_KEYS.trustedThreatPack] || changes[STORAGE_KEYS.threatTrustedKeys])) {
    trustedThreatPackMemory = undefined;
    void syncShieldMode();
  }
});
webext.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === THREAT_ALARM) void settings().then((value) => {
    if (value.threatIntel) void updateThreatFeed();
  });
});

webext.runtime.onInstalled.addListener(() => {
  void webext.contextMenus.removeAll().then(() => webext.contextMenus.create({
    id: CONTEXT_MENU_ID,
    title: "Inspect this link with PhishLens",
    contexts: ["link"]
  }));
  void syncShieldMode();
});

webext.contextMenus.onClicked.addListener((info) => {
  if (info.menuItemId === CONTEXT_MENU_ID && isWebUrl(info.linkUrl)) {
    void inspectLink(info.linkUrl).catch(() => undefined);
  }
});

webext.runtime.onMessage.addListener((message: unknown, sender, sendResponse) => {
  const request = message as {
    type?: string;
    tabId?: number;
    url?: string;
    includeDomainAge?: boolean;
    includeDetailedTls?: boolean;
    includeLocalTlsHelper?: boolean;
    windowId?: number;
    hostname?: string;
    enabled?: boolean;
    analysis?: PageAnalysisResult;
    pack?: ThreatIntelPack;
    token?: string;
  };

  if (request.type === MESSAGE.networkContext && isWebUrl(request.url)) {
    void (async () => {
      const parsed = new URL(request.url!);
      let certificate = certificateForTab(request.tabId, request.url!, Boolean(request.includeDetailedTls));
      let tlsLookup: NetworkContextResponse["tlsLookup"] = certificate.source?.includes("Firefox") ? "browser" : "transport";
      if (request.includeLocalTlsHelper && parsed.protocol === "https:" && tlsLookup !== "browser") {
        try {
          const local = await localTlsCertificate(parsed.hostname);
          if (local) {
            certificate = local;
            tlsLookup = "local-helper";
          }
        } catch {
          tlsLookup = "unavailable";
        }
      }
      const response: NetworkContextResponse = {
        ok: true,
        metadata: {
          redirects: redirects.metadata(request.tabId, request.url!),
          certificate
        },
        domainLookup: "disabled",
        tlsLookup
      };
      if (request.includeDomainAge) {
        const allowed = await webext.permissions.contains({ origins: ["https://data.iana.org/*", "https://rdap.org/*"] });
        if (allowed) {
          try {
            response.metadata.domainAge = await domainAge(parsed.hostname);
            response.domainLookup = response.metadata.domainAge ? "complete" : "unavailable";
          } catch { response.domainLookup = "unavailable"; }
        } else response.domainLookup = "unavailable";
      }
      sendResponse(response);
    })();
    return true;
  }

  if (request.type === MESSAGE.captureVisibleTab) {
    const capture = request.windowId === undefined
      ? webext.tabs.captureVisibleTab({ format: "jpeg", quality: 72 })
      : webext.tabs.captureVisibleTab(request.windowId, { format: "jpeg", quality: 72 });
    void capture.then((dataUrl) => sendResponse({ ok: true, dataUrl }))
      .catch((error: unknown) => sendResponse({ ok: false, error: error instanceof Error ? error.message : String(error) }));
    return true;
  }

  if (request.type === MESSAGE.deepEvent) {
    if (sender.tab?.id !== undefined) {
      void webext.action.setBadgeText({ tabId: sender.tab.id, text: "!" });
      void webext.action.setBadgeBackgroundColor({ tabId: sender.tab.id, color: "#b6792d" });
    }
    sendResponse({ ok: true });
    return false;
  }

  if (request.type === MESSAGE.analysisComplete && request.analysis && request.tabId !== undefined) {
    void badgeForAnalysis(request.tabId, request.analysis);
    sendResponse({ ok: true });
    return false;
  }

  if (request.type === MESSAGE.threatUpdate) {
    void (async () => {
      configureThreatAlarm(request.enabled !== false);
      if (request.enabled === false) { sendResponse({ ok: true }); return; }
      sendResponse({ ok: true, status: await updateThreatFeed() });
    })();
    return true;
  }

  if (request.type === MESSAGE.threatCheck && request.hostname) {
    void (async () => {
      const result = await checkLocalThreats(request.hostname!);
      sendResponse(result.available
        ? { ok: true, available: true, match: result.match }
        : { ok: true, available: false });
    })().catch((error: unknown) => sendResponse({ ok: false, error: error instanceof Error ? error.message : String(error) }));
    return true;
  }

  if (request.type === MESSAGE.threatStatus) {
    void webext.storage.local.get(STORAGE_KEYS.threatStatus).then((stored) =>
      sendResponse({ ok: true, status: stored[STORAGE_KEYS.threatStatus] as ThreatPackStatus | undefined })
    );
    return true;
  }

  if (request.type === MESSAGE.threatReload) {
    threatPackMemory = undefined;
    trustedThreatPackMemory = undefined;
    void syncShieldMode().then((shield) => sendResponse({ ok: true, shield }));
    return true;
  }

  if (request.type === MESSAGE.threatImport && request.pack) {
    void installTrustedThreatPack(request.pack)
      .then((result) => sendResponse(result))
      .catch((error: unknown) => sendResponse({ ok: false, error: error instanceof Error ? error.message : String(error) }));
    return true;
  }

  if (request.type === MESSAGE.shieldSync) {
    void syncShieldMode()
      .then((shield) => sendResponse({ ok: true, shield }))
      .catch((error: unknown) => sendResponse({ ok: false, error: error instanceof Error ? error.message : String(error) }));
    return true;
  }

  if (request.type === MESSAGE.shieldBlockedDetails) {
    void (async () => {
      const record = await lookupShieldBlockToken(request.token ?? "");
      if (!record) {
        sendResponse({ ok: false, error: "This block record has expired or is unavailable." });
        return;
      }
      sendResponse({ ok: true, hostname: record.hostname, source: record.source });
    })().catch((error: unknown) => sendResponse({ ok: false, error: error instanceof Error ? error.message : String(error) }));
    return true;
  }

  if (request.type === MESSAGE.shieldAllowOnce) {
    void (async () => {
      const record = await lookupShieldBlockToken(request.token ?? "");
      if (!record) {
        sendResponse({ ok: false, error: "This block record has expired or is unavailable." });
        return;
      }
      const tabId = sender.tab?.id;
      if (tabId === undefined) {
        sendResponse({ ok: false, error: "A browser tab is required for a one-time exception." });
        return;
      }
      await dnrShield.allowOnce(callerVerifiedExactDomain(record.hostname), { tabId });
      sendResponse({ ok: true, hostname: record.hostname });
    })().catch((error: unknown) => sendResponse({ ok: false, error: error instanceof Error ? error.message : String(error) }));
    return true;
  }

  return false;
});
