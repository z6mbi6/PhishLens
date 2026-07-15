import type { NetworkMetadata, PageAnalysisResult } from "../analysis/types";
import type { LayoutFingerprint } from "../vision";

export const MESSAGE = {
  analyze: "PHISHLENS_ANALYZE",
  clearHighlights: "PHISHLENS_CLEAR_HIGHLIGHTS",
  highlight: "PHISHLENS_HIGHLIGHT",
  networkContext: "PHISHLENS_NETWORK_CONTEXT",
  captureVisibleTab: "PHISHLENS_CAPTURE_VISIBLE_TAB",
  deepEvent: "PHISHLENS_DEEP_EVENT",
  analysisComplete: "PHISHLENS_ANALYSIS_COMPLETE",
  threatUpdate: "PHISHLENS_THREAT_UPDATE",
  threatCheck: "PHISHLENS_THREAT_CHECK",
  threatStatus: "PHISHLENS_THREAT_STATUS",
  threatReload: "PHISHLENS_THREAT_RELOAD",
  threatImport: "PHISHLENS_THREAT_IMPORT",
  shieldSync: "PHISHLENS_SHIELD_SYNC",
  shieldBlockedDetails: "PHISHLENS_SHIELD_BLOCKED_DETAILS",
  shieldAllowOnce: "PHISHLENS_SHIELD_ALLOW_ONCE",
  credentialGuard: "PHISHLENS_CREDENTIAL_GUARD"
} as const;

export type CredentialGuardSignal =
  | {
      kind: "trusted-exact-threat-match";
      hostname: string;
      exact: true;
      checkedLocally: true;
      signatureVerified: true;
    }
  | {
      kind: "brand-impersonation";
      brand: string;
      source: "static-lookalike-login" | "visual-login";
      officialUrl?: string;
    };

/** Replaces the previous state; scannedUrl prevents arming a tab after it navigates. */
export interface ReplaceCredentialGuardMessage {
  type: typeof MESSAGE.credentialGuard;
  command: "replace";
  scannedUrl: string;
  signals: CredentialGuardSignal[];
}

export interface ClearCredentialGuardMessage {
  type: typeof MESSAGE.credentialGuard;
  command: "clear";
}

export type CredentialGuardMessage = ReplaceCredentialGuardMessage | ClearCredentialGuardMessage;

export interface CredentialGuardResponse {
  ok: boolean;
  armed: boolean;
  error?: string;
}

export interface AnalyzePageMessage {
  type: typeof MESSAGE.analyze;
  metadata?: NetworkMetadata;
  highlight?: boolean;
}

export interface HighlightMessage {
  type: typeof MESSAGE.highlight;
  selectors: string[];
}

export interface AnalyzePageResponse {
  ok: boolean;
  result?: PageAnalysisResult;
  /** Geometry only: no text, values, attributes, URLs, or selectors. */
  layoutFingerprint?: LayoutFingerprint;
  error?: string;
}

export interface NetworkContextResponse {
  ok: boolean;
  metadata: NetworkMetadata;
  domainLookup?: "disabled" | "unavailable" | "complete";
  tlsLookup?: "transport" | "browser" | "local-helper" | "unavailable";
}

export interface ExtensionSettings {
  domainAgeLookup: boolean;
  autoHighlight: boolean;
  deepScan: boolean;
  detailedTls: boolean;
  localTlsHelper: boolean;
  threatIntel: boolean;
  /** Browser-native blocking for authenticated exact-domain entries only. */
  shieldMode: boolean;
  /** Pauses risky password submissions only on a tab the user explicitly scanned. */
  credentialGuard: boolean;
  historyEnabled: boolean;
  visualThreshold: number;
}

export const DEFAULT_SETTINGS: ExtensionSettings = {
  domainAgeLookup: false,
  autoHighlight: false,
  deepScan: false,
  detailedTls: false,
  localTlsHelper: false,
  threatIntel: false,
  shieldMode: false,
  credentialGuard: true,
  historyEnabled: false,
  visualThreshold: 0.84
};

export const STORAGE_KEYS = {
  settings: "phishlens.settings",
  lastReport: "phishlens.lastReport",
  reportHistory: "phishlens.reportHistory",
  visualTemplates: "phishlens.visualTemplates",
  visualTrustedKeys: "phishlens.visualTrustedKeys",
  threatPack: "phishlens.threatPack",
  threatStatus: "phishlens.threatStatus",
  trustedThreatPack: "phishlens.trustedThreatPack",
  threatTrustedKeys: "phishlens.threatTrustedKeys",
  threatRevisionLedger: "phishlens.threatRevisionLedger",
  shieldStatus: "phishlens.shieldStatus",
  shieldBlockTokens: "phishlens.shieldBlockTokens"
} as const;

/** Ed25519 publisher key the user explicitly trusted for signed threat packs. */
export interface StoredThreatTrustedKey {
  keyId: string;
  /** Canonical base64 encoding of the raw 32-byte Ed25519 public key. */
  publicKey: string;
}

/** Last accepted revision per signed feed; used to reject rollbacks. */
export interface ThreatRevisionLedgerEntry {
  feedId: string;
  revision: number;
  digest: string;
  installedAt: string;
  source?: string;
}

export type ThreatRevisionLedger = Record<string, ThreatRevisionLedgerEntry>;

/** Persisted Shield Mode summary for the options page. */
export interface ShieldStatus {
  enabled: boolean;
  supported: boolean;
  temporaryAllowSupported: boolean;
  blockedDomainCount: number;
  enforcementEligible: boolean;
  source?: string;
  feedId?: string;
  revision?: number;
  lastSyncedAt?: string;
  lastError?: string;
}

export interface ShieldBlockTokenRecord {
  token: string;
  hostname: string;
  source: string;
  createdAt: number;
}
