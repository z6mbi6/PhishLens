export const THREAT_PACK_SCHEMA_VERSION = 2 as const;
export const LEGACY_THREAT_PACK_SCHEMA_VERSION = 1 as const;

/** Version 2 signatures identify a key in a caller-owned trust store. */
export interface ThreatPackSignature {
  algorithm: "Ed25519";
  keyId: string;
  /** Base64-encoded 64-byte Ed25519 signature over the canonical payload. */
  value: string;
}

/** Parsed only so an existing v1 pack can continue to provide local warnings. */
export interface LegacyThreatPackSignature {
  algorithm: "Ed25519";
  /** Embedded keys are untrusted and are never used to authorize enforcement. */
  publicKey: string;
  value: string;
}

interface ThreatIntelPackBase {
  source: string;
  generatedAt: string;
  expiresAt?: string;
  entryCount: number;
  hashAlgorithm: "SHA-256";
  /** Sorted SHA-256 hashes of normalized hostnames. Raw feed URLs are discarded. */
  domainHashes: string[];
  /** SHA-256 digest of the version-specific canonical payload. */
  digest: string;
}

export interface ThreatIntelPackV2 extends ThreatIntelPackBase {
  schemaVersion: typeof THREAT_PACK_SCHEMA_VERSION;
  /** Stable logical identity for revision and rollback comparisons. */
  feedId: string;
  /** Positive, monotonically increasing feed revision. */
  revision: number;
  /** Exact normalized domains that a verified pack authorizes for blocking. */
  blockDomains: string[];
  signature?: ThreatPackSignature;
}

export interface LegacyThreatIntelPackV1 extends ThreatIntelPackBase {
  schemaVersion: typeof LEGACY_THREAT_PACK_SCHEMA_VERSION;
  signature?: LegacyThreatPackSignature;
}

export type ThreatIntelPack = ThreatIntelPackV2 | LegacyThreatIntelPackV1;

export type TrustedEd25519Key = string | Uint8Array | CryptoKey;
export type TrustedThreatPackKeys =
  | ReadonlyMap<string, TrustedEd25519Key>
  | Readonly<Record<string, TrustedEd25519Key>>;

export type ThreatPackVerificationMode = "reject" | "warn-only" | "enforce";

export type ThreatPackVerificationCode =
  | "invalid-shape"
  | "unsupported-schema"
  | "feed-too-large"
  | "invalid-feed-id"
  | "invalid-revision"
  | "invalid-source"
  | "invalid-generated-at"
  | "generated-in-future"
  | "invalid-expires-at"
  | "expires-before-generated"
  | "expired"
  | "invalid-entry-count"
  | "entry-limit-exceeded"
  | "invalid-domain-hash"
  | "noncanonical-domain-hashes"
  | "block-domain-limit-exceeded"
  | "invalid-block-domain"
  | "noncanonical-block-domains"
  | "invalid-digest"
  | "digest-mismatch"
  | "invalid-signature-shape"
  | "unknown-signing-key"
  | "invalid-signature"
  | "legacy-v1"
  | "legacy-embedded-key-ignored"
  | "unsigned"
  | "missing-expiry";

export interface ThreatPackVerificationResult {
  /** Safe to use for local hash-based warnings. */
  valid: boolean;
  integrityVerified: boolean;
  signatureVerified: boolean;
  enforcementEligible: boolean;
  mode: ThreatPackVerificationMode;
  errors: ThreatPackVerificationCode[];
  warnings: ThreatPackVerificationCode[];
  schemaVersion?: 1 | 2;
  feedId?: string;
  revision?: number;
  digest?: string;
}

export interface ThreatMatch {
  matched: boolean;
  checkedAt: string;
  source?: string;
  matchedScope?: "hostname" | "parent-domain";
  packGeneratedAt?: string;
  signatureVerified?: boolean;
  verificationMode?: ThreatPackVerificationMode;
  enforcementEligible?: boolean;
}

export interface ThreatEnforcementDecision {
  blocked: boolean;
  normalizedHostname?: string;
  verification: ThreatPackVerificationResult;
  reason: "exact-signed-block" | "not-listed" | "pack-not-enforceable" | "invalid-hostname";
}

export type ThreatPackUpdateReason =
  | "first-install"
  | "newer-revision"
  | "already-installed"
  | "different-feed"
  | "rollback"
  | "revision-conflict";

export interface ThreatPackUpdateDecision {
  allowed: boolean;
  idempotent: boolean;
  reason: ThreatPackUpdateReason;
}

export interface ThreatPackStatus {
  available: boolean;
  source?: string;
  entryCount?: number;
  generatedAt?: string;
  expiresAt?: string;
  digest?: string;
  signatureVerified?: boolean;
  lastError?: string;
}
