import {
  LEGACY_THREAT_PACK_SCHEMA_VERSION,
  THREAT_PACK_SCHEMA_VERSION,
  type LegacyThreatIntelPackV1,
  type ThreatEnforcementDecision,
  type ThreatIntelPack,
  type ThreatIntelPackV2,
  type ThreatMatch,
  type ThreatPackSignature,
  type ThreatPackUpdateDecision,
  type ThreatPackVerificationCode,
  type ThreatPackVerificationResult,
  type TrustedEd25519Key,
  type TrustedThreatPackKeys,
} from "./types";
import { parseDomainParts } from "../analysis/domain/parser";

export {
  LEGACY_THREAT_PACK_SCHEMA_VERSION,
  THREAT_PACK_SCHEMA_VERSION,
} from "./types";
export type {
  LegacyThreatIntelPackV1,
  LegacyThreatPackSignature,
  ThreatEnforcementDecision,
  ThreatIntelPack,
  ThreatIntelPackV2,
  ThreatMatch,
  ThreatPackSignature,
  ThreatPackStatus,
  ThreatPackUpdateDecision,
  ThreatPackUpdateReason,
  ThreatPackVerificationCode,
  ThreatPackVerificationMode,
  ThreatPackVerificationResult,
  TrustedEd25519Key,
  TrustedThreatPackKeys,
} from "./types";

const MAX_FEED_BYTES = 10 * 1024 * 1024;
const MAX_ENTRIES = 80_000;
const MAX_BLOCK_DOMAINS = 10_000;
const DEFAULT_FUTURE_SKEW_MS = 5 * 60 * 1000;
const HASH_PATTERN = /^[a-f0-9]{64}$/;
const FEED_ID_PATTERN = /^[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?$/;
const KEY_ID_PATTERN = /^[A-Za-z0-9](?:[A-Za-z0-9._:/-]{0,126}[A-Za-z0-9])?$/;
const hashIndexCache = new WeakMap<object, Set<string>>();

type V2CanonicalInput = Omit<ThreatIntelPackV2, "digest"> | ThreatIntelPackV2;
type V1CanonicalInput = Omit<LegacyThreatIntelPackV1, "digest"> | LegacyThreatIntelPackV1;

export interface VerifyThreatPackOptions {
  /** Trusted Ed25519 keys are supplied by policy, never read from the pack. */
  trustedKeys?: TrustedThreatPackKeys;
  now?: Date;
  /** Small tolerance for producer/consumer clock skew. Defaults to five minutes. */
  maxFutureSkewMs?: number;
}

export interface CreateThreatPackOptions {
  generatedAt?: Date;
  expiresAt?: Date;
  feedId?: string;
  revision?: number;
  blockDomains?: readonly string[];
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function base64ToBytes(value: string): Uint8Array {
  if (!value || value !== value.trim() || /\s/.test(value)) throw new TypeError("Invalid base64 value.");
  const binary = atob(value);
  const canonicalInput = value.replace(/=+$/, "");
  const canonicalDecoded = btoa(binary).replace(/=+$/, "");
  if (canonicalInput !== canonicalDecoded) throw new TypeError("Non-canonical base64 value.");
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

function utf8(value: string): Uint8Array {
  return new TextEncoder().encode(value);
}

function asArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new ArrayBuffer(bytes.byteLength);
  new Uint8Array(copy).set(bytes);
  return copy;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value && typeof value === "object" && !Array.isArray(value));
}

function pushUnique(target: ThreatPackVerificationCode[], code: ThreatPackVerificationCode): void {
  if (!target.includes(code)) target.push(code);
}

export async function sha256Hex(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", asArrayBuffer(utf8(value)));
  return bytesToHex(new Uint8Array(digest));
}

export function normalizeThreatHostname(value: string): string | undefined {
  const trimmed = value.trim().toLowerCase();
  if (!trimmed || trimmed.startsWith("#")) return undefined;
  const hostfileParts = trimmed.split(/\s+/);
  const candidate = hostfileParts.length > 1 && /^(?:0\.0\.0\.0|127\.0\.0\.1|::1)$/.test(hostfileParts[0] ?? "")
    ? hostfileParts[1] ?? ""
    : trimmed;
  try {
    const parsed = new URL(candidate.includes("://") ? candidate : `https://${candidate}`);
    const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
    if (!hostname || hostname.length > 253 || hostname === "localhost" || hostname.endsWith(".localhost")) return undefined;
    return hostname;
  } catch {
    return undefined;
  }
}

/** Require an already-normalized, bare DNS name for an enforcement entry. */
export function normalizeBlockDomain(value: string): string | undefined {
  if (typeof value !== "string" || !value || value !== value.trim() || value !== value.toLowerCase()) return undefined;
  if (value.includes("://") || /[/\\?#@:*]/.test(value) || value.endsWith(".")) return undefined;
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(value)) return undefined;
  const normalized = normalizeThreatHostname(value);
  if (normalized !== value) return undefined;
  const labels = value.split(".");
  if (labels.length < 2 || labels.some((label) => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) return undefined;
  return normalized;
}

export function extractThreatHostnames(feedText: string): string[] {
  if (utf8(feedText).byteLength > MAX_FEED_BYTES) throw new RangeError("Threat feed exceeds the 10 MiB local import limit.");
  const hostnames = new Set<string>();
  for (const line of feedText.split(/\r?\n/)) {
    const hostname = normalizeThreatHostname(line);
    if (hostname) hostnames.add(hostname);
    if (hostnames.size > MAX_ENTRIES) throw new RangeError("Threat feed contains more than 80,000 unique hosts.");
  }
  return [...hostnames].sort();
}

/**
 * Return the exact bytes covered by both the digest and Ed25519 signature.
 * V2 includes every field that can affect warning or enforcement behavior,
 * plus the trusted-key routing identifier (but never the signature value).
 */
export function canonicalThreatPackPayload(pack: V2CanonicalInput | V1CanonicalInput): string {
  if (pack.schemaVersion === THREAT_PACK_SCHEMA_VERSION) {
    return JSON.stringify({
      schemaVersion: pack.schemaVersion,
      feedId: pack.feedId,
      revision: pack.revision,
      source: pack.source,
      generatedAt: pack.generatedAt,
      expiresAt: pack.expiresAt ?? null,
      entryCount: pack.entryCount,
      hashAlgorithm: pack.hashAlgorithm,
      domainHashes: pack.domainHashes,
      blockDomains: pack.blockDomains,
      signingKeyId: pack.signature?.keyId ?? null,
    });
  }
  // Preserve the original v1 digest format for warning-only migration.
  return JSON.stringify({
    schemaVersion: pack.schemaVersion,
    source: pack.source,
    generatedAt: pack.generatedAt,
    expiresAt: pack.expiresAt ?? null,
    hashAlgorithm: pack.hashAlgorithm,
    domainHashes: [...pack.domainHashes].sort(),
  });
}

async function hashHostnames(hostnames: readonly string[]): Promise<string[]> {
  const output: string[] = [];
  const chunkSize = 500;
  for (let index = 0; index < hostnames.length; index += chunkSize) {
    const chunk = hostnames.slice(index, index + chunkSize);
    output.push(...await Promise.all(chunk.map(sha256Hex)));
  }
  return output.sort();
}

function deriveFeedId(source: string): string {
  const normalized = source
    .toLowerCase()
    .normalize("NFKD")
    .replace(/[^a-z0-9._-]+/g, "-")
    .replace(/^[._-]+|[._-]+$/g, "")
    .slice(0, 64)
    .replace(/[._-]+$/g, "");
  return normalized && FEED_ID_PATTERN.test(normalized) ? normalized : "local-feed";
}

function canonicalBuilderBlockDomain(value: string): string {
  const normalized = value.trim().toLowerCase().replace(/\.$/, "");
  if (!normalizeBlockDomain(normalized)) throw new TypeError(`Invalid block domain: ${value}`);
  return normalized;
}

export async function createThreatPackFromText(
  feedText: string,
  source: string,
  options: CreateThreatPackOptions = {},
): Promise<ThreatIntelPackV2> {
  const cleanSource = source.trim().slice(0, 200);
  if (!cleanSource || /[\u0000-\u001f\u007f]/.test(cleanSource)) throw new TypeError("Threat pack source is invalid.");
  const feedId = options.feedId ?? deriveFeedId(cleanSource);
  if (!FEED_ID_PATTERN.test(feedId)) throw new TypeError("Threat pack feedId is invalid.");
  const revision = options.revision ?? 1;
  if (!Number.isSafeInteger(revision) || revision <= 0) throw new TypeError("Threat pack revision must be a positive integer.");
  const generatedAt = options.generatedAt ?? new Date();
  if (Number.isNaN(generatedAt.getTime())) throw new TypeError("Threat pack generatedAt is invalid.");
  if (options.expiresAt && options.expiresAt.getTime() <= generatedAt.getTime()) {
    throw new TypeError("Threat pack expiry must be after its generation time.");
  }

  const domainHashes = await hashHostnames(extractThreatHostnames(feedText));
  const blockDomains = [...new Set((options.blockDomains ?? []).map(canonicalBuilderBlockDomain))].sort();
  if (blockDomains.length > MAX_BLOCK_DOMAINS) throw new RangeError("Threat pack contains too many block domains.");
  const packWithoutDigest: Omit<ThreatIntelPackV2, "digest"> = {
    schemaVersion: THREAT_PACK_SCHEMA_VERSION,
    feedId,
    revision,
    source: cleanSource,
    generatedAt: generatedAt.toISOString(),
    expiresAt: options.expiresAt?.toISOString(),
    entryCount: domainHashes.length,
    hashAlgorithm: "SHA-256",
    domainHashes,
    blockDomains,
  };
  return {
    ...packWithoutDigest,
    digest: await sha256Hex(canonicalThreatPackPayload(packWithoutDigest)),
  };
}

function canonicalTimestamp(value: unknown): number | undefined {
  if (typeof value !== "string") return undefined;
  const milliseconds = Date.parse(value);
  if (!Number.isFinite(milliseconds) || new Date(milliseconds).toISOString() !== value) return undefined;
  return milliseconds;
}

function isStrictlySortedUnique(values: readonly string[]): boolean {
  return values.every((value, index) => index === 0 || values[index - 1]! < value);
}

function result(
  pack: Record<string, unknown> | undefined,
  errors: ThreatPackVerificationCode[],
  warnings: ThreatPackVerificationCode[],
  integrityVerified = false,
  signatureVerified = false,
): ThreatPackVerificationResult {
  const schema = pack?.schemaVersion === 1 || pack?.schemaVersion === 2 ? pack.schemaVersion : undefined;
  const valid = errors.length === 0 && integrityVerified;
  const hasExpiry = typeof pack?.expiresAt === "string";
  const enforcementEligible = valid && schema === 2 && signatureVerified && hasExpiry;
  return {
    valid,
    integrityVerified,
    signatureVerified,
    enforcementEligible,
    mode: !valid ? "reject" : enforcementEligible ? "enforce" : "warn-only",
    errors,
    warnings,
    schemaVersion: schema,
    feedId: typeof pack?.feedId === "string" ? pack.feedId : undefined,
    revision: typeof pack?.revision === "number" ? pack.revision : undefined,
    digest: typeof pack?.digest === "string" ? pack.digest : undefined,
  };
}

function resolveTrustedKey(keys: TrustedThreatPackKeys | undefined, keyId: string): TrustedEd25519Key | undefined {
  if (!keys) return undefined;
  const maybeMap = keys as ReadonlyMap<string, TrustedEd25519Key>;
  if (typeof maybeMap.get === "function") return maybeMap.get(keyId);
  const record = keys as Readonly<Record<string, TrustedEd25519Key>>;
  return Object.prototype.hasOwnProperty.call(record, keyId) ? record[keyId] : undefined;
}

function isCryptoKey(value: TrustedEd25519Key): value is CryptoKey {
  return Boolean(
    value
    && typeof value === "object"
    && !(value instanceof Uint8Array)
    && "algorithm" in value
    && "type" in value
    && "usages" in value
  );
}

async function importTrustedKey(value: TrustedEd25519Key): Promise<CryptoKey> {
  if (isCryptoKey(value)) return value;
  const bytes = typeof value === "string" ? base64ToBytes(value) : value;
  if (bytes.byteLength !== 32) throw new TypeError("Ed25519 public keys must contain 32 bytes.");
  return crypto.subtle.importKey(
    "raw",
    asArrayBuffer(bytes),
    { name: "Ed25519" },
    false,
    ["verify"],
  );
}

function validateCommonFields(
  pack: Record<string, unknown>,
  errors: ThreatPackVerificationCode[],
  options: VerifyThreatPackOptions,
): void {
  let encodedLength = Number.POSITIVE_INFINITY;
  try {
    encodedLength = utf8(JSON.stringify(pack)).byteLength;
  } catch {
    pushUnique(errors, "invalid-shape");
  }
  if (encodedLength > MAX_FEED_BYTES) pushUnique(errors, "feed-too-large");
  if (typeof pack.source !== "string" || !pack.source || pack.source.length > 200 || pack.source !== pack.source.trim() || /[\u0000-\u001f\u007f]/.test(pack.source)) {
    pushUnique(errors, "invalid-source");
  }

  const now = options.now?.getTime() ?? Date.now();
  const futureSkew = options.maxFutureSkewMs ?? DEFAULT_FUTURE_SKEW_MS;
  const generatedAt = canonicalTimestamp(pack.generatedAt);
  if (generatedAt === undefined) pushUnique(errors, "invalid-generated-at");
  else if (generatedAt > now + Math.max(0, futureSkew)) pushUnique(errors, "generated-in-future");

  let expiresAt: number | undefined;
  if (pack.expiresAt !== undefined) {
    expiresAt = canonicalTimestamp(pack.expiresAt);
    if (expiresAt === undefined) pushUnique(errors, "invalid-expires-at");
    else {
      if (generatedAt !== undefined && expiresAt <= generatedAt) pushUnique(errors, "expires-before-generated");
      if (expiresAt <= now) pushUnique(errors, "expired");
    }
  }

  if (pack.hashAlgorithm !== "SHA-256") pushUnique(errors, "invalid-shape");
  if (!Array.isArray(pack.domainHashes)) {
    pushUnique(errors, "invalid-shape");
    return;
  }
  if (pack.domainHashes.length > MAX_ENTRIES) pushUnique(errors, "entry-limit-exceeded");
  if (!Number.isSafeInteger(pack.entryCount) || (pack.entryCount as number) < 0 || pack.entryCount !== pack.domainHashes.length) {
    pushUnique(errors, "invalid-entry-count");
  }
  if (pack.domainHashes.some((hash) => typeof hash !== "string" || !HASH_PATTERN.test(hash))) {
    pushUnique(errors, "invalid-domain-hash");
  } else if (!isStrictlySortedUnique(pack.domainHashes as string[])) {
    pushUnique(errors, "noncanonical-domain-hashes");
  }
  if (typeof pack.digest !== "string" || !HASH_PATTERN.test(pack.digest)) pushUnique(errors, "invalid-digest");
}

function validateV2Fields(
  pack: Record<string, unknown>,
  errors: ThreatPackVerificationCode[],
  warnings: ThreatPackVerificationCode[],
): void {
  if (typeof pack.feedId !== "string" || !FEED_ID_PATTERN.test(pack.feedId)) pushUnique(errors, "invalid-feed-id");
  if (!Number.isSafeInteger(pack.revision) || (pack.revision as number) <= 0) pushUnique(errors, "invalid-revision");
  if (!Array.isArray(pack.blockDomains)) {
    pushUnique(errors, "invalid-shape");
  } else {
    if (pack.blockDomains.length > MAX_BLOCK_DOMAINS) pushUnique(errors, "block-domain-limit-exceeded");
    if (pack.blockDomains.some((domain) => typeof domain !== "string" || normalizeBlockDomain(domain) !== domain)) {
      pushUnique(errors, "invalid-block-domain");
    } else if (!isStrictlySortedUnique(pack.blockDomains as string[])) {
      pushUnique(errors, "noncanonical-block-domains");
    }
  }
  if (pack.expiresAt === undefined) pushUnique(warnings, "missing-expiry");
  if (pack.signature === undefined) {
    pushUnique(warnings, "unsigned");
    return;
  }
  if (!isRecord(pack.signature)) {
    pushUnique(errors, "invalid-signature-shape");
    return;
  }
  const signatureKeys = Object.keys(pack.signature).sort().join(",");
  if (
    signatureKeys !== "algorithm,keyId,value"
    || pack.signature.algorithm !== "Ed25519"
    || typeof pack.signature.keyId !== "string"
    || !KEY_ID_PATTERN.test(pack.signature.keyId)
    || typeof pack.signature.value !== "string"
  ) {
    pushUnique(errors, "invalid-signature-shape");
  }
}

/**
 * Verify freshness and integrity for warning use, then authenticate v2 packs
 * against caller-supplied keys before marking them enforcement-eligible.
 */
export async function verifyThreatPack(
  candidate: ThreatIntelPack | unknown,
  options: VerifyThreatPackOptions = {},
): Promise<ThreatPackVerificationResult> {
  const errors: ThreatPackVerificationCode[] = [];
  const warnings: ThreatPackVerificationCode[] = [];
  if (!isRecord(candidate)) return result(undefined, ["invalid-shape"], warnings);
  const pack = candidate;
  if (pack.schemaVersion !== THREAT_PACK_SCHEMA_VERSION && pack.schemaVersion !== LEGACY_THREAT_PACK_SCHEMA_VERSION) {
    return result(pack, ["unsupported-schema"], warnings);
  }

  validateCommonFields(pack, errors, options);
  if (pack.schemaVersion === THREAT_PACK_SCHEMA_VERSION) {
    validateV2Fields(pack, errors, warnings);
  } else {
    pushUnique(warnings, "legacy-v1");
    if (pack.signature !== undefined) pushUnique(warnings, "legacy-embedded-key-ignored");
    else pushUnique(warnings, "unsigned");
  }
  if (errors.length) return result(pack, errors, warnings);

  let payload: string;
  try {
    payload = canonicalThreatPackPayload(pack as unknown as ThreatIntelPack);
  } catch {
    return result(pack, ["invalid-shape"], warnings);
  }
  const expectedDigest = await sha256Hex(payload);
  if (expectedDigest !== pack.digest) return result(pack, ["digest-mismatch"], warnings);

  if (pack.schemaVersion === LEGACY_THREAT_PACK_SCHEMA_VERSION || pack.signature === undefined) {
    return result(pack, errors, warnings, true, false);
  }
  const signature = pack.signature as unknown as ThreatPackSignature;
  const trusted = resolveTrustedKey(options.trustedKeys, signature.keyId);
  if (!trusted) return result(pack, ["unknown-signing-key"], warnings, true, false);
  try {
    const signatureBytes = base64ToBytes(signature.value);
    if (signatureBytes.byteLength !== 64) throw new TypeError("Ed25519 signatures must contain 64 bytes.");
    const publicKey = await importTrustedKey(trusted);
    const verified = await crypto.subtle.verify(
      { name: "Ed25519" },
      publicKey,
      asArrayBuffer(signatureBytes),
      asArrayBuffer(utf8(payload)),
    );
    if (!verified) return result(pack, ["invalid-signature"], warnings, true, false);
    return result(pack, errors, warnings, true, true);
  } catch {
    return result(pack, ["invalid-signature"], warnings, true, false);
  }
}

function hostnameScopes(hostname: string): Array<{ value: string; scope: ThreatMatch["matchedScope"] }> {
  const normalized = normalizeThreatHostname(hostname);
  if (!normalized) return [];
  const labels = normalized.split(".");
  const registrable = parseDomainParts(normalized).registrableDomain;
  const minimumLabels = Math.max(2, registrable.split(".").length);
  const scopes: Array<{ value: string; scope: ThreatMatch["matchedScope"] }> = [{ value: normalized, scope: "hostname" }];
  for (let index = 1; labels.length - index >= minimumLabels; index += 1) {
    scopes.push({ value: labels.slice(index).join("."), scope: "parent-domain" });
  }
  return scopes;
}

/** Hash matching remains available to every valid pack, including unsigned v2 and legacy v1. */
export async function checkThreatPack(
  hostname: string,
  pack: ThreatIntelPack,
  options: VerifyThreatPackOptions = {},
): Promise<ThreatMatch> {
  const verification = await verifyThreatPack(pack, options);
  if (!verification.valid) throw new TypeError(`Threat-intelligence pack was rejected: ${verification.errors.join(", ")}.`);
  let hashes = hashIndexCache.get(pack);
  if (!hashes) {
    hashes = new Set(pack.domainHashes);
    hashIndexCache.set(pack, hashes);
  }
  for (const candidate of hostnameScopes(hostname)) {
    if (hashes.has(await sha256Hex(candidate.value))) {
      return {
        matched: true,
        checkedAt: new Date().toISOString(),
        source: pack.source,
        matchedScope: candidate.scope,
        packGeneratedAt: pack.generatedAt,
        signatureVerified: verification.signatureVerified,
        verificationMode: verification.mode,
        enforcementEligible: verification.enforcementEligible,
      };
    }
  }
  return {
    matched: false,
    checkedAt: new Date().toISOString(),
    source: pack.source,
    packGeneratedAt: pack.generatedAt,
    signatureVerified: verification.signatureVerified,
    verificationMode: verification.mode,
    enforcementEligible: verification.enforcementEligible,
  };
}

/** Only an exact domain in an authenticated, fresh v2 block list can block. */
export async function checkThreatPackEnforcement(
  hostname: string,
  pack: ThreatIntelPack,
  options: VerifyThreatPackOptions,
): Promise<ThreatEnforcementDecision> {
  const verification = await verifyThreatPack(pack, options);
  const normalized = normalizeBlockDomain(hostname.trim().toLowerCase().replace(/\.$/, ""));
  if (!normalized) return { blocked: false, verification, reason: "invalid-hostname" };
  if (!verification.enforcementEligible || pack.schemaVersion !== THREAT_PACK_SCHEMA_VERSION) {
    return { blocked: false, normalizedHostname: normalized, verification, reason: "pack-not-enforceable" };
  }
  const blocked = pack.blockDomains.includes(normalized);
  return {
    blocked,
    normalizedHostname: normalized,
    verification,
    reason: blocked ? "exact-signed-block" : "not-listed",
  };
}

/**
 * Compare already-verified v2 packs for one feed. Exact digest replay is
 * idempotent; lower revisions and equal-revision mutations are rejected.
 */
export function evaluateThreatPackUpdate(
  previous: Pick<ThreatIntelPackV2, "feedId" | "revision" | "digest"> | undefined,
  candidate: Pick<ThreatIntelPackV2, "feedId" | "revision" | "digest">,
): ThreatPackUpdateDecision {
  if (!previous) return { allowed: true, idempotent: false, reason: "first-install" };
  if (previous.feedId !== candidate.feedId) return { allowed: false, idempotent: false, reason: "different-feed" };
  if (previous.digest === candidate.digest) return { allowed: true, idempotent: true, reason: "already-installed" };
  if (candidate.revision < previous.revision) return { allowed: false, idempotent: false, reason: "rollback" };
  if (candidate.revision === previous.revision) return { allowed: false, idempotent: false, reason: "revision-conflict" };
  return { allowed: true, idempotent: false, reason: "newer-revision" };
}

export function assertThreatPackUpdate(
  previous: Pick<ThreatIntelPackV2, "feedId" | "revision" | "digest"> | undefined,
  candidate: Pick<ThreatIntelPackV2, "feedId" | "revision" | "digest">,
): ThreatPackUpdateDecision {
  const decision = evaluateThreatPackUpdate(previous, candidate);
  if (!decision.allowed) throw new TypeError(`Threat pack update rejected: ${decision.reason}.`);
  return decision;
}
