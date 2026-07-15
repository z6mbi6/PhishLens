import { isVisualFingerprint } from "./fingerprint";
import { isLayoutFingerprint } from "./layout";
import {
  TEMPLATE_PACK_FORMAT,
  TEMPLATE_PACK_INTEGRITY_ALGORITHM,
  TEMPLATE_PACK_SIGNATURE_ALGORITHM,
  type BrandTemplate,
  type ExportTemplatePackOptions,
  type ImportedTemplatePack,
  type ImportTemplatePackOptions,
  type TemplateCalibration,
  type TemplatePackEnvelope,
  type TemplatePackPayload,
} from "./types";

const DEFAULT_MAX_PACK_BYTES = 5 * 1024 * 1024;
const DEFAULT_MAX_TEMPLATES = 500;
const DEFAULT_MAX_VARIANTS = 10_000;
const SIGNATURE_CONTEXT = new TextEncoder().encode(
  "PhishLens template pack signature v1\0",
);

/**
 * Canonically serialize a template pack, adding SHA-256 integrity and an
 * optional ECDSA P-256 signature. No storage, key generation, or I/O occurs.
 */
export async function exportTemplatePack(
  payload: TemplatePackPayload,
  options: ExportTemplatePackOptions = {},
): Promise<string> {
  validateTemplatePackPayload(payload, {
    maxTemplates: DEFAULT_MAX_TEMPLATES,
    maxVariants: DEFAULT_MAX_VARIANTS,
  });
  validateSigningOptions(options);

  const payloadJson = canonicalizeJson(payload);
  const payloadBytes = new TextEncoder().encode(payloadJson);
  const digestBytes = await sha256(payloadBytes);
  const integrity = {
    algorithm: TEMPLATE_PACK_INTEGRITY_ALGORITHM,
    digest: encodeBase64Url(digestBytes),
  } as const;

  let envelope: TemplatePackEnvelope;
  if (options.signingKey) {
    const keyId = options.keyId!;
    const signatureBytes = await signPayload(payloadBytes, options.signingKey);
    envelope = {
      format: TEMPLATE_PACK_FORMAT,
      payload,
      integrity,
      signature: {
        algorithm: TEMPLATE_PACK_SIGNATURE_ALGORITHM,
        keyId,
        value: encodeBase64Url(signatureBytes),
      },
    };
  } else {
    envelope = { format: TEMPLATE_PACK_FORMAT, payload, integrity };
  }
  return canonicalizeJson(envelope);
}

/**
 * Parse, bound, integrity-check, signature-check, and schema-check a pack.
 * A present signature is never silently ignored: a trusted matching key is
 * required even when requireSignature is false.
 */
export async function importTemplatePack(
  serialized: string,
  options: ImportTemplatePackOptions = {},
): Promise<ImportedTemplatePack> {
  const limits = resolveImportLimits(options);
  if (typeof serialized !== "string") {
    throw new TypeError("Serialized template pack must be a string");
  }
  if (new TextEncoder().encode(serialized).byteLength > limits.maxBytes) {
    throw new RangeError("Template pack exceeds maxBytes");
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(serialized) as unknown;
  } catch {
    throw new TypeError("Template pack is not valid JSON");
  }
  const envelope = assertEnvelope(parsed);
  const payloadJson = canonicalizeJson(envelope.payload);
  const payloadBytes = new TextEncoder().encode(payloadJson);

  const expectedDigest = decodeBase64Url(
    envelope.integrity.digest,
    "integrity digest",
  );
  const actualDigest = await sha256(payloadBytes);
  if (!equalBytes(expectedDigest, actualDigest)) {
    throw new Error("Template pack integrity check failed");
  }

  let signatureVerified = false;
  let signerKeyId: string | undefined;
  if (envelope.signature) {
    const keyId = envelope.signature.keyId;
    const key = ownProperty(options.verificationKeys, keyId);
    if (!key) {
      throw new Error(`No trusted verification key for template pack keyId "${keyId}"`);
    }
    assertEcKey(key, "verify");
    const signature = decodeBase64Url(
      envelope.signature.value,
      "signature",
    );
    const valid = await getSubtleCrypto().verify(
      { name: "ECDSA", hash: "SHA-256" },
      key,
      signature,
      signatureMessage(payloadBytes),
    );
    if (!valid) {
      throw new Error("Template pack signature verification failed");
    }
    signatureVerified = true;
    signerKeyId = keyId;
  } else if (options.requireSignature) {
    throw new Error("A signed template pack is required");
  }

  validateTemplatePackPayload(envelope.payload, limits);
  return {
    payload: envelope.payload,
    integrityVerified: true,
    signatureVerified,
    ...(signerKeyId ? { signerKeyId } : {}),
  };
}

/** Stable JSON used by integrity/signature operations; useful for diagnostics. */
export function canonicalizeTemplatePackPayload(
  payload: TemplatePackPayload,
): string {
  validateTemplatePackPayload(payload, {
    maxTemplates: DEFAULT_MAX_TEMPLATES,
    maxVariants: DEFAULT_MAX_VARIANTS,
  });
  return canonicalizeJson(payload);
}

function assertEnvelope(value: unknown): TemplatePackEnvelope {
  assertRecord(value, "template pack envelope");
  assertOnlyKeys(value, ["format", "payload", "integrity", "signature"]);
  if (value.format !== TEMPLATE_PACK_FORMAT) {
    throw new TypeError("Unsupported template pack format");
  }
  assertRecord(value.integrity, "template pack integrity");
  assertOnlyKeys(value.integrity, ["algorithm", "digest"]);
  if (
    value.integrity.algorithm !== TEMPLATE_PACK_INTEGRITY_ALGORITHM ||
    typeof value.integrity.digest !== "string"
  ) {
    throw new TypeError("Unsupported or malformed template pack integrity data");
  }

  if (value.signature !== undefined) {
    assertRecord(value.signature, "template pack signature");
    assertOnlyKeys(value.signature, ["algorithm", "keyId", "value"]);
    if (
      value.signature.algorithm !== TEMPLATE_PACK_SIGNATURE_ALGORITHM ||
      !isNonEmptyString(value.signature.keyId, 200) ||
      typeof value.signature.value !== "string"
    ) {
      throw new TypeError("Unsupported or malformed template pack signature");
    }
  }
  assertRecord(value.payload, "template pack payload");
  return value as unknown as TemplatePackEnvelope;
}

function validateTemplatePackPayload(
  payload: TemplatePackPayload,
  limits: { maxTemplates: number; maxVariants: number },
): void {
  assertRecord(payload, "template pack payload");
  assertOnlyKeys(payload, ["id", "revision", "createdAt", "templates"]);
  if (!isNonEmptyString(payload.id, 200)) {
    throw new TypeError("Template pack id is required and must be at most 200 characters");
  }
  if (!isNonEmptyString(payload.revision, 200)) {
    throw new TypeError("Template pack revision is required and must be at most 200 characters");
  }
  if (
    payload.createdAt !== undefined &&
    !isNonEmptyString(payload.createdAt, 100)
  ) {
    throw new TypeError("Template pack createdAt must be a short non-empty string");
  }
  if (!Array.isArray(payload.templates)) {
    throw new TypeError("Template pack templates must be an array");
  }
  if (payload.templates.length > limits.maxTemplates) {
    throw new RangeError("Template pack exceeds maxTemplates");
  }

  const templateIds = new Set<string>();
  let variantCount = 0;
  for (const template of payload.templates) {
    validateBrandTemplate(template, templateIds);
    templateIds.add(template.id);
    variantCount += template.variants.length;
    if (variantCount > limits.maxVariants) {
      throw new RangeError("Template pack exceeds maxVariants");
    }
  }
}

function validateBrandTemplate(
  template: BrandTemplate,
  seenIds: ReadonlySet<string>,
): void {
  assertRecord(template, "brand template");
  assertOnlyKeys(template, [
    "id",
    "brand",
    "variants",
    "officialDomains",
    "revision",
    "calibration",
  ]);
  if (!isNonEmptyString(template.id, 200) || seenIds.has(template.id)) {
    throw new TypeError("Brand template id is invalid or duplicated");
  }
  if (!isNonEmptyString(template.brand, 200)) {
    throw new TypeError(`Brand template "${template.id}" has an invalid brand`);
  }
  if (!Array.isArray(template.variants) || template.variants.length === 0) {
    throw new TypeError(`Brand template "${template.id}" has no variants`);
  }
  if (
    template.revision !== undefined &&
    !isNonEmptyString(template.revision, 200)
  ) {
    throw new TypeError(`Brand template "${template.id}" has an invalid revision`);
  }
  if (template.officialDomains !== undefined) {
    if (
      !Array.isArray(template.officialDomains) ||
      template.officialDomains.some((domain) => !isNonEmptyString(domain, 253))
    ) {
      throw new TypeError(`Brand template "${template.id}" has invalid domains`);
    }
  }
  if (template.calibration !== undefined) {
    validateCalibration(template.calibration);
  }

  const variantIds = new Set<string>();
  for (const variant of template.variants) {
    assertRecord(variant, "brand template variant");
    assertOnlyKeys(variant, ["id", "fingerprint", "layoutFingerprint"]);
    if (!isNonEmptyString(variant.id, 200) || variantIds.has(variant.id)) {
      throw new TypeError(
        `Brand template "${template.id}" has an invalid or duplicate variant id`,
      );
    }
    variantIds.add(variant.id);
    if (!isVisualFingerprint(variant.fingerprint)) {
      throw new TypeError(`Brand template "${template.id}/${variant.id}" has an invalid screenshot fingerprint`);
    }
    if (
      variant.layoutFingerprint !== undefined &&
      !isLayoutFingerprint(variant.layoutFingerprint)
    ) {
      throw new TypeError(`Brand template "${template.id}/${variant.id}" has an invalid layout fingerprint`);
    }
  }
}

function validateCalibration(calibration: TemplateCalibration): void {
  assertRecord(calibration, "template calibration");
  assertOnlyKeys(calibration, [
    "minScore",
    "possibleThreshold",
    "strongThreshold",
    "screenshotWeights",
    "layoutWeights",
    "pageWeights",
  ]);
  validateOptionalUnit(calibration.minScore, "calibration minScore");
  validateOptionalUnit(
    calibration.possibleThreshold,
    "calibration possibleThreshold",
  );
  validateOptionalUnit(
    calibration.strongThreshold,
    "calibration strongThreshold",
  );
  const possibleThreshold = calibration.possibleThreshold;
  const strongThreshold = calibration.strongThreshold;
  if (
    typeof possibleThreshold === "number" &&
    typeof strongThreshold === "number" &&
    possibleThreshold > strongThreshold
  ) {
    throw new RangeError("Calibration possibleThreshold exceeds strongThreshold");
  }
  validateWeightRecord(calibration.screenshotWeights, [
    "perceptual",
    "difference",
    "color",
    "aspectRatio",
  ]);
  validateWeightRecord(calibration.layoutWeights, [
    "occupancy",
    "roles",
    "counts",
    "aspectRatio",
  ]);
  validateWeightRecord(calibration.pageWeights, ["screenshot", "layout"]);
}

function validateWeightRecord(
  value: unknown,
  allowedKeys: readonly string[],
): void {
  if (value === undefined) {
    return;
  }
  assertRecord(value, "calibration weights");
  assertOnlyKeys(value, allowedKeys);
  for (const weight of Object.values(value)) {
    if (typeof weight !== "number" || !Number.isFinite(weight) || weight < 0) {
      throw new RangeError("Calibration weights must be non-negative finite numbers");
    }
  }
}

function validateSigningOptions(options: ExportTemplatePackOptions): void {
  if (!!options.signingKey !== !!options.keyId) {
    throw new TypeError("signingKey and keyId must be provided together");
  }
  if (options.keyId !== undefined && !isNonEmptyString(options.keyId, 200)) {
    throw new TypeError("Template pack signing keyId is invalid");
  }
  if (options.signingKey) {
    assertEcKey(options.signingKey, "sign");
  }
}

function assertEcKey(key: CryptoKey, usage: "sign" | "verify"): void {
  const algorithm = key.algorithm as EcKeyAlgorithm;
  if (
    key.algorithm.name !== "ECDSA" ||
    algorithm.namedCurve !== "P-256" ||
    !key.usages.includes(usage)
  ) {
    throw new TypeError(`Template pack key must be ECDSA P-256 with ${usage} usage`);
  }
}

async function signPayload(
  payloadBytes: Uint8Array<ArrayBuffer>,
  key: CryptoKey,
): Promise<Uint8Array<ArrayBuffer>> {
  const signature = await getSubtleCrypto().sign(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    signatureMessage(payloadBytes),
  );
  return new Uint8Array(signature);
}

async function sha256(
  bytes: Uint8Array<ArrayBuffer>,
): Promise<Uint8Array<ArrayBuffer>> {
  return new Uint8Array(await getSubtleCrypto().digest("SHA-256", bytes));
}

function signatureMessage(
  payloadBytes: Uint8Array<ArrayBuffer>,
): Uint8Array<ArrayBuffer> {
  const message = new Uint8Array(
    SIGNATURE_CONTEXT.byteLength + payloadBytes.byteLength,
  );
  message.set(SIGNATURE_CONTEXT, 0);
  message.set(payloadBytes, SIGNATURE_CONTEXT.byteLength);
  return message;
}

function getSubtleCrypto(): SubtleCrypto {
  if (!globalThis.crypto?.subtle) {
    throw new Error("WebCrypto SubtleCrypto is unavailable in this browser context");
  }
  return globalThis.crypto.subtle;
}

function resolveImportLimits(options: ImportTemplatePackOptions): {
  maxBytes: number;
  maxTemplates: number;
  maxVariants: number;
} {
  const limits = {
    maxBytes: options.maxBytes ?? DEFAULT_MAX_PACK_BYTES,
    maxTemplates: options.maxTemplates ?? DEFAULT_MAX_TEMPLATES,
    maxVariants: options.maxVariants ?? DEFAULT_MAX_VARIANTS,
  };
  for (const [name, value] of Object.entries(limits)) {
    if (!Number.isSafeInteger(value) || value <= 0) {
      throw new RangeError(`${name} must be a positive integer`);
    }
  }
  return limits;
}

function ownProperty<T>(
  record: Readonly<Record<string, T>> | undefined,
  key: string,
): T | undefined {
  return record && Object.prototype.hasOwnProperty.call(record, key)
    ? record[key]
    : undefined;
}

function encodeBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function decodeBase64Url(value: string, label: string): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) {
    throw new TypeError(`Template pack ${label} is not valid base64url`);
  }
  const padding = "=".repeat((4 - (value.length % 4)) % 4);
  let binary: string;
  try {
    binary = atob(value.replace(/-/g, "+").replace(/_/g, "/") + padding);
  } catch {
    throw new TypeError(`Template pack ${label} is not valid base64url`);
  }
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }
  return bytes;
}

function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.byteLength !== right.byteLength) {
    return false;
  }
  let difference = 0;
  for (let index = 0; index < left.byteLength; index += 1) {
    difference |= (left[index] ?? 0) ^ (right[index] ?? 0);
  }
  return difference === 0;
}

function canonicalizeJson(value: unknown, ancestors = new Set<object>()): string {
  if (value === null) {
    return "null";
  }
  if (typeof value === "string" || typeof value === "boolean") {
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new TypeError("Template packs cannot contain non-finite numbers");
    }
    return JSON.stringify(value);
  }
  if (typeof value !== "object") {
    throw new TypeError("Template packs must contain JSON-safe values only");
  }
  if (ancestors.has(value)) {
    throw new TypeError("Template packs cannot contain cyclic values");
  }

  ancestors.add(value);
  try {
    if (Array.isArray(value)) {
      return `[${value.map((entry) => canonicalizeJson(entry, ancestors)).join(",")}]`;
    }
    const prototype = Object.getPrototypeOf(value) as object | null;
    if (prototype !== Object.prototype && prototype !== null) {
      throw new TypeError("Template packs must contain plain JSON objects only");
    }
    const record = value as Record<string, unknown>;
    const properties = Object.keys(record)
      .sort()
      .map((key) => {
        if (record[key] === undefined) {
          throw new TypeError("Template packs cannot contain undefined values");
        }
        return `${JSON.stringify(key)}:${canonicalizeJson(record[key], ancestors)}`;
      });
    return `{${properties.join(",")}}`;
  } finally {
    ancestors.delete(value);
  }
}

function assertRecord(
  value: unknown,
  label: string,
): asserts value is Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new TypeError(`${label} must be an object`);
  }
}

function assertOnlyKeys(
  value: Record<string, unknown>,
  allowed: readonly string[],
): void {
  const allowedSet = new Set(allowed);
  const unknown = Object.keys(value).find((key) => !allowedSet.has(key));
  if (unknown) {
    throw new TypeError(`Unexpected template pack property "${unknown}"`);
  }
}

function isNonEmptyString(value: unknown, maxLength: number): value is string {
  return (
    typeof value === "string" &&
    value.trim().length > 0 &&
    value.length <= maxLength
  );
}

function validateOptionalUnit(value: unknown, label: string): void {
  if (
    value !== undefined &&
    (typeof value !== "number" || !Number.isFinite(value) || value < 0 || value > 1)
  ) {
    throw new RangeError(`${label} must be between 0 and 1`);
  }
}
