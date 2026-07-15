import { describe, expect, it } from "vitest";

import {
  canonicalThreatPackPayload,
  checkThreatPack,
  checkThreatPackEnforcement,
  createThreatPackFromText,
  evaluateThreatPackUpdate,
  sha256Hex,
  verifyThreatPack,
  type LegacyThreatIntelPackV1,
  type ThreatIntelPackV2,
} from "./index";

const GENERATED = new Date("2026-01-01T00:00:00.000Z");
const NOW = new Date("2026-01-02T00:00:00.000Z");
const EXPIRES = new Date("2026-01-10T00:00:00.000Z");

function arrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const output = new ArrayBuffer(bytes.byteLength);
  new Uint8Array(output).set(bytes);
  return output;
}

async function signedPack(): Promise<{ pack: ThreatIntelPackV2; publicKey: Uint8Array }> {
  const base = await createThreatPackFromText("bad.example", "Signed test feed", {
    feedId: "test.signed-feed",
    revision: 7,
    generatedAt: GENERATED,
    expiresAt: EXPIRES,
    blockDomains: ["bad.example"],
  });
  const pair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]) as CryptoKeyPair;
  const withKeyId: ThreatIntelPackV2 = {
    ...base,
    signature: { algorithm: "Ed25519", keyId: "release-2026", value: "" },
  };
  const payload = canonicalThreatPackPayload(withKeyId);
  const digest = await sha256Hex(payload);
  const signature = new Uint8Array(await crypto.subtle.sign(
    { name: "Ed25519" },
    pair.privateKey,
    arrayBuffer(new TextEncoder().encode(payload)),
  ));
  const value = btoa(String.fromCharCode(...signature));
  const publicKey = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  return {
    pack: { ...withKeyId, digest, signature: { ...withKeyId.signature!, value } },
    publicKey,
  };
}

describe("threat-pack trust modes", () => {
  it("keeps unsigned packs usable for warnings but never enforcement", async () => {
    const pack = await createThreatPackFromText("https://bad.example/path?secret=yes", "OpenPhish", {
      feedId: "openphish",
      revision: 1,
      generatedAt: GENERATED,
      expiresAt: EXPIRES,
      blockDomains: ["bad.example"],
    });

    const verification = await verifyThreatPack(pack, { now: NOW });
    expect(verification).toMatchObject({
      valid: true,
      integrityVerified: true,
      signatureVerified: false,
      enforcementEligible: false,
      mode: "warn-only",
    });
    expect(verification.warnings).toContain("unsigned");
    expect((await checkThreatPack("bad.example", pack, { now: NOW })).matched).toBe(true);
    expect((await checkThreatPackEnforcement("bad.example", pack, { now: NOW }))).toMatchObject({
      blocked: false,
      reason: "pack-not-enforceable",
    });
  });

  it("authenticates Ed25519 by keyId from a caller trust store and blocks exact domains", async () => {
    const { pack, publicKey } = await signedPack();
    const trustedKeys = new Map([["release-2026", publicKey]]);

    const verification = await verifyThreatPack(pack, { now: NOW, trustedKeys });
    expect(verification).toMatchObject({
      valid: true,
      signatureVerified: true,
      enforcementEligible: true,
      mode: "enforce",
      feedId: "test.signed-feed",
      revision: 7,
    });
    expect((await checkThreatPackEnforcement("bad.example", pack, { now: NOW, trustedKeys }))).toMatchObject({
      blocked: true,
      reason: "exact-signed-block",
    });
    expect((await checkThreatPackEnforcement("sub.bad.example", pack, { now: NOW, trustedKeys }))).toMatchObject({
      blocked: false,
      reason: "not-listed",
    });
  });

  it("rejects signed packs when the key is not trusted or signed content changes", async () => {
    const { pack, publicKey } = await signedPack();
    const unknown = await verifyThreatPack(pack, { now: NOW, trustedKeys: new Map() });
    expect(unknown).toMatchObject({ valid: false, mode: "reject" });
    expect(unknown.errors).toContain("unknown-signing-key");

    const changed = { ...pack, blockDomains: ["bad.example", "other.example"] };
    const changedResult = await verifyThreatPack(changed, {
      now: NOW,
      trustedKeys: new Map([["release-2026", publicKey]]),
    });
    expect(changedResult.valid).toBe(false);
    expect(changedResult.errors).toContain("digest-mismatch");
  });

  it("rejects the legacy embedded-public-key shape in v2", async () => {
    const base = await createThreatPackFromText("bad.example", "Test", {
      feedId: "test-feed",
      generatedAt: GENERATED,
      expiresAt: EXPIRES,
    });
    const candidate = {
      ...base,
      signature: { algorithm: "Ed25519", publicKey: "attacker-key", value: "attacker-signature" },
    };
    const verification = await verifyThreatPack(candidate, { now: NOW });
    expect(verification.valid).toBe(false);
    expect(verification.errors).toContain("invalid-signature-shape");
  });
});

describe("freshness, canonicalization, and compatibility", () => {
  it("rejects expired packs and generation timestamps too far in the future", async () => {
    const expired = await createThreatPackFromText("bad.example", "Test", {
      feedId: "test-feed",
      generatedAt: GENERATED,
      expiresAt: EXPIRES,
    });
    const expiredResult = await verifyThreatPack(expired, { now: new Date("2026-02-01T00:00:00.000Z") });
    expect(expiredResult.errors).toContain("expired");

    const future = await createThreatPackFromText("bad.example", "Test", {
      feedId: "test-feed",
      generatedAt: new Date("2026-01-03T00:00:00.000Z"),
    });
    const futureResult = await verifyThreatPack(future, { now: NOW, maxFutureSkewMs: 0 });
    expect(futureResult.errors).toContain("generated-in-future");
  });

  it("checks exact normalization and entry/domain limits before accepting a digest", async () => {
    const pack = await createThreatPackFromText("bad.example", "Test", {
      feedId: "test-feed",
      generatedAt: GENERATED,
    });
    const noncanonical = { ...pack, blockDomains: ["Bad.Example"] };
    const noncanonicalResult = await verifyThreatPack(noncanonical, { now: NOW });
    expect(noncanonicalResult.errors).toContain("invalid-block-domain");

    const tooManyHashes = {
      ...pack,
      entryCount: 80_001,
      domainHashes: Array.from({ length: 80_001 }, () => "0".repeat(64)),
    };
    const limitResult = await verifyThreatPack(tooManyHashes, { now: NOW });
    expect(limitResult.errors).toContain("entry-limit-exceeded");
  });

  it("parses v1 only for warning compatibility and ignores its embedded key", async () => {
    const legacyWithoutDigest: Omit<LegacyThreatIntelPackV1, "digest"> = {
      schemaVersion: 1,
      source: "Legacy feed",
      generatedAt: GENERATED.toISOString(),
      expiresAt: EXPIRES.toISOString(),
      entryCount: 1,
      hashAlgorithm: "SHA-256",
      domainHashes: [await sha256Hex("bad.example")],
      signature: { algorithm: "Ed25519", publicKey: "untrusted", value: "untrusted" },
    };
    const legacy: LegacyThreatIntelPackV1 = {
      ...legacyWithoutDigest,
      digest: await sha256Hex(canonicalThreatPackPayload(legacyWithoutDigest)),
    };
    const verification = await verifyThreatPack(legacy, { now: NOW });
    expect(verification).toMatchObject({ valid: true, mode: "warn-only", enforcementEligible: false });
    expect(verification.warnings).toEqual(expect.arrayContaining(["legacy-v1", "legacy-embedded-key-ignored"]));
    expect((await checkThreatPack("bad.example", legacy, { now: NOW })).matched).toBe(true);
  });
});

describe("rollback decisions", () => {
  const previous = { feedId: "feed-a", revision: 5, digest: "a".repeat(64) };

  it("allows first/newer installs and exact digest replay", () => {
    expect(evaluateThreatPackUpdate(undefined, previous)).toMatchObject({ allowed: true, reason: "first-install" });
    expect(evaluateThreatPackUpdate(previous, previous)).toMatchObject({ allowed: true, idempotent: true, reason: "already-installed" });
    expect(evaluateThreatPackUpdate(previous, { ...previous, revision: 6, digest: "b".repeat(64) })).toMatchObject({
      allowed: true,
      reason: "newer-revision",
    });
  });

  it("rejects cross-feed, rollback, and equal-revision mutations", () => {
    expect(evaluateThreatPackUpdate(previous, { ...previous, feedId: "feed-b" }).reason).toBe("different-feed");
    expect(evaluateThreatPackUpdate(previous, { ...previous, revision: 4, digest: "b".repeat(64) }).reason).toBe("rollback");
    expect(evaluateThreatPackUpdate(previous, { ...previous, digest: "b".repeat(64) }).reason).toBe("revision-conflict");
  });
});
