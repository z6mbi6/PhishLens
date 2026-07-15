/** The stable on-disk format emitted by the local fingerprinting module. */
export const VISUAL_FINGERPRINT_VERSION = 1 as const;

export const VISUAL_FINGERPRINT_ALGORITHM =
  "phishlens-phash-dhash-color-v1" as const;

export const LAYOUT_FINGERPRINT_VERSION = 1 as const;

export const LAYOUT_FINGERPRINT_ALGORITHM =
  "phishlens-layout-grid-v1" as const;

export const LAYOUT_ROLES = [
  "form",
  "field",
  "action",
  "image",
  "heading",
  "link",
  "frame",
] as const;

export type LayoutRole = (typeof LAYOUT_ROLES)[number];

/**
 * A browser-neutral pixel buffer. ImageData satisfies this interface, while
 * tests and workers can provide the same shape without constructing ImageData.
 */
export interface PixelBuffer {
  readonly width: number;
  readonly height: number;
  /** Interleaved RGBA bytes, with four entries per pixel. */
  readonly data: ArrayLike<number>;
}

/**
 * A compact, JSON-safe visual description. It intentionally contains no raw
 * pixels, page text, URL, cookies, or other browsing data.
 */
export interface VisualFingerprint {
  readonly version: typeof VISUAL_FINGERPRINT_VERSION;
  readonly algorithm: typeof VISUAL_FINGERPRINT_ALGORITHM;
  readonly sourceWidth: number;
  readonly sourceHeight: number;
  /** 64-bit low-frequency DCT hash, encoded as 16 lowercase hex characters. */
  readonly perceptualHash: string;
  /** 64-bit horizontal gradient hash, encoded as 16 lowercase hex characters. */
  readonly differenceHash: string;
  /** 4 x 4 RGB layout signature (48 bytes), encoded as lowercase hex. */
  readonly colorGrid: string;
}

/** Input types which can be decoded without contacting a remote server. */
export type LocalScreenshotSource =
  | PixelBuffer
  | Blob
  | ImageBitmap
  | HTMLCanvasElement
  | OffscreenCanvas
  | string;

export interface FingerprintOptions {
  /** Reject unexpectedly large decoded images. Defaults to 40 megapixels. */
  readonly maxPixels?: number;
  /** Reject unusually long data URLs before decoding. Defaults to 30 MiB. */
  readonly maxDataUrlBytes?: number;
}

export interface LayoutViewport {
  readonly width: number;
  readonly height: number;
}

/** A content-free rectangle supplied to the pure layout fingerprinter. */
export interface LayoutElementSample {
  readonly role: LayoutRole;
  readonly x: number;
  readonly y: number;
  readonly width: number;
  readonly height: number;
  readonly visible?: boolean;
}

export type LayoutRoleGrids = Readonly<Record<LayoutRole, string>>;
export type LayoutRoleCounts = Readonly<Record<LayoutRole, number>>;

/**
 * Compact geometry only: no DOM text, values, names, URLs, or selectors.
 * Each grid is an 8 x 8 occupancy bitset encoded as 16 lowercase hex digits.
 */
export interface LayoutFingerprint {
  readonly version: typeof LAYOUT_FINGERPRINT_VERSION;
  readonly algorithm: typeof LAYOUT_FINGERPRINT_ALGORITHM;
  readonly viewportWidth: number;
  readonly viewportHeight: number;
  readonly elementCount: number;
  readonly occupancyGrid: string;
  readonly roleGrids: LayoutRoleGrids;
  readonly roleCounts: LayoutRoleCounts;
}

export interface LayoutFingerprintOptions {
  /** Maximum visible elements to include. Defaults to 512, maximum 4096. */
  readonly maxElements?: number;
  /** Ignore rectangles smaller than this CSS-pixel area. Defaults to 4. */
  readonly minArea?: number;
  /** Optional viewport override, useful for an element-scoped capture. */
  readonly viewport?: LayoutViewport;
}

export interface LayoutSimilarityWeights {
  readonly occupancy: number;
  readonly roles: number;
  readonly counts: number;
  readonly aspectRatio: number;
}

export interface LayoutSimilarityComponents {
  readonly occupancy: number;
  readonly roles: number;
  readonly counts: number;
  readonly aspectRatio: number;
}

export interface LayoutFingerprintComparison {
  readonly score: number;
  readonly components: LayoutSimilarityComponents;
}

export interface PageFingerprint {
  readonly screenshot: VisualFingerprint;
  readonly layout?: LayoutFingerprint;
}

export interface PageSimilarityWeights {
  readonly screenshot: number;
  readonly layout: number;
}

export interface PageFingerprintComparison {
  readonly score: number;
  readonly screenshot: FingerprintComparison;
  /** Present only when both page fingerprints contain layout data. */
  readonly layout?: LayoutFingerprintComparison;
}

export interface PageComparisonOptions {
  readonly screenshotWeights?: Partial<SimilarityWeights>;
  readonly layoutWeights?: Partial<LayoutSimilarityWeights>;
  readonly pageWeights?: Partial<PageSimilarityWeights>;
}

export interface BrandTemplateVariant {
  /** A stable local identifier such as "desktop-light" or "mobile". */
  readonly id: string;
  readonly fingerprint: VisualFingerprint;
  /** Optional v2 geometry captured with this exact screenshot variant. */
  readonly layoutFingerprint?: LayoutFingerprint;
}

/** Per-brand calibration learned from a local labeled corpus. */
export interface TemplateCalibration {
  readonly minScore?: number;
  readonly possibleThreshold?: number;
  readonly strongThreshold?: number;
  readonly screenshotWeights?: Partial<SimilarityWeights>;
  readonly layoutWeights?: Partial<LayoutSimilarityWeights>;
  readonly pageWeights?: Partial<PageSimilarityWeights>;
}

/**
 * A template ships with the extension or is imported explicitly by the user.
 * Only fingerprints need to be stored; reference screenshots can stay outside
 * the extension after enrollment.
 */
export interface BrandTemplate {
  readonly id: string;
  readonly brand: string;
  readonly variants: readonly BrandTemplateVariant[];
  /** Base domains. A subdomain of an entry is also treated as official. */
  readonly officialDomains?: readonly string[];
  readonly revision?: string;
  readonly calibration?: TemplateCalibration;
}

export interface SimilarityWeights {
  readonly perceptual: number;
  readonly difference: number;
  readonly color: number;
  readonly aspectRatio: number;
}

export interface SimilarityComponents {
  /** Similarity of the low-frequency page structure. */
  readonly perceptual: number;
  /** Similarity of horizontal edges and transitions. */
  readonly difference: number;
  /** Similarity of coarse color placement. */
  readonly color: number;
  /** Similarity of source viewport proportions. */
  readonly aspectRatio: number;
}

export type MatchConfidence = "strong" | "possible" | "weak";

export type DomainRelationship = "official" | "unrelated" | "unknown";

export interface FingerprintComparison {
  /** Weighted value in the inclusive range 0..1. */
  readonly score: number;
  readonly components: SimilarityComponents;
}

export interface BrandMatch extends FingerprintComparison {
  readonly templateId: string;
  readonly variantId: string;
  readonly brand: string;
  readonly confidence: MatchConfidence;
  readonly domainRelationship: DomainRelationship;
  /** True only for a strong visual match on a known non-official domain. */
  readonly likelyImpersonation: boolean;
}

export interface MatchOptions {
  /** Results below this score are omitted. Defaults to 0.68. */
  readonly minScore?: number;
  /** Maximum number of ranked template results. Defaults to 5. */
  readonly maxResults?: number;
  /** Score at which a result is considered strong. Defaults to 0.84. */
  readonly strongThreshold?: number;
  /** Score at which a result is considered possible. Defaults to 0.72. */
  readonly possibleThreshold?: number;
  /** Optional current page hostname, used only for the official-domain check. */
  readonly pageHostname?: string;
  /** Partial overrides are normalized before scoring. */
  readonly weights?: Partial<SimilarityWeights>;
}

export interface PageMatchOptions extends MatchOptions {
  /** Screenshot/layout blend. Defaults to 0.72/0.28 when layout is present. */
  readonly pageWeights?: Partial<PageSimilarityWeights>;
  readonly layoutWeights?: Partial<LayoutSimilarityWeights>;
}

export interface PageBrandMatch extends PageFingerprintComparison {
  readonly templateId: string;
  readonly variantId: string;
  readonly brand: string;
  readonly confidence: MatchConfidence;
  readonly domainRelationship: DomainRelationship;
  readonly likelyImpersonation: boolean;
  /** Thresholds after applying this template's calibration. */
  readonly thresholds: Readonly<{
    minScore: number;
    possible: number;
    strong: number;
  }>;
}

export const TEMPLATE_PACK_FORMAT = "phishlens-template-pack-v1" as const;
export const TEMPLATE_PACK_INTEGRITY_ALGORITHM = "SHA-256" as const;
export const TEMPLATE_PACK_SIGNATURE_ALGORITHM =
  "ECDSA-P256-SHA-256" as const;

export interface TemplatePackPayload {
  readonly id: string;
  readonly revision: string;
  /** Caller-supplied ISO timestamp; export never reads the clock. */
  readonly createdAt?: string;
  readonly templates: readonly BrandTemplate[];
}

export interface TemplatePackIntegrity {
  readonly algorithm: typeof TEMPLATE_PACK_INTEGRITY_ALGORITHM;
  readonly digest: string;
}

export interface TemplatePackSignature {
  readonly algorithm: typeof TEMPLATE_PACK_SIGNATURE_ALGORITHM;
  readonly keyId: string;
  readonly value: string;
}

export interface TemplatePackEnvelope {
  readonly format: typeof TEMPLATE_PACK_FORMAT;
  readonly payload: TemplatePackPayload;
  readonly integrity: TemplatePackIntegrity;
  readonly signature?: TemplatePackSignature;
}

export interface ExportTemplatePackOptions {
  /** ECDSA P-256 private key with the `sign` usage. */
  readonly signingKey?: CryptoKey;
  /** Required whenever signingKey is provided. */
  readonly keyId?: string;
}

export interface ImportTemplatePackOptions {
  /** Trusted ECDSA P-256 public keys, indexed by signature keyId. */
  readonly verificationKeys?: Readonly<Record<string, CryptoKey>>;
  readonly requireSignature?: boolean;
  /** Serialized UTF-8 size limit. Defaults to 5 MiB. */
  readonly maxBytes?: number;
  /** Defaults to 500. */
  readonly maxTemplates?: number;
  /** Total variants across the pack. Defaults to 10,000. */
  readonly maxVariants?: number;
}

export interface ImportedTemplatePack {
  readonly payload: TemplatePackPayload;
  readonly integrityVerified: true;
  readonly signatureVerified: boolean;
  readonly signerKeyId?: string;
}
