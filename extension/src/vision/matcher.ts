import { isVisualFingerprint } from "./fingerprint";
import {
  type BrandMatch,
  type BrandTemplate,
  type DomainRelationship,
  type FingerprintComparison,
  type MatchConfidence,
  type MatchOptions,
  type SimilarityComponents,
  type SimilarityWeights,
  type TemplateCalibration,
  type VisualFingerprint,
} from "./types";

export const DEFAULT_SIMILARITY_WEIGHTS: Readonly<SimilarityWeights> = {
  perceptual: 0.5,
  difference: 0.2,
  color: 0.25,
  aspectRatio: 0.05,
};

export const DEFAULT_STRONG_THRESHOLD = 0.84;
export const DEFAULT_POSSIBLE_THRESHOLD = 0.72;
export const DEFAULT_MIN_SCORE = 0.68;
export const DEFAULT_MAX_RESULTS = 5;

const NIBBLE_BIT_COUNTS = [
  0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3, 3, 4,
] as const;

/** Compare two fingerprints without reading pixels or accessing the network. */
export function compareFingerprints(
  candidate: VisualFingerprint,
  reference: VisualFingerprint,
  weightOverrides: Partial<SimilarityWeights> = {},
): FingerprintComparison {
  assertFingerprint(candidate, "candidate");
  assertFingerprint(reference, "reference");
  const weights = normalizeWeights(weightOverrides);

  const components: SimilarityComponents = {
    perceptual: hammingSimilarity(
      candidate.perceptualHash,
      reference.perceptualHash,
    ),
    difference: hammingSimilarity(
      candidate.differenceHash,
      reference.differenceHash,
    ),
    color: colorGridSimilarity(candidate.colorGrid, reference.colorGrid),
    aspectRatio: aspectRatioSimilarity(candidate, reference),
  };

  return {
    score: clampUnit(
      components.perceptual * weights.perceptual +
        components.difference * weights.difference +
        components.color * weights.color +
        components.aspectRatio * weights.aspectRatio,
    ),
    components,
  };
}

/**
 * Rank known brand templates and keep the best matching variant for each one.
 * The operation is CPU-only and deterministic. Templates are never mutated.
 */
export function matchBrandTemplates(
  candidate: VisualFingerprint,
  templates: readonly BrandTemplate[],
  options: MatchOptions = {},
): BrandMatch[] {
  assertFingerprint(candidate, "candidate");
  const resolved = resolveOptions(options);
  const matches: BrandMatch[] = [];
  const seenTemplateIds = new Set<string>();

  for (const template of templates) {
    assertTemplate(template, seenTemplateIds);
    seenTemplateIds.add(template.id);
    const calibrated = resolveVisualCalibration(template.calibration, resolved);

    let best:
      | {
          variantId: string;
          comparison: FingerprintComparison;
        }
      | undefined;

    for (const variant of template.variants) {
      const comparison = compareFingerprints(
        candidate,
        variant.fingerprint,
        calibrated.weights,
      );
      if (!best || comparison.score > best.comparison.score) {
        best = { variantId: variant.id, comparison };
      }
    }

    if (!best || best.comparison.score < calibrated.minScore) {
      continue;
    }

    const confidence = classifyConfidence(
      best.comparison.score,
      calibrated.strongThreshold,
      calibrated.possibleThreshold,
    );
    const domainRelationship = getDomainRelationship(
      resolved.pageHostname,
      template.officialDomains,
    );

    matches.push({
      templateId: template.id,
      variantId: best.variantId,
      brand: template.brand,
      score: best.comparison.score,
      components: best.comparison.components,
      confidence,
      domainRelationship,
      likelyImpersonation:
        confidence === "strong" && domainRelationship === "unrelated",
    });
  }

  matches.sort(
    (left, right) =>
      right.score - left.score ||
      left.brand.localeCompare(right.brand) ||
      left.templateId.localeCompare(right.templateId),
  );
  return matches.slice(0, resolved.maxResults);
}

/**
 * Exact/base-domain check. For example, login.example.com matches example.com,
 * while example.com.attacker.test does not.
 */
export function hostnameMatchesOfficialDomain(
  pageHostname: string,
  officialDomains: readonly string[],
): boolean {
  const hostname = normalizeHostname(pageHostname);
  if (!hostname) {
    return false;
  }

  return officialDomains.some((entry) => {
    const official = normalizeHostname(entry);
    return (
      !!official &&
      (hostname === official || hostname.endsWith(`.${official}`))
    );
  });
}

function getDomainRelationship(
  pageHostname: string | undefined,
  officialDomains: readonly string[] | undefined,
): DomainRelationship {
  if (!pageHostname || !officialDomains || officialDomains.length === 0) {
    return "unknown";
  }
  return hostnameMatchesOfficialDomain(pageHostname, officialDomains)
    ? "official"
    : "unrelated";
}

function classifyConfidence(
  score: number,
  strongThreshold: number,
  possibleThreshold: number,
): MatchConfidence {
  if (score >= strongThreshold) {
    return "strong";
  }
  if (score >= possibleThreshold) {
    return "possible";
  }
  return "weak";
}

function hammingSimilarity(left: string, right: string): number {
  let differingBits = 0;
  for (let index = 0; index < left.length; index += 1) {
    const difference =
      Number.parseInt(left.charAt(index), 16) ^
      Number.parseInt(right.charAt(index), 16);
    differingBits += NIBBLE_BIT_COUNTS[difference] ?? 0;
  }
  return 1 - differingBits / (left.length * 4);
}

function colorGridSimilarity(left: string, right: string): number {
  let absoluteDifference = 0;
  let byteCount = 0;
  for (let index = 0; index < left.length; index += 2) {
    absoluteDifference += Math.abs(
      Number.parseInt(left.slice(index, index + 2), 16) -
        Number.parseInt(right.slice(index, index + 2), 16),
    );
    byteCount += 1;
  }
  return 1 - absoluteDifference / (byteCount * 255);
}

function aspectRatioSimilarity(
  left: VisualFingerprint,
  right: VisualFingerprint,
): number {
  const leftRatio = left.sourceWidth / left.sourceHeight;
  const rightRatio = right.sourceWidth / right.sourceHeight;
  // Symmetric log distance handles portrait/landscape changes smoothly. The
  // small weight prevents browser chrome or responsive layout from dominating.
  return Math.exp(-1.5 * Math.abs(Math.log(leftRatio / rightRatio)));
}

function normalizeWeights(
  overrides: Partial<SimilarityWeights>,
): SimilarityWeights {
  const combined: SimilarityWeights = {
    perceptual: overrides.perceptual ?? DEFAULT_SIMILARITY_WEIGHTS.perceptual,
    difference: overrides.difference ?? DEFAULT_SIMILARITY_WEIGHTS.difference,
    color: overrides.color ?? DEFAULT_SIMILARITY_WEIGHTS.color,
    aspectRatio:
      overrides.aspectRatio ?? DEFAULT_SIMILARITY_WEIGHTS.aspectRatio,
  };
  const entries = Object.entries(combined) as Array<
    [keyof SimilarityWeights, number]
  >;
  for (const [name, value] of entries) {
    if (!Number.isFinite(value) || value < 0) {
      throw new RangeError(`Similarity weight "${name}" must be non-negative`);
    }
  }

  const total = entries.reduce((sum, [, value]) => sum + value, 0);
  if (total <= 0) {
    throw new RangeError("At least one similarity weight must be positive");
  }

  return {
    perceptual: combined.perceptual / total,
    difference: combined.difference / total,
    color: combined.color / total,
    aspectRatio: combined.aspectRatio / total,
  };
}

function resolveOptions(options: MatchOptions): {
  minScore: number;
  maxResults: number;
  strongThreshold: number;
  possibleThreshold: number;
  pageHostname?: string;
  weights: SimilarityWeights;
} {
  const minScore = options.minScore ?? DEFAULT_MIN_SCORE;
  const maxResults = options.maxResults ?? DEFAULT_MAX_RESULTS;
  const strongThreshold =
    options.strongThreshold ?? DEFAULT_STRONG_THRESHOLD;
  const possibleThreshold =
    options.possibleThreshold ?? DEFAULT_POSSIBLE_THRESHOLD;

  assertUnitInterval(minScore, "minScore");
  assertUnitInterval(strongThreshold, "strongThreshold");
  assertUnitInterval(possibleThreshold, "possibleThreshold");
  if (possibleThreshold > strongThreshold) {
    throw new RangeError(
      "possibleThreshold must be less than or equal to strongThreshold",
    );
  }
  if (!Number.isSafeInteger(maxResults) || maxResults <= 0) {
    throw new RangeError("maxResults must be a positive integer");
  }

  return {
    minScore,
    maxResults,
    strongThreshold,
    possibleThreshold,
    pageHostname: options.pageHostname,
    weights: normalizeWeights(options.weights ?? {}),
  };
}

function resolveVisualCalibration(
  calibration: TemplateCalibration | undefined,
  defaults: ReturnType<typeof resolveOptions>,
): ReturnType<typeof resolveOptions> {
  const resolved = {
    ...defaults,
    minScore: calibration?.minScore ?? defaults.minScore,
    possibleThreshold:
      calibration?.possibleThreshold ?? defaults.possibleThreshold,
    strongThreshold: calibration?.strongThreshold ?? defaults.strongThreshold,
    weights: normalizeWeights({
      ...defaults.weights,
      ...(calibration?.screenshotWeights ?? {}),
    }),
  };
  assertUnitInterval(resolved.minScore, "template calibration minScore");
  assertUnitInterval(
    resolved.possibleThreshold,
    "template calibration possibleThreshold",
  );
  assertUnitInterval(
    resolved.strongThreshold,
    "template calibration strongThreshold",
  );
  if (resolved.possibleThreshold > resolved.strongThreshold) {
    throw new RangeError(
      "Template possibleThreshold must be less than or equal to strongThreshold",
    );
  }
  return resolved;
}

function assertTemplate(
  template: BrandTemplate,
  seenTemplateIds: ReadonlySet<string>,
): void {
  if (!template || typeof template !== "object") {
    throw new TypeError("Brand template must be an object");
  }
  if (!template.id || !template.brand) {
    throw new TypeError("Brand template id and brand are required");
  }
  if (seenTemplateIds.has(template.id)) {
    throw new TypeError(`Duplicate brand template id "${template.id}"`);
  }
  if (!Array.isArray(template.variants) || template.variants.length === 0) {
    throw new TypeError(`Brand template "${template.id}" has no variants`);
  }

  const variantIds = new Set<string>();
  for (const variant of template.variants) {
    if (!variant.id) {
      throw new TypeError(`Brand template "${template.id}" has an unnamed variant`);
    }
    if (variantIds.has(variant.id)) {
      throw new TypeError(
        `Brand template "${template.id}" has duplicate variant "${variant.id}"`,
      );
    }
    variantIds.add(variant.id);
    assertFingerprint(variant.fingerprint, `${template.id}/${variant.id}`);
  }
}

function assertFingerprint(value: unknown, label: string): asserts value is VisualFingerprint {
  if (!isVisualFingerprint(value)) {
    throw new TypeError(`Invalid visual fingerprint: ${label}`);
  }
}

function normalizeHostname(value: string): string | undefined {
  const trimmed = value.trim().toLowerCase();
  if (!trimmed) {
    return undefined;
  }

  try {
    // URL performs IDNA conversion and safely removes a port/trailing dot.
    const parsed = new URL(
      trimmed.includes("://") ? trimmed : `https://${trimmed}`,
    );
    return parsed.hostname.replace(/\.$/, "").toLowerCase() || undefined;
  } catch {
    return undefined;
  }
}

function assertUnitInterval(value: number, name: string): void {
  if (!Number.isFinite(value) || value < 0 || value > 1) {
    throw new RangeError(`${name} must be between 0 and 1`);
  }
}

function clampUnit(value: number): number {
  return Math.min(1, Math.max(0, value));
}
