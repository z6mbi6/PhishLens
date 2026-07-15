import { isVisualFingerprint } from "./fingerprint";
import { compareLayoutFingerprints, isLayoutFingerprint } from "./layout";
import {
  DEFAULT_MAX_RESULTS,
  DEFAULT_MIN_SCORE,
  DEFAULT_POSSIBLE_THRESHOLD,
  DEFAULT_STRONG_THRESHOLD,
  compareFingerprints,
  hostnameMatchesOfficialDomain,
} from "./matcher";
import {
  type BrandTemplate,
  type DomainRelationship,
  type MatchConfidence,
  type PageBrandMatch,
  type PageComparisonOptions,
  type PageFingerprint,
  type PageFingerprintComparison,
  type PageMatchOptions,
  type PageSimilarityWeights,
  type TemplateCalibration,
  type VisualFingerprint,
  type LayoutFingerprint,
} from "./types";

export const DEFAULT_PAGE_SIMILARITY_WEIGHTS: Readonly<PageSimilarityWeights> = {
  screenshot: 0.72,
  layout: 0.28,
};

/** Validate and combine independently collected screenshot and layout signals. */
export function createPageFingerprint(
  screenshot: VisualFingerprint,
  layout?: LayoutFingerprint,
): PageFingerprint {
  if (!isVisualFingerprint(screenshot)) {
    throw new TypeError("Invalid screenshot fingerprint");
  }
  if (layout !== undefined && !isLayoutFingerprint(layout)) {
    throw new TypeError("Invalid layout fingerprint");
  }
  return layout ? { screenshot, layout } : { screenshot };
}

/** Compare a page using screenshot evidence and, when available, DOM geometry. */
export function comparePageFingerprints(
  candidate: PageFingerprint,
  reference: PageFingerprint,
  options: PageComparisonOptions = {},
): PageFingerprintComparison {
  assertPageFingerprint(candidate, "candidate");
  assertPageFingerprint(reference, "reference");

  const screenshot = compareFingerprints(
    candidate.screenshot,
    reference.screenshot,
    options.screenshotWeights ?? {},
  );
  if (!candidate.layout || !reference.layout) {
    return { score: screenshot.score, screenshot };
  }

  const layout = compareLayoutFingerprints(
    candidate.layout,
    reference.layout,
    options.layoutWeights ?? {},
  );
  const weights = normalizePageWeights(options.pageWeights ?? {});
  return {
    score: clampUnit(
      screenshot.score * weights.screenshot + layout.score * weights.layout,
    ),
    screenshot,
    layout,
  };
}

/**
 * Rank brand templates, selecting the best screenshot/layout variant per brand.
 * Per-template calibration takes precedence over call-wide scoring defaults.
 */
export function matchPageTemplates(
  candidate: PageFingerprint,
  templates: readonly BrandTemplate[],
  options: PageMatchOptions = {},
): PageBrandMatch[] {
  assertPageFingerprint(candidate, "candidate");
  const global = resolveGlobalOptions(options);
  const matches: PageBrandMatch[] = [];
  const templateIds = new Set<string>();

  for (const template of templates) {
    assertTemplate(template, templateIds);
    templateIds.add(template.id);
    const calibrated = resolveCalibration(template.calibration, global);
    let best:
      | { variantId: string; comparison: PageFingerprintComparison }
      | undefined;

    for (const variant of template.variants) {
      const reference = createPageFingerprint(
        variant.fingerprint,
        variant.layoutFingerprint,
      );
      const comparison = comparePageFingerprints(candidate, reference, {
        screenshotWeights: calibrated.screenshotWeights,
        layoutWeights: calibrated.layoutWeights,
        pageWeights: calibrated.pageWeights,
      });
      if (!best || comparison.score > best.comparison.score) {
        best = { variantId: variant.id, comparison };
      }
    }

    if (!best || best.comparison.score < calibrated.minScore) {
      continue;
    }
    const confidence = classifyConfidence(best.comparison.score, calibrated);
    const domainRelationship = domainRelationshipFor(
      global.pageHostname,
      template.officialDomains,
    );
    matches.push({
      templateId: template.id,
      variantId: best.variantId,
      brand: template.brand,
      score: best.comparison.score,
      screenshot: best.comparison.screenshot,
      ...(best.comparison.layout ? { layout: best.comparison.layout } : {}),
      confidence,
      domainRelationship,
      likelyImpersonation:
        confidence === "strong" && domainRelationship === "unrelated",
      thresholds: {
        minScore: calibrated.minScore,
        possible: calibrated.possibleThreshold,
        strong: calibrated.strongThreshold,
      },
    });
  }

  matches.sort(
    (left, right) =>
      right.score - left.score ||
      left.brand.localeCompare(right.brand) ||
      left.templateId.localeCompare(right.templateId),
  );
  return matches.slice(0, global.maxResults);
}

function assertPageFingerprint(
  value: unknown,
  label: string,
): asserts value is PageFingerprint {
  if (!value || typeof value !== "object") {
    throw new TypeError(`Invalid page fingerprint: ${label}`);
  }
  const candidate = value as Partial<PageFingerprint>;
  if (
    !isVisualFingerprint(candidate.screenshot) ||
    (candidate.layout !== undefined && !isLayoutFingerprint(candidate.layout))
  ) {
    throw new TypeError(`Invalid page fingerprint: ${label}`);
  }
}

function assertTemplate(
  template: BrandTemplate,
  seenIds: ReadonlySet<string>,
): void {
  if (!template || typeof template !== "object" || !template.id || !template.brand) {
    throw new TypeError("Brand template id and brand are required");
  }
  if (seenIds.has(template.id)) {
    throw new TypeError(`Duplicate brand template id "${template.id}"`);
  }
  if (!Array.isArray(template.variants) || template.variants.length === 0) {
    throw new TypeError(`Brand template "${template.id}" has no variants`);
  }

  const variantIds = new Set<string>();
  for (const variant of template.variants) {
    if (!variant.id || variantIds.has(variant.id)) {
      throw new TypeError(
        `Brand template "${template.id}" has an invalid or duplicate variant id`,
      );
    }
    variantIds.add(variant.id);
    createPageFingerprint(variant.fingerprint, variant.layoutFingerprint);
  }
}

interface ResolvedMatchConfiguration extends PageComparisonOptions {
  readonly minScore: number;
  readonly maxResults: number;
  readonly possibleThreshold: number;
  readonly strongThreshold: number;
  readonly pageHostname?: string;
}

function resolveGlobalOptions(
  options: PageMatchOptions,
): ResolvedMatchConfiguration {
  const resolved: ResolvedMatchConfiguration = {
    minScore: options.minScore ?? DEFAULT_MIN_SCORE,
    maxResults: options.maxResults ?? DEFAULT_MAX_RESULTS,
    possibleThreshold:
      options.possibleThreshold ?? DEFAULT_POSSIBLE_THRESHOLD,
    strongThreshold: options.strongThreshold ?? DEFAULT_STRONG_THRESHOLD,
    ...(options.pageHostname ? { pageHostname: options.pageHostname } : {}),
    ...(options.weights ? { screenshotWeights: options.weights } : {}),
    ...(options.layoutWeights ? { layoutWeights: options.layoutWeights } : {}),
    ...(options.pageWeights ? { pageWeights: options.pageWeights } : {}),
  };
  validateThresholds(resolved);
  if (!Number.isSafeInteger(resolved.maxResults) || resolved.maxResults <= 0) {
    throw new RangeError("maxResults must be a positive integer");
  }
  // Validate weight overrides before an empty template list can bypass them.
  normalizePageWeights(resolved.pageWeights ?? {});
  return resolved;
}

function resolveCalibration(
  calibration: TemplateCalibration | undefined,
  global: ResolvedMatchConfiguration,
): ResolvedMatchConfiguration {
  const resolved: ResolvedMatchConfiguration = {
    minScore: calibration?.minScore ?? global.minScore,
    maxResults: global.maxResults,
    possibleThreshold:
      calibration?.possibleThreshold ?? global.possibleThreshold,
    strongThreshold: calibration?.strongThreshold ?? global.strongThreshold,
    ...(global.pageHostname ? { pageHostname: global.pageHostname } : {}),
    screenshotWeights: {
      ...(global.screenshotWeights ?? {}),
      ...(calibration?.screenshotWeights ?? {}),
    },
    layoutWeights: {
      ...(global.layoutWeights ?? {}),
      ...(calibration?.layoutWeights ?? {}),
    },
    pageWeights: {
      ...(global.pageWeights ?? {}),
      ...(calibration?.pageWeights ?? {}),
    },
  };
  validateThresholds(resolved);
  normalizePageWeights(resolved.pageWeights ?? {});
  return resolved;
}

function validateThresholds(configuration: {
  minScore: number;
  possibleThreshold: number;
  strongThreshold: number;
}): void {
  assertUnit(configuration.minScore, "minScore");
  assertUnit(configuration.possibleThreshold, "possibleThreshold");
  assertUnit(configuration.strongThreshold, "strongThreshold");
  if (configuration.possibleThreshold > configuration.strongThreshold) {
    throw new RangeError(
      "possibleThreshold must be less than or equal to strongThreshold",
    );
  }
}

function classifyConfidence(
  score: number,
  configuration: Pick<
    ResolvedMatchConfiguration,
    "possibleThreshold" | "strongThreshold"
  >,
): MatchConfidence {
  if (score >= configuration.strongThreshold) {
    return "strong";
  }
  return score >= configuration.possibleThreshold ? "possible" : "weak";
}

function domainRelationshipFor(
  hostname: string | undefined,
  officialDomains: readonly string[] | undefined,
): DomainRelationship {
  if (!hostname || !officialDomains || officialDomains.length === 0) {
    return "unknown";
  }
  return hostnameMatchesOfficialDomain(hostname, officialDomains)
    ? "official"
    : "unrelated";
}

function normalizePageWeights(
  overrides: Partial<PageSimilarityWeights>,
): PageSimilarityWeights {
  const screenshot =
    overrides.screenshot ?? DEFAULT_PAGE_SIMILARITY_WEIGHTS.screenshot;
  const layout = overrides.layout ?? DEFAULT_PAGE_SIMILARITY_WEIGHTS.layout;
  if (!Number.isFinite(screenshot) || screenshot < 0) {
    throw new RangeError("Page screenshot weight must be non-negative");
  }
  if (!Number.isFinite(layout) || layout < 0) {
    throw new RangeError("Page layout weight must be non-negative");
  }
  const total = screenshot + layout;
  if (total === 0) {
    throw new RangeError("At least one page similarity weight must be positive");
  }
  return { screenshot: screenshot / total, layout: layout / total };
}

function assertUnit(value: number, name: string): void {
  if (!Number.isFinite(value) || value < 0 || value > 1) {
    throw new RangeError(`${name} must be between 0 and 1`);
  }
}

function clampUnit(value: number): number {
  return Math.min(1, Math.max(0, value));
}
