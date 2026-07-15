import {
  LAYOUT_FINGERPRINT_ALGORITHM,
  LAYOUT_FINGERPRINT_VERSION,
  LAYOUT_ROLES,
  type LayoutElementSample,
  type LayoutFingerprint,
  type LayoutFingerprintComparison,
  type LayoutFingerprintOptions,
  type LayoutRole,
  type LayoutRoleCounts,
  type LayoutRoleGrids,
  type LayoutSimilarityComponents,
  type LayoutSimilarityWeights,
  type LayoutViewport,
} from "./types";

const GRID_SIZE = 8;
const GRID_BYTE_COUNT = (GRID_SIZE * GRID_SIZE) / 8;
const GRID_HEX_LENGTH = GRID_BYTE_COUNT * 2;
const DEFAULT_MAX_ELEMENTS = 512;
const MAX_ELEMENTS_LIMIT = 4096;
const DEFAULT_MIN_AREA = 4;

const LAYOUT_SELECTOR = [
  "form",
  "input:not([type='hidden'])",
  "select",
  "textarea",
  "button",
  "[role='button']",
  "[role='textbox']",
  "[role='combobox']",
  "img",
  "picture",
  "svg",
  "video",
  "canvas",
  "h1",
  "h2",
  "h3",
  "h4",
  "h5",
  "h6",
  "[role='heading']",
  "a[href]",
  "[role='link']",
  "iframe",
].join(",");

const ROLE_IMPORTANCE: Readonly<Record<LayoutRole, number>> = {
  form: 2,
  field: 2,
  action: 2,
  image: 1,
  heading: 1,
  link: 0.5,
  frame: 1,
};

export const DEFAULT_LAYOUT_SIMILARITY_WEIGHTS: Readonly<LayoutSimilarityWeights> = {
  occupancy: 0.35,
  roles: 0.4,
  counts: 0.2,
  aspectRatio: 0.05,
};

/**
 * Pure layout fingerprinting for callers that already collected rectangles.
 * Samples outside the viewport are clipped; hidden and tiny samples are ignored.
 */
export function fingerprintLayoutSamples(
  samples: readonly LayoutElementSample[],
  viewport: LayoutViewport,
  options: Omit<LayoutFingerprintOptions, "viewport"> = {},
): LayoutFingerprint {
  const resolved = resolveFingerprintOptions(options);
  const normalizedViewport = normalizeViewport(viewport);
  const occupancy = new Uint8Array(GRID_BYTE_COUNT);
  const roleOccupancy = createRoleByteRecord();
  const roleCounts = createRoleCountRecord();
  let elementCount = 0;

  for (const sample of samples) {
    if (elementCount >= resolved.maxElements) {
      break;
    }
    assertLayoutRole(sample.role);
    if (sample.visible === false || !isFiniteRectangle(sample)) {
      continue;
    }
    if (sample.width * sample.height < resolved.minArea) {
      continue;
    }

    const clipped = clipToViewport(sample, normalizedViewport);
    if (!clipped) {
      continue;
    }

    markRectangle(occupancy, clipped, normalizedViewport);
    markRectangle(roleOccupancy[sample.role], clipped, normalizedViewport);
    roleCounts[sample.role] += 1;
    elementCount += 1;
  }

  return {
    version: LAYOUT_FINGERPRINT_VERSION,
    algorithm: LAYOUT_FINGERPRINT_ALGORITHM,
    viewportWidth: normalizedViewport.width,
    viewportHeight: normalizedViewport.height,
    elementCount,
    occupancyGrid: bytesToHex(occupancy),
    roleGrids: mapRoleBytesToHex(roleOccupancy),
    roleCounts,
  };
}

/**
 * Collect visible login-relevant element geometry from a live document/element.
 * No text, values, attributes, URLs, class names, or selectors are retained.
 */
export function fingerprintDomLayout(
  root: Document | Element,
  options: LayoutFingerprintOptions = {},
): LayoutFingerprint {
  const resolved = resolveFingerprintOptions(options);
  const ownerDocument =
    root.nodeType === 9 ? (root as Document) : root.ownerDocument;
  if (!ownerDocument) {
    throw new Error("The layout root must belong to a document");
  }

  const viewport = options.viewport
    ? normalizeViewport(options.viewport)
    : documentViewport(ownerDocument);
  const elements = Array.from(root.querySelectorAll(LAYOUT_SELECTOR));
  if (root.nodeType === 1 && (root as Element).matches(LAYOUT_SELECTOR)) {
    elements.unshift(root as Element);
  }

  const samples: LayoutElementSample[] = [];
  for (const element of elements) {
    if (samples.length >= resolved.maxElements) {
      break;
    }
    if (!isVisiblyRendered(element, ownerDocument.defaultView)) {
      continue;
    }
    const role = classifyElement(element);
    if (!role) {
      continue;
    }
    const rectangle = element.getBoundingClientRect();
    if (
      rectangle.width * rectangle.height < resolved.minArea ||
      rectangle.right <= 0 ||
      rectangle.bottom <= 0 ||
      rectangle.left >= viewport.width ||
      rectangle.top >= viewport.height
    ) {
      continue;
    }
    samples.push({
      role,
      x: rectangle.left,
      y: rectangle.top,
      width: rectangle.width,
      height: rectangle.height,
    });
  }

  return fingerprintLayoutSamples(samples, viewport, {
    maxElements: resolved.maxElements,
    minArea: resolved.minArea,
  });
}

/** Alias kept intentionally short for content-script call sites. */
export const fingerprintLayout = fingerprintDomLayout;

export function compareLayoutFingerprints(
  candidate: LayoutFingerprint,
  reference: LayoutFingerprint,
  weightOverrides: Partial<LayoutSimilarityWeights> = {},
): LayoutFingerprintComparison {
  assertLayoutFingerprint(candidate, "candidate");
  assertLayoutFingerprint(reference, "reference");
  const weights = normalizeLayoutWeights(weightOverrides);

  const components: LayoutSimilarityComponents = {
    occupancy: bitGridJaccard(
      candidate.occupancyGrid,
      reference.occupancyGrid,
    ),
    roles: compareRoleGrids(candidate, reference),
    counts: compareRoleCounts(candidate, reference),
    aspectRatio: viewportAspectSimilarity(candidate, reference),
  };

  return {
    score: clampUnit(
      components.occupancy * weights.occupancy +
        components.roles * weights.roles +
        components.counts * weights.counts +
        components.aspectRatio * weights.aspectRatio,
    ),
    components,
  };
}

export function isLayoutFingerprint(value: unknown): value is LayoutFingerprint {
  if (!value || typeof value !== "object") {
    return false;
  }
  const candidate = value as Partial<LayoutFingerprint>;
  if (
    candidate.version !== LAYOUT_FINGERPRINT_VERSION ||
    candidate.algorithm !== LAYOUT_FINGERPRINT_ALGORITHM ||
    !isPositiveDimension(candidate.viewportWidth) ||
    !isPositiveDimension(candidate.viewportHeight) ||
    !isBoundedCount(candidate.elementCount) ||
    !isGridHex(candidate.occupancyGrid) ||
    !candidate.roleGrids ||
    typeof candidate.roleGrids !== "object" ||
    !candidate.roleCounts ||
    typeof candidate.roleCounts !== "object"
  ) {
    return false;
  }

  let countTotal = 0;
  const merged = new Uint8Array(GRID_BYTE_COUNT);
  for (const role of LAYOUT_ROLES) {
    const grid = candidate.roleGrids[role];
    const count = candidate.roleCounts[role];
    if (!isGridHex(grid) || !isBoundedCount(count)) {
      return false;
    }
    countTotal += count;
    mergeGridInto(merged, grid);
  }

  return (
    countTotal === candidate.elementCount &&
    bytesToHex(merged) === candidate.occupancyGrid
  );
}

function assertLayoutFingerprint(
  value: unknown,
  label: string,
): asserts value is LayoutFingerprint {
  if (!isLayoutFingerprint(value)) {
    throw new TypeError(`Invalid layout fingerprint: ${label}`);
  }
}

function resolveFingerprintOptions(
  options: Pick<LayoutFingerprintOptions, "maxElements" | "minArea">,
): { maxElements: number; minArea: number } {
  const maxElements = options.maxElements ?? DEFAULT_MAX_ELEMENTS;
  const minArea = options.minArea ?? DEFAULT_MIN_AREA;
  if (
    !Number.isSafeInteger(maxElements) ||
    maxElements <= 0 ||
    maxElements > MAX_ELEMENTS_LIMIT
  ) {
    throw new RangeError(
      `maxElements must be an integer from 1 to ${MAX_ELEMENTS_LIMIT}`,
    );
  }
  if (!Number.isFinite(minArea) || minArea < 0) {
    throw new RangeError("minArea must be a non-negative finite number");
  }
  return { maxElements, minArea };
}

function normalizeViewport(viewport: LayoutViewport): LayoutViewport {
  if (
    !Number.isFinite(viewport.width) ||
    !Number.isFinite(viewport.height) ||
    viewport.width <= 0 ||
    viewport.height <= 0
  ) {
    throw new RangeError("Layout viewport dimensions must be positive");
  }
  return {
    width: Math.max(1, Math.round(viewport.width)),
    height: Math.max(1, Math.round(viewport.height)),
  };
}

function documentViewport(documentValue: Document): LayoutViewport {
  const view = documentValue.defaultView;
  return normalizeViewport({
    width: documentValue.documentElement.clientWidth || view?.innerWidth || 0,
    height:
      documentValue.documentElement.clientHeight || view?.innerHeight || 0,
  });
}

function isVisiblyRendered(
  element: Element,
  view: Window | null,
): boolean {
  if (element.getAttribute("aria-hidden")?.toLowerCase() === "true") {
    return false;
  }
  if (view) {
    const style = view.getComputedStyle(element);
    if (
      style.display === "none" ||
      style.visibility === "hidden" ||
      style.visibility === "collapse" ||
      Number.parseFloat(style.opacity || "1") <= 0.02
    ) {
      return false;
    }
  }
  const rectangle = element.getBoundingClientRect();
  return rectangle.width > 0 && rectangle.height > 0;
}

function classifyElement(element: Element): LayoutRole | undefined {
  const tag = element.localName.toLowerCase();
  const ariaRole = element.getAttribute("role")?.toLowerCase();
  if (tag === "form") {
    return "form";
  }
  if (
    tag === "textarea" ||
    tag === "select" ||
    ariaRole === "textbox" ||
    ariaRole === "combobox"
  ) {
    return "field";
  }
  if (tag === "input") {
    const type = (element.getAttribute("type") || "text").toLowerCase();
    return ["button", "submit", "reset", "image"].includes(type)
      ? "action"
      : "field";
  }
  if (tag === "button" || ariaRole === "button") {
    return "action";
  }
  if (["img", "picture", "svg", "video", "canvas"].includes(tag)) {
    return "image";
  }
  if (/^h[1-6]$/.test(tag) || ariaRole === "heading") {
    return "heading";
  }
  if (tag === "iframe") {
    return "frame";
  }
  if (tag === "a" || ariaRole === "link") {
    return "link";
  }
  return undefined;
}

function isFiniteRectangle(sample: LayoutElementSample): boolean {
  return (
    Number.isFinite(sample.x) &&
    Number.isFinite(sample.y) &&
    Number.isFinite(sample.width) &&
    Number.isFinite(sample.height) &&
    sample.width > 0 &&
    sample.height > 0
  );
}

function clipToViewport(
  sample: LayoutElementSample,
  viewport: LayoutViewport,
): { left: number; top: number; right: number; bottom: number } | undefined {
  const left = Math.max(0, sample.x);
  const top = Math.max(0, sample.y);
  const right = Math.min(viewport.width, sample.x + sample.width);
  const bottom = Math.min(viewport.height, sample.y + sample.height);
  return right > left && bottom > top
    ? { left, top, right, bottom }
    : undefined;
}

function markRectangle(
  bytes: Uint8Array,
  rectangle: { left: number; top: number; right: number; bottom: number },
  viewport: LayoutViewport,
): void {
  const firstX = gridCoordinate(rectangle.left, viewport.width);
  const lastX = gridCoordinate(
    rectangle.right,
    viewport.width,
    true,
  );
  const firstY = gridCoordinate(rectangle.top, viewport.height);
  const lastY = gridCoordinate(
    rectangle.bottom,
    viewport.height,
    true,
  );

  for (let y = firstY; y <= lastY; y += 1) {
    for (let x = firstX; x <= lastX; x += 1) {
      const bit = y * GRID_SIZE + x;
      const byte = Math.floor(bit / 8);
      bytes[byte] = (bytes[byte] ?? 0) | (1 << (7 - (bit % 8)));
    }
  }
}

function gridCoordinate(
  position: number,
  dimension: number,
  upperExclusive = false,
): number {
  const coordinate = upperExclusive
    ? Math.ceil((position / dimension) * GRID_SIZE) - 1
    : Math.floor((position / dimension) * GRID_SIZE);
  return Math.min(
    GRID_SIZE - 1,
    Math.max(0, coordinate),
  );
}

function createRoleByteRecord(): Record<LayoutRole, Uint8Array> {
  return {
    form: new Uint8Array(GRID_BYTE_COUNT),
    field: new Uint8Array(GRID_BYTE_COUNT),
    action: new Uint8Array(GRID_BYTE_COUNT),
    image: new Uint8Array(GRID_BYTE_COUNT),
    heading: new Uint8Array(GRID_BYTE_COUNT),
    link: new Uint8Array(GRID_BYTE_COUNT),
    frame: new Uint8Array(GRID_BYTE_COUNT),
  };
}

function createRoleCountRecord(): Record<LayoutRole, number> {
  return { form: 0, field: 0, action: 0, image: 0, heading: 0, link: 0, frame: 0 };
}

function mapRoleBytesToHex(
  value: Readonly<Record<LayoutRole, Uint8Array>>,
): LayoutRoleGrids {
  return {
    form: bytesToHex(value.form),
    field: bytesToHex(value.field),
    action: bytesToHex(value.action),
    image: bytesToHex(value.image),
    heading: bytesToHex(value.heading),
    link: bytesToHex(value.link),
    frame: bytesToHex(value.frame),
  };
}

function compareRoleGrids(
  candidate: LayoutFingerprint,
  reference: LayoutFingerprint,
): number {
  let score = 0;
  let totalWeight = 0;
  for (const role of LAYOUT_ROLES) {
    if (candidate.roleCounts[role] === 0 && reference.roleCounts[role] === 0) {
      continue;
    }
    const weight = ROLE_IMPORTANCE[role];
    score +=
      bitGridJaccard(
        candidate.roleGrids[role],
        reference.roleGrids[role],
      ) * weight;
    totalWeight += weight;
  }
  return totalWeight === 0 ? 1 : score / totalWeight;
}

function compareRoleCounts(
  candidate: LayoutFingerprint,
  reference: LayoutFingerprint,
): number {
  let score = 0;
  let totalWeight = 0;
  for (const role of LAYOUT_ROLES) {
    const left = candidate.roleCounts[role];
    const right = reference.roleCounts[role];
    if (left === 0 && right === 0) {
      continue;
    }
    const weight = ROLE_IMPORTANCE[role];
    score += (Math.min(left, right) / Math.max(left, right)) * weight;
    totalWeight += weight;
  }
  return totalWeight === 0 ? 1 : score / totalWeight;
}

function bitGridJaccard(left: string, right: string): number {
  let intersection = 0;
  let union = 0;
  for (let index = 0; index < left.length; index += 1) {
    const leftNibble = Number.parseInt(left.charAt(index), 16);
    const rightNibble = Number.parseInt(right.charAt(index), 16);
    intersection += bitCount4(leftNibble & rightNibble);
    union += bitCount4(leftNibble | rightNibble);
  }
  return union === 0 ? 1 : intersection / union;
}

function bitCount4(value: number): number {
  let current = value & 0xf;
  let count = 0;
  while (current !== 0) {
    current &= current - 1;
    count += 1;
  }
  return count;
}

function viewportAspectSimilarity(
  candidate: LayoutFingerprint,
  reference: LayoutFingerprint,
): number {
  const left = candidate.viewportWidth / candidate.viewportHeight;
  const right = reference.viewportWidth / reference.viewportHeight;
  return Math.exp(-1.5 * Math.abs(Math.log(left / right)));
}

function normalizeLayoutWeights(
  overrides: Partial<LayoutSimilarityWeights>,
): LayoutSimilarityWeights {
  const combined: LayoutSimilarityWeights = {
    occupancy: overrides.occupancy ?? DEFAULT_LAYOUT_SIMILARITY_WEIGHTS.occupancy,
    roles: overrides.roles ?? DEFAULT_LAYOUT_SIMILARITY_WEIGHTS.roles,
    counts: overrides.counts ?? DEFAULT_LAYOUT_SIMILARITY_WEIGHTS.counts,
    aspectRatio:
      overrides.aspectRatio ?? DEFAULT_LAYOUT_SIMILARITY_WEIGHTS.aspectRatio,
  };
  const total =
    validateWeight(combined.occupancy, "occupancy") +
    validateWeight(combined.roles, "roles") +
    validateWeight(combined.counts, "counts") +
    validateWeight(combined.aspectRatio, "aspectRatio");
  if (total === 0) {
    throw new RangeError("At least one layout similarity weight must be positive");
  }
  return {
    occupancy: combined.occupancy / total,
    roles: combined.roles / total,
    counts: combined.counts / total,
    aspectRatio: combined.aspectRatio / total,
  };
}

function validateWeight(value: number, name: string): number {
  if (!Number.isFinite(value) || value < 0) {
    throw new RangeError(`Layout similarity weight "${name}" must be non-negative`);
  }
  return value;
}

function assertLayoutRole(value: string): asserts value is LayoutRole {
  if (!(LAYOUT_ROLES as readonly string[]).includes(value)) {
    throw new TypeError(`Unsupported layout role "${value}"`);
  }
}

function mergeGridInto(target: Uint8Array, grid: string): void {
  for (let index = 0; index < GRID_BYTE_COUNT; index += 1) {
    const value = Number.parseInt(grid.slice(index * 2, index * 2 + 2), 16);
    target[index] = (target[index] ?? 0) | value;
  }
}

function bytesToHex(bytes: Uint8Array): string {
  let result = "";
  for (const byte of bytes) {
    result += byte.toString(16).padStart(2, "0");
  }
  return result;
}

function isGridHex(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length === GRID_HEX_LENGTH &&
    /^[0-9a-f]+$/.test(value)
  );
}

function isPositiveDimension(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value > 0;
}

function isBoundedCount(value: unknown): value is number {
  return (
    typeof value === "number" &&
    Number.isSafeInteger(value) &&
    value >= 0 &&
    value <= MAX_ELEMENTS_LIMIT
  );
}

function clampUnit(value: number): number {
  return Math.min(1, Math.max(0, value));
}
