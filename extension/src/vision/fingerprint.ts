import {
  VISUAL_FINGERPRINT_ALGORITHM,
  VISUAL_FINGERPRINT_VERSION,
  type FingerprintOptions,
  type LocalScreenshotSource,
  type PixelBuffer,
  type VisualFingerprint,
} from "./types";

const PHASH_SIZE = 32;
const PHASH_LOW_FREQUENCY_SIZE = 8;
const DHASH_WIDTH = 9;
const DHASH_HEIGHT = 8;
const COLOR_SAMPLE_SIZE = 16;
const COLOR_GRID_SIZE = 4;

const DEFAULT_MAX_PIXELS = 40_000_000;
const DEFAULT_MAX_DATA_URL_BYTES = 30 * 1024 * 1024;

// SVG is deliberately excluded: an SVG can contain references to remote
// resources. Browser screenshots are normally PNG or JPEG.
const ALLOWED_RASTER_MIME_TYPES = new Set([
  "image/avif",
  "image/bmp",
  "image/gif",
  "image/jpeg",
  "image/png",
  "image/webp",
]);

const DCT_COSINES = buildDctCosines(
  PHASH_SIZE,
  PHASH_LOW_FREQUENCY_SIZE,
);

/**
 * Produce a compact visual fingerprint directly from RGBA pixels.
 *
 * This function is synchronous, deterministic, and has no browser/network
 * side effects. Alpha is composited over white, matching a normal page canvas.
 */
export function fingerprintPixels(
  pixels: PixelBuffer,
  options: FingerprintOptions = {},
): VisualFingerprint {
  validatePixelBuffer(pixels, options.maxPixels ?? DEFAULT_MAX_PIXELS);

  const perceptualSamples = resizeRgb(
    pixels,
    PHASH_SIZE,
    PHASH_SIZE,
  );
  const differenceSamples = resizeRgb(
    pixels,
    DHASH_WIDTH,
    DHASH_HEIGHT,
  );
  const colorSamples = resizeRgb(
    pixels,
    COLOR_SAMPLE_SIZE,
    COLOR_SAMPLE_SIZE,
  );

  return {
    version: VISUAL_FINGERPRINT_VERSION,
    algorithm: VISUAL_FINGERPRINT_ALGORITHM,
    sourceWidth: pixels.width,
    sourceHeight: pixels.height,
    perceptualHash: createPerceptualHash(perceptualSamples),
    differenceHash: createDifferenceHash(differenceSamples),
    colorGrid: createColorGrid(colorSamples),
  };
}

/**
 * Decode and fingerprint a screenshot entirely in the current browser context.
 * Strings must be data:image/... URLs; http(s), blob, and extension URLs are
 * rejected so this module can never initiate a remote image load.
 */
export async function fingerprintScreenshot(
  source: LocalScreenshotSource,
  options: FingerprintOptions = {},
): Promise<VisualFingerprint> {
  if (isPixelBuffer(source)) {
    return fingerprintPixels(source, options);
  }

  if (typeof source === "string") {
    const blob = dataUrlToRasterBlob(
      source,
      options.maxDataUrlBytes ?? DEFAULT_MAX_DATA_URL_BYTES,
    );
    return fingerprintBlob(blob, options);
  }

  if (isBlob(source)) {
    return fingerprintBlob(source, options);
  }

  if (isCanvas(source)) {
    return fingerprintPixels(readCanvasPixels(source), options);
  }

  if (isImageBitmap(source)) {
    return fingerprintPixels(readDrawablePixels(source), options);
  }

  throw new TypeError("Unsupported local screenshot source");
}

/** Return true when a value has the current, well-formed fingerprint shape. */
export function isVisualFingerprint(
  value: unknown,
): value is VisualFingerprint {
  if (!value || typeof value !== "object") {
    return false;
  }

  const candidate = value as Partial<VisualFingerprint>;
  return (
    candidate.version === VISUAL_FINGERPRINT_VERSION &&
    candidate.algorithm === VISUAL_FINGERPRINT_ALGORITHM &&
    isPositiveInteger(candidate.sourceWidth) &&
    isPositiveInteger(candidate.sourceHeight) &&
    isHexOfLength(candidate.perceptualHash, 16) &&
    isHexOfLength(candidate.differenceHash, 16) &&
    isHexOfLength(candidate.colorGrid, 96)
  );
}

async function fingerprintBlob(
  blob: Blob,
  options: FingerprintOptions,
): Promise<VisualFingerprint> {
  assertAllowedRasterMimeType(blob.type);

  if (typeof globalThis.createImageBitmap === "function") {
    const bitmap = await globalThis.createImageBitmap(blob);
    try {
      return fingerprintPixels(readDrawablePixels(bitmap), options);
    } finally {
      bitmap.close();
    }
  }

  if (typeof document === "undefined") {
    throw new Error(
      "This browser context cannot decode images; provide ImageData instead",
    );
  }

  const objectUrl = URL.createObjectURL(blob);
  try {
    const image = await loadLocalImage(objectUrl);
    return fingerprintPixels(readDrawablePixels(image), options);
  } finally {
    URL.revokeObjectURL(objectUrl);
  }
}

function loadLocalImage(objectUrl: string): Promise<HTMLImageElement> {
  return new Promise((resolve, reject) => {
    const image = new Image();
    image.decoding = "async";
    image.onload = () => resolve(image);
    image.onerror = () => reject(new Error("Could not decode local screenshot"));
    image.src = objectUrl;
  });
}

function readCanvasPixels(
  canvas: HTMLCanvasElement | OffscreenCanvas,
): ImageData {
  const width = canvas.width;
  const height = canvas.height;
  assertDimensions(width, height);

  const context = get2dContext(canvas);
  if (!context) {
    throw new Error("A 2D canvas context is required to read the screenshot");
  }

  return context.getImageData(0, 0, width, height);
}

function readDrawablePixels(
  drawable: ImageBitmap | HTMLImageElement,
): ImageData {
  const width =
    "naturalWidth" in drawable ? drawable.naturalWidth : drawable.width;
  const height =
    "naturalHeight" in drawable ? drawable.naturalHeight : drawable.height;
  assertDimensions(width, height);

  const canvas = makeCanvas(width, height);
  const context = get2dContext(canvas);
  if (!context) {
    throw new Error("A 2D canvas context is required to decode the screenshot");
  }

  context.drawImage(drawable, 0, 0, width, height);
  return context.getImageData(0, 0, width, height);
}

function makeCanvas(width: number, height: number): OffscreenCanvas | HTMLCanvasElement {
  if (typeof OffscreenCanvas !== "undefined") {
    return new OffscreenCanvas(width, height);
  }

  if (typeof document !== "undefined") {
    const canvas = document.createElement("canvas");
    canvas.width = width;
    canvas.height = height;
    return canvas;
  }

  throw new Error("No local canvas implementation is available");
}

function get2dContext(
  canvas: OffscreenCanvas | HTMLCanvasElement,
): OffscreenCanvasRenderingContext2D | CanvasRenderingContext2D | null {
  if (
    typeof OffscreenCanvas !== "undefined" &&
    canvas instanceof OffscreenCanvas
  ) {
    return canvas.getContext("2d", { willReadFrequently: true });
  }
  if (
    typeof HTMLCanvasElement !== "undefined" &&
    canvas instanceof HTMLCanvasElement
  ) {
    return canvas.getContext("2d", { willReadFrequently: true });
  }
  throw new TypeError("Unsupported canvas implementation");
}

function dataUrlToRasterBlob(dataUrl: string, maxBytes: number): Blob {
  if (!Number.isSafeInteger(maxBytes) || maxBytes <= 0) {
    throw new RangeError("maxDataUrlBytes must be a positive integer");
  }

  if (dataUrl.length > maxBytes) {
    throw new RangeError("Screenshot data URL exceeds maxDataUrlBytes");
  }

  const commaIndex = dataUrl.indexOf(",");
  if (!dataUrl.startsWith("data:") || commaIndex < 0) {
    throw new TypeError("Screenshot strings must be data:image/... URLs");
  }

  const header = dataUrl.slice(5, commaIndex);
  const parts = header.split(";");
  const mimeType = (parts[0] ?? "").toLowerCase();
  assertAllowedRasterMimeType(mimeType);

  const payload = dataUrl.slice(commaIndex + 1);
  let bytes: Uint8Array<ArrayBuffer>;
  if (parts.slice(1).some((part) => part.toLowerCase() === "base64")) {
    let binary: string;
    try {
      binary = atob(decodeURIComponent(payload.replace(/\s/g, "")));
    } catch {
      throw new TypeError("Screenshot contains invalid base64 image data");
    }

    bytes = new Uint8Array(binary.length);
    for (let index = 0; index < binary.length; index += 1) {
      bytes[index] = binary.charCodeAt(index);
    }
  } else {
    let decoded: string;
    try {
      decoded = decodeURIComponent(payload);
    } catch {
      throw new TypeError("Screenshot contains invalid percent-encoded data");
    }
    bytes = new TextEncoder().encode(decoded);
  }

  return new Blob([bytes], { type: mimeType });
}

function assertAllowedRasterMimeType(mimeType: string): void {
  const normalized = (mimeType.toLowerCase().split(";", 1)[0] ?? "").trim();
  if (!ALLOWED_RASTER_MIME_TYPES.has(normalized)) {
    throw new TypeError(
      `Unsupported image type "${mimeType || "unknown"}"; use a raster screenshot`,
    );
  }
}

function validatePixelBuffer(pixels: PixelBuffer, maxPixels: number): void {
  assertDimensions(pixels.width, pixels.height);
  if (!Number.isSafeInteger(maxPixels) || maxPixels <= 0) {
    throw new RangeError("maxPixels must be a positive integer");
  }

  const pixelCount = pixels.width * pixels.height;
  if (pixelCount > maxPixels) {
    throw new RangeError("Decoded screenshot exceeds maxPixels");
  }
  if (!pixels.data || pixels.data.length !== pixelCount * 4) {
    throw new RangeError("Pixel data must contain exactly four RGBA values per pixel");
  }
}

function assertDimensions(width: number, height: number): void {
  if (!isPositiveInteger(width) || !isPositiveInteger(height)) {
    throw new RangeError("Screenshot dimensions must be positive integers");
  }
}

function isPixelBuffer(value: unknown): value is PixelBuffer {
  if (!value || typeof value !== "object") {
    return false;
  }
  const candidate = value as Partial<PixelBuffer>;
  return (
    typeof candidate.width === "number" &&
    typeof candidate.height === "number" &&
    !!candidate.data &&
    typeof candidate.data.length === "number"
  );
}

function isBlob(value: unknown): value is Blob {
  return typeof Blob !== "undefined" && value instanceof Blob;
}

function isImageBitmap(value: unknown): value is ImageBitmap {
  return typeof ImageBitmap !== "undefined" && value instanceof ImageBitmap;
}

function isCanvas(
  value: unknown,
): value is HTMLCanvasElement | OffscreenCanvas {
  return (
    (typeof HTMLCanvasElement !== "undefined" &&
      value instanceof HTMLCanvasElement) ||
    (typeof OffscreenCanvas !== "undefined" && value instanceof OffscreenCanvas)
  );
}

function resizeRgb(
  source: PixelBuffer,
  targetWidth: number,
  targetHeight: number,
): Uint8Array {
  const output = new Uint8Array(targetWidth * targetHeight * 3);
  const sourceWidth = source.width;
  const sourceHeight = source.height;

  for (let targetY = 0; targetY < targetHeight; targetY += 1) {
    const sourceY =
      ((targetY + 0.5) * sourceHeight) / targetHeight - 0.5;
    const y0 = clampInteger(Math.floor(sourceY), 0, sourceHeight - 1);
    const y1 = Math.min(y0 + 1, sourceHeight - 1);
    const yWeight = Math.max(0, sourceY - y0);

    for (let targetX = 0; targetX < targetWidth; targetX += 1) {
      const sourceX =
        ((targetX + 0.5) * sourceWidth) / targetWidth - 0.5;
      const x0 = clampInteger(Math.floor(sourceX), 0, sourceWidth - 1);
      const x1 = Math.min(x0 + 1, sourceWidth - 1);
      const xWeight = Math.max(0, sourceX - x0);
      const outputIndex = (targetY * targetWidth + targetX) * 3;

      for (let channel = 0; channel < 3; channel += 1) {
        const topLeft = compositedChannel(source, x0, y0, channel);
        const topRight = compositedChannel(source, x1, y0, channel);
        const bottomLeft = compositedChannel(source, x0, y1, channel);
        const bottomRight = compositedChannel(source, x1, y1, channel);
        const top = topLeft + (topRight - topLeft) * xWeight;
        const bottom = bottomLeft + (bottomRight - bottomLeft) * xWeight;
        output[outputIndex + channel] = Math.round(
          top + (bottom - top) * yWeight,
        );
      }
    }
  }

  return output;
}

function compositedChannel(
  source: PixelBuffer,
  x: number,
  y: number,
  channel: number,
): number {
  const offset = (y * source.width + x) * 4;
  const alpha = clampNumber(Number(source.data[offset + 3]), 0, 255) / 255;
  const value = clampNumber(Number(source.data[offset + channel]), 0, 255);
  return value * alpha + 255 * (1 - alpha);
}

function createPerceptualHash(rgb: Uint8Array): string {
  const luminance = rgbToLuminance(rgb);
  const coefficients: number[] = [];

  for (let frequencyY = 0; frequencyY < PHASH_LOW_FREQUENCY_SIZE; frequencyY += 1) {
    for (let frequencyX = 0; frequencyX < PHASH_LOW_FREQUENCY_SIZE; frequencyX += 1) {
      let coefficient = 0;
      for (let y = 0; y < PHASH_SIZE; y += 1) {
        const yCosine = DCT_COSINES[frequencyY]![y]!;
        const rowOffset = y * PHASH_SIZE;
        for (let x = 0; x < PHASH_SIZE; x += 1) {
          coefficient +=
            luminance[rowOffset + x]! *
            DCT_COSINES[frequencyX]![x]! *
            yCosine;
        }
      }
      // DCT-II normalization keeps coefficients with a zero axis comparable
      // to coefficients where both axes are non-zero. The common 2/N factor
      // can be omitted because this hash only compares against a median.
      coefficient *=
        dctFrequencyScale(frequencyX) * dctFrequencyScale(frequencyY);
      coefficients.push(coefficient);
    }
  }

  // Ignore the DC coefficient when finding the median. Its magnitude mostly
  // describes average brightness rather than visual structure.
  const median = numericMedian(coefficients.slice(1));
  const bits = coefficients.map((coefficient, index) =>
    index === 0 ? false : coefficient >= median,
  );
  return bitsToHex(bits);
}

function createDifferenceHash(rgb: Uint8Array): string {
  const luminance = rgbToLuminance(rgb);
  const bits: boolean[] = [];
  for (let y = 0; y < DHASH_HEIGHT; y += 1) {
    for (let x = 0; x < DHASH_WIDTH - 1; x += 1) {
      const left = luminance[y * DHASH_WIDTH + x]!;
      const right = luminance[y * DHASH_WIDTH + x + 1]!;
      bits.push(right >= left);
    }
  }
  return bitsToHex(bits);
}

function createColorGrid(rgb: Uint8Array): string {
  const bytes: number[] = [];
  const cellSize = COLOR_SAMPLE_SIZE / COLOR_GRID_SIZE;

  for (let gridY = 0; gridY < COLOR_GRID_SIZE; gridY += 1) {
    for (let gridX = 0; gridX < COLOR_GRID_SIZE; gridX += 1) {
      const totals: [number, number, number] = [0, 0, 0];
      for (let y = gridY * cellSize; y < (gridY + 1) * cellSize; y += 1) {
        for (let x = gridX * cellSize; x < (gridX + 1) * cellSize; x += 1) {
          const offset = (y * COLOR_SAMPLE_SIZE + x) * 3;
          totals[0] += rgb[offset]!;
          totals[1] += rgb[offset + 1]!;
          totals[2] += rgb[offset + 2]!;
        }
      }
      const samplesPerCell = cellSize * cellSize;
      bytes.push(
        Math.round(totals[0] / samplesPerCell),
        Math.round(totals[1] / samplesPerCell),
        Math.round(totals[2] / samplesPerCell),
      );
    }
  }

  return bytesToHex(bytes);
}

function rgbToLuminance(rgb: Uint8Array): Float64Array {
  const luminance = new Float64Array(rgb.length / 3);
  for (let input = 0, output = 0; input < rgb.length; input += 3, output += 1) {
    luminance[output] =
      rgb[input]! * 0.2126 +
      rgb[input + 1]! * 0.7152 +
      rgb[input + 2]! * 0.0722;
  }
  return luminance;
}

function buildDctCosines(size: number, frequencyCount: number): number[][] {
  return Array.from({ length: frequencyCount }, (_, frequency) =>
    Array.from({ length: size }, (_, position) =>
      Math.cos(((2 * position + 1) * frequency * Math.PI) / (2 * size)),
    ),
  );
}

function dctFrequencyScale(frequency: number): number {
  return frequency === 0 ? Math.SQRT1_2 : 1;
}

function numericMedian(values: number[]): number {
  if (values.length === 0) {
    throw new Error("Cannot calculate the median of an empty sequence");
  }
  const sorted = [...values].sort((left, right) => left - right);
  const middle = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 0
    ? (sorted[middle - 1]! + sorted[middle]!) / 2
    : sorted[middle]!;
}

function bitsToHex(bits: readonly boolean[]): string {
  if (bits.length % 4 !== 0) {
    throw new Error("Hash bit count must be divisible by four");
  }

  let output = "";
  for (let index = 0; index < bits.length; index += 4) {
    let nibble = 0;
    for (let offset = 0; offset < 4; offset += 1) {
      if (bits[index + offset]) {
        nibble |= 1 << (3 - offset);
      }
    }
    output += nibble.toString(16);
  }
  return output;
}

function bytesToHex(bytes: readonly number[]): string {
  return bytes
    .map((value) => clampInteger(value, 0, 255).toString(16).padStart(2, "0"))
    .join("");
}

function isHexOfLength(value: unknown, length: number): value is string {
  return (
    typeof value === "string" &&
    value.length === length &&
    /^[0-9a-f]+$/.test(value)
  );
}

function isPositiveInteger(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value > 0;
}

function clampInteger(value: number, minimum: number, maximum: number): number {
  return Math.round(clampNumber(value, minimum, maximum));
}

function clampNumber(value: number, minimum: number, maximum: number): number {
  if (!Number.isFinite(value)) {
    return minimum;
  }
  return Math.min(maximum, Math.max(minimum, value));
}
