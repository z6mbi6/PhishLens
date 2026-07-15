export type UnicodeScript =
  | "Arabic"
  | "Armenian"
  | "Bengali"
  | "Cyrillic"
  | "Devanagari"
  | "Georgian"
  | "Greek"
  | "Han"
  | "Hangul"
  | "Hebrew"
  | "Hiragana"
  | "Katakana"
  | "Latin"
  | "Thai"
  | "Other";

export interface UnicodeLabelAnalysis {
  asciiLabel: string;
  unicodeLabel: string;
  scripts: UnicodeScript[];
  mixedScript: boolean;
  suspiciousScriptMix: boolean;
  skeleton: string;
}

export interface UnicodeHostnameAnalysis {
  asciiHostname: string;
  unicodeHostname: string;
  internationalized: boolean;
  mixedScript: boolean;
  labels: UnicodeLabelAnalysis[];
}

const CONFUSABLES: Readonly<Record<string, string>> = Object.freeze({
  // Cyrillic characters frequently used to imitate Latin hostnames.
  "а": "a", "Ь": "b", "ь": "b", "с": "c", "ԁ": "d", "е": "e", "ҽ": "e", "һ": "h",
  "і": "i", "ӏ": "l", "ј": "j", "к": "k", "м": "m", "ո": "n", "о": "o", "р": "p",
  "ԛ": "q", "ѕ": "s", "т": "t", "у": "y", "х": "x", "ԝ": "w", "ѵ": "v", "ԍ": "g",
  // Greek lookalikes.
  "α": "a", "β": "b", "ϲ": "c", "ε": "e", "η": "n", "ι": "i", "κ": "k", "μ": "m",
  "ν": "v", "ο": "o", "ρ": "p", "τ": "t", "υ": "y", "χ": "x", "ω": "w", "ϳ": "j",
  // Latin letters which NFKD does not reduce to their base form.
  "ı": "i", "ſ": "s", "ł": "l", "ø": "o", "đ": "d", "ð": "d", "þ": "p", "æ": "ae",
  "œ": "oe",
  // Common ASCII substitutions are included in the same skeleton operation.
  "0": "o", "1": "l", "3": "e", "5": "s", "7": "t",
});

function digit(character: string): number {
  const code = character.codePointAt(0) ?? -1;
  if (code >= 0x61 && code <= 0x7a) return code - 0x61;
  if (code >= 0x41 && code <= 0x5a) return code - 0x41;
  if (code >= 0x30 && code <= 0x39) return code - 0x30 + 26;
  return -1;
}

function adaptBias(deltaValue: number, pointCount: number, firstTime: boolean): number {
  let delta = firstTime ? Math.floor(deltaValue / 700) : deltaValue >> 1;
  delta += Math.floor(delta / pointCount);
  let k = 0;
  while (delta > 455) {
    delta = Math.floor(delta / 35);
    k += 36;
  }
  return k + Math.floor((36 * delta) / (delta + 38));
}

/** Minimal RFC 3492 decoder used because browsers expose IDNs as ASCII hostnames. */
export function decodePunycodeLabel(asciiLabel: string): string | null {
  if (!asciiLabel.toLowerCase().startsWith("xn--")) return asciiLabel;
  const encoded = asciiLabel.slice(4);
  if (!encoded || encoded.length > 63) return null;

  const output: number[] = [];
  const delimiter = encoded.lastIndexOf("-");
  let cursor = 0;
  if (delimiter >= 0) {
    for (const character of encoded.slice(0, delimiter)) {
      const codePoint = character.codePointAt(0);
      if (codePoint === undefined || codePoint >= 0x80) return null;
      output.push(codePoint);
    }
    cursor = delimiter + 1;
  }

  let n = 128;
  let index = 0;
  let bias = 72;
  while (cursor < encoded.length) {
    const oldIndex = index;
    let weight = 1;
    for (let k = 36; ; k += 36) {
      if (cursor >= encoded.length) return null;
      const value = digit(encoded.charAt(cursor));
      cursor += 1;
      if (value < 0 || value > Math.floor((Number.MAX_SAFE_INTEGER - index) / weight)) return null;
      index += value * weight;
      const threshold = k <= bias ? 1 : k >= bias + 26 ? 26 : k - bias;
      if (value < threshold) break;
      const base = 36 - threshold;
      if (weight > Math.floor(Number.MAX_SAFE_INTEGER / base)) return null;
      weight *= base;
    }

    const outputLength = output.length + 1;
    bias = adaptBias(index - oldIndex, outputLength, oldIndex === 0);
    const increment = Math.floor(index / outputLength);
    if (increment > 0x10ffff - n) return null;
    n += increment;
    index %= outputLength;
    if (n >= 0xd800 && n <= 0xdfff) return null;
    output.splice(index, 0, n);
    index += 1;
  }

  try {
    return String.fromCodePoint(...output);
  } catch {
    return null;
  }
}

export function decodeIdnHostname(asciiHostname: string): string {
  return asciiHostname
    .split(".")
    .map((label) => decodePunycodeLabel(label) ?? label)
    .join(".");
}

function inRange(point: number, start: number, end: number): boolean {
  return point >= start && point <= end;
}

export function scriptOf(character: string): UnicodeScript | null {
  const point = character.codePointAt(0);
  if (point === undefined) return null;
  if (
    inRange(point, 0x0041, 0x005a) || inRange(point, 0x0061, 0x007a) ||
    inRange(point, 0x00c0, 0x024f) || inRange(point, 0x1e00, 0x1eff)
  ) return "Latin";
  if (inRange(point, 0x0370, 0x03ff) || inRange(point, 0x1f00, 0x1fff)) return "Greek";
  if (inRange(point, 0x0400, 0x052f) || inRange(point, 0x2de0, 0x2dff) || inRange(point, 0xa640, 0xa69f)) return "Cyrillic";
  if (inRange(point, 0x0530, 0x058f)) return "Armenian";
  if (inRange(point, 0x0590, 0x05ff)) return "Hebrew";
  if (inRange(point, 0x0600, 0x077f) || inRange(point, 0x08a0, 0x08ff)) return "Arabic";
  if (inRange(point, 0x0900, 0x097f)) return "Devanagari";
  if (inRange(point, 0x0980, 0x09ff)) return "Bengali";
  if (inRange(point, 0x0e00, 0x0e7f)) return "Thai";
  if (inRange(point, 0x10a0, 0x10ff) || inRange(point, 0x2d00, 0x2d2f)) return "Georgian";
  if (inRange(point, 0x3040, 0x309f)) return "Hiragana";
  if (inRange(point, 0x30a0, 0x30ff) || inRange(point, 0x31f0, 0x31ff)) return "Katakana";
  if (inRange(point, 0x3400, 0x4dbf) || inRange(point, 0x4e00, 0x9fff) || inRange(point, 0xf900, 0xfaff)) return "Han";
  if (inRange(point, 0x1100, 0x11ff) || inRange(point, 0x3130, 0x318f) || inRange(point, 0xac00, 0xd7af)) return "Hangul";
  if (point > 0x7f && /\p{L}/u.test(character)) return "Other";
  return null;
}

function compatibleScriptSet(scripts: readonly UnicodeScript[]): boolean {
  const set = new Set(scripts);
  return (
    [...set].every((script) => script === "Han" || script === "Hiragana" || script === "Katakana") ||
    [...set].every((script) => script === "Han" || script === "Hangul")
  );
}

export function confusableSkeleton(value: string): string {
  let skeleton = "";
  for (const character of value.normalize("NFKD").toLowerCase()) {
    if (/\p{M}/u.test(character)) continue;
    const mapped = CONFUSABLES[character];
    if (mapped) {
      skeleton += mapped;
    } else if (/^[a-z0-9]$/.test(character) || /\p{L}|\p{N}/u.test(character)) {
      skeleton += character;
    }
  }
  return skeleton;
}

export function analyzeUnicodeHostname(asciiHostname: string): UnicodeHostnameAnalysis {
  const labels = asciiHostname.split(".").map((asciiLabel): UnicodeLabelAnalysis => {
    const unicodeLabel = decodePunycodeLabel(asciiLabel) ?? asciiLabel;
    const scripts = [...new Set([...unicodeLabel].map(scriptOf).filter((script): script is UnicodeScript => script !== null))];
    const mixedScript = scripts.length > 1;
    return {
      asciiLabel,
      unicodeLabel,
      scripts,
      mixedScript,
      suspiciousScriptMix: mixedScript && !compatibleScriptSet(scripts),
      skeleton: confusableSkeleton(unicodeLabel),
    };
  });
  return {
    asciiHostname,
    unicodeHostname: labels.map((label) => label.unicodeLabel).join("."),
    internationalized: labels.some((label) => label.asciiLabel.startsWith("xn--")),
    mixedScript: labels.some((label) => label.suspiciousScriptMix),
    labels,
  };
}

