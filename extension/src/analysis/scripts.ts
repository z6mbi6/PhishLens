import type { AnalysisFinding, BehaviorIndicator } from "./types";
import { getRegistrableDomain, parseHttpUrl } from "./url";

export interface ScriptInspectionOptions {
  currentUrl: string;
  maxInlineScripts?: number;
  maxCharactersPerScript?: number;
  maxInlineHandlers?: number;
}

export interface ScriptInspection {
  findings: AnalysisFinding[];
  inlineScriptsInspected: number;
  externalScriptsInspected: number;
  inlineHandlersInspected: number;
  truncated: boolean;
}

interface SourcePattern {
  id: string;
  severity: AnalysisFinding["severity"];
  title: string;
  explanation: string;
  whyItMatters: string;
  confidence: number;
  matches(source: string): boolean;
}

const NETWORK_SINK = /(?:fetch\s*\(|\.send\s*\(|sendBeacon\s*\(|new\s+WebSocket\s*\(|\.src\s*=)/i;
const CREDENTIAL_READ = /(?:password|passwd|passcode|otp|one.?time|credential|seed.?phrase|private.?key)[\s\S]{0,180}(?:\.value|FormData\s*\()/i;
const KEY_LISTENER = /addEventListener\s*\(\s*["'](?:key(?:down|up|press)|input)["']/i;

const SOURCE_PATTERNS: readonly SourcePattern[] = [
  {
    id: "script.encoded-execution",
    severity: "high",
    title: "A script decodes and immediately runs hidden code",
    explanation: "An inline script combines code decoding with dynamic execution.",
    whyItMatters: "This makes the script difficult to inspect and is often used to conceal malicious behavior.",
    confidence: 0.9,
    matches: (source) =>
      (/(?:atob|fromCharCode|decodeURIComponent)\s*\([\s\S]{0,2_000}(?:eval|Function)\s*\(/i.test(source) ||
        /(?:eval|Function)\s*\([\s\S]{0,2_000}(?:atob|fromCharCode|decodeURIComponent)\s*\(/i.test(source)),
  },
  {
    id: "script.credential-exfiltration",
    severity: "critical",
    title: "A script may send entered credentials over the network",
    explanation: "An inline script appears to read a credential-related field and use a network API.",
    whyItMatters: "This combination can capture passwords or recovery information as it is entered.",
    confidence: 0.88,
    matches: (source) => CREDENTIAL_READ.test(source) && NETWORK_SINK.test(source),
  },
  {
    id: "script.key-capture",
    severity: "high",
    title: "A script may transmit keystrokes",
    explanation: "An inline script listens for typing and also contains a network-sending operation.",
    whyItMatters: "Sending individual keystrokes can bypass the protection users expect from normal form submission.",
    confidence: 0.86,
    matches: (source) => KEY_LISTENER.test(source) && NETWORK_SINK.test(source),
  },
  {
    id: "script.dynamic-evaluation",
    severity: "medium",
    title: "A script dynamically executes text as code",
    explanation: "An inline script uses eval or the Function constructor.",
    whyItMatters: "Dynamic execution can hide a script's real behavior, although some older sites use it legitimately.",
    confidence: 0.7,
    matches: (source) => /(?:\beval\s*\(|\bnew\s+Function\s*\(|\bFunction\s*\(["'])/i.test(source),
  },
  {
    id: "script.clipboard-read",
    severity: "medium",
    title: "A script tries to read the clipboard",
    explanation: "An inline script calls the browser clipboard read API.",
    whyItMatters: "Clipboard contents can include copied passwords, wallet addresses, or verification codes.",
    confidence: 0.82,
    matches: (source) => /navigator\s*\.\s*clipboard\s*\.\s*(?:read|readText)\s*\(/i.test(source),
  },
  {
    id: "script.hidden-frame-creation",
    severity: "medium",
    title: "A script dynamically creates an embedded page",
    explanation: "An inline script creates an iframe and applies a hiding style or zero-sized dimensions.",
    whyItMatters: "Hidden frames can load tracking content or receive deceptive clicks outside the visible page.",
    confidence: 0.76,
    matches: (source) =>
      /createElement\s*\(\s*["']iframe["']\s*\)/i.test(source) &&
      /(?:display\s*[:=]\s*["']?none|opacity\s*[:=]\s*["']?0|(?:width|height)\s*[:=]\s*["']?0)/i.test(source),
  },
  {
    id: "script.forced-navigation",
    severity: "medium",
    title: "A script repeatedly forces navigation",
    explanation: "An inline script combines repeated timers or unload handling with a location change.",
    whyItMatters: "Forced navigation can trap users or move them through redirect chains that obscure the final domain.",
    confidence: 0.72,
    matches: (source) =>
      /(?:setInterval|onbeforeunload|beforeunload)/i.test(source) &&
      /(?:location\s*(?:\.href|\.replace|\.assign)?\s*[=(]|window\.open\s*\()/i.test(source),
  },
  {
    id: "script.anti-analysis",
    severity: "low",
    title: "A script may interfere with inspection",
    explanation: "An inline script contains repeated debugger statements or blocks common inspection shortcuts.",
    whyItMatters: "Malicious pages sometimes discourage inspection to keep their behavior hidden.",
    confidence: 0.64,
    matches: (source) =>
      /setInterval\s*\([\s\S]{0,300}\bdebugger\b/i.test(source) ||
      /(?:contextmenu|keydown)[\s\S]{0,300}preventDefault\s*\(/i.test(source),
  },
];

function sourceFinding(pattern: SourcePattern, scriptIndex: number, sourceLength: number): AnalysisFinding {
  return {
    id: `${pattern.id}:${scriptIndex}`,
    category: "script",
    severity: pattern.severity,
    title: pattern.title,
    explanation: pattern.explanation,
    whyItMatters: pattern.whyItMatters,
    recommendation: "Avoid entering sensitive information and verify the site before continuing.",
    confidence: pattern.confidence,
    evidence: { scriptIndex, sourceLength, indicator: pattern.id.replace(/^script\./, "") },
  };
}

function domainFromUrl(value: string, base?: URL | null): string {
  try {
    return getRegistrableDomain(new URL(value, base ?? undefined).hostname);
  } catch {
    return "unknown";
  }
}

function inspectExternalScript(script: HTMLScriptElement, index: number, currentUrl: URL | null): AnalysisFinding[] {
  const source = script.getAttribute("src")?.trim() ?? "";
  if (!source) return [];
  let parsed: URL | null = null;
  try {
    parsed = new URL(source, currentUrl ?? undefined);
  } catch {
    return [
      {
        id: `script.invalid-source:${index}`,
        category: "script",
        severity: "medium",
        title: "A script has an invalid source address",
        explanation: "PhishLens could not determine where one external script is loaded from.",
        whyItMatters: "Unclear script origins make it harder to verify who controls code running on the page.",
        recommendation: "Treat the page cautiously if it also asks for sensitive information.",
        confidence: 0.69,
        evidence: { scriptIndex: index },
      },
    ];
  }

  if (currentUrl?.protocol === "https:" && parsed.protocol === "http:") {
    return [
      {
        id: `script.insecure-source:${index}`,
        category: "script",
        severity: "high",
        title: "A protected page loads an unprotected script",
        explanation: `Code is loaded over HTTP from ${getRegistrableDomain(parsed.hostname)} even though the page uses HTTPS.`,
        whyItMatters: "An attacker on the network could change unencrypted script code before it reaches the page.",
        recommendation: "Do not enter sensitive information on this page.",
        confidence: 0.98,
        evidence: { scriptIndex: index, sourceDomain: getRegistrableDomain(parsed.hostname), protocol: parsed.protocol },
      },
    ];
  }

  if (parsed.protocol === "data:" || parsed.protocol === "blob:") {
    return [
      {
        id: `script.embedded-source:${index}`,
        category: "script",
        severity: "medium",
        title: "A script is loaded from an opaque local address",
        explanation: `An external-style script uses a ${parsed.protocol.replace(":", "")} address instead of a verifiable domain.`,
        whyItMatters: "Opaque script addresses can make encoded code harder to attribute and inspect.",
        recommendation: "Use the page cautiously, especially if it asks for credentials.",
        confidence: 0.74,
        evidence: { scriptIndex: index, protocol: parsed.protocol },
      },
    ];
  }
  return [];
}

function inspectInlineHandlers(document: Document, maximum: number): { findings: AnalysisFinding[]; inspected: number; truncated: boolean } {
  const candidates = Array.from(document.querySelectorAll<HTMLElement>("*"));
  let inspected = 0;
  const findings: AnalysisFinding[] = [];
  for (const [elementIndex, element] of candidates.entries()) {
    for (const attribute of Array.from(element.attributes)) {
      if (!/^on[a-z]+$/i.test(attribute.name)) continue;
      if (inspected >= maximum) return { findings, inspected, truncated: true };
      inspected += 1;
      const handler = attribute.value.slice(0, 20_000);
      if (SOURCE_PATTERNS.slice(0, 3).some((pattern) => pattern.matches(handler))) {
        findings.push({
          id: `script.suspicious-handler:${elementIndex}:${attribute.name.toLowerCase()}`,
          category: "script",
          severity: "high",
          title: "An element contains a suspicious inline action",
          explanation: `A page element's ${attribute.name.toLowerCase()} action contains credential capture, key capture, or encoded execution indicators.`,
          whyItMatters: "Code attached directly to a click or keystroke can capture information before a form is submitted.",
          recommendation: "Do not interact with this element until the site is verified.",
          confidence: 0.87,
          evidence: { eventType: attribute.name.toLowerCase(), handlerLength: attribute.value.length },
        });
      }
    }
  }
  return { findings, inspected, truncated: false };
}

export function inspectScripts(document: Document, options: ScriptInspectionOptions): ScriptInspection {
  const maxInlineScripts = Math.max(10, options.maxInlineScripts ?? 150);
  const maxCharacters = Math.max(5_000, options.maxCharactersPerScript ?? 150_000);
  const currentUrl = parseHttpUrl(options.currentUrl);
  const scripts = Array.from(document.querySelectorAll<HTMLScriptElement>("script"));
  const inlineScripts = scripts.filter((script) => !script.getAttribute("src"));
  const externalScripts = scripts.filter((script) => Boolean(script.getAttribute("src")));
  const inspectedInline = inlineScripts.slice(0, maxInlineScripts);
  const findings: AnalysisFinding[] = [];
  let truncated = inlineScripts.length > inspectedInline.length;

  inspectedInline.forEach((script, index) => {
    const fullSource = script.textContent ?? "";
    const source = fullSource.slice(0, maxCharacters);
    if (source.length < fullSource.length) truncated = true;
    for (const pattern of SOURCE_PATTERNS) {
      if (pattern.matches(source)) findings.push(sourceFinding(pattern, index, fullSource.length));
    }
  });

  externalScripts.forEach((script, index) => findings.push(...inspectExternalScript(script, index, currentUrl)));
  const handlerInspection = inspectInlineHandlers(document, Math.max(25, options.maxInlineHandlers ?? 500));
  findings.push(...handlerInspection.findings);
  truncated ||= handlerInspection.truncated;

  return {
    findings,
    inlineScriptsInspected: inspectedInline.length,
    externalScriptsInspected: externalScripts.length,
    inlineHandlersInspected: handlerInspection.inspected,
    truncated,
  };
}

function indicatorTargetDomain(indicator: BehaviorIndicator, pageUrl: URL | null): string {
  return indicator.targetUrl ? domainFromUrl(indicator.targetUrl, pageUrl) : "unknown";
}

export function evaluateBehaviorIndicators(
  indicators: readonly BehaviorIndicator[],
  currentUrl: string,
): AnalysisFinding[] {
  if (!indicators.length) return [];
  const pageUrl = parseHttpUrl(currentUrl);
  const pageDomain = pageUrl ? getRegistrableDomain(pageUrl.hostname) : "unknown";
  const ordered = [...indicators].sort((left, right) => left.timestamp - right.timestamp);
  const findings: AnalysisFinding[] = [];
  const credentialReads = ordered.filter((item) => item.kind === "credential-read");
  const externalRequests = ordered.filter(
    (item) => item.kind === "cross-origin-request" && indicatorTargetDomain(item, pageUrl) !== pageDomain,
  );
  const externalFormSubmissions = externalRequests.filter((item) => item.detail?.includes("form-submit"));

  if (externalFormSubmissions.length) {
    const passwordSubmission = externalFormSubmissions.find((item) => item.detail?.includes("with-password"));
    const example = passwordSubmission ?? externalFormSubmissions[0];
    findings.push({
      id: "behavior.cross-origin-form-submit",
      category: "behavior",
      severity: passwordSubmission ? "high" : "medium",
      title: passwordSubmission ? "A password form submitted to another domain" : "A form submitted to another domain",
      explanation: `Runtime monitoring observed a form submission to ${example ? indicatorTargetDomain(example, pageUrl) : "another domain"}.`,
      whyItMatters: "The visible page and the server receiving entered information are controlled under different domain names.",
      recommendation: "Verify the destination organization before entering or submitting sensitive information.",
      confidence: passwordSubmission ? 0.92 : 0.78,
      evidence: {
        destinationDomain: example ? indicatorTargetDomain(example, pageUrl) : "unknown",
        occurrenceCount: externalFormSubmissions.length,
        includesPasswordField: Boolean(passwordSubmission),
      },
    });
  }

  const exfiltrationPair = credentialReads
    .flatMap((read) => externalRequests.map((request) => ({ read, request })))
    .find(({ read, request }) => Math.abs(request.timestamp - read.timestamp) <= 15_000);
  if (exfiltrationPair) {
    findings.push({
      id: "behavior.credential-exfiltration",
      category: "behavior",
      severity: "critical",
      title: "The page read credentials near an external request",
      explanation: `Runtime monitoring saw a credential field read within 15 seconds of a request to ${indicatorTargetDomain(exfiltrationPair.request, pageUrl)}.`,
      whyItMatters: "This timing is consistent with sending entered credentials to a separate server.",
      recommendation: "Stop using the page, change any password already entered from a trusted device, and enable multi-factor authentication.",
      confidence: 0.94,
      evidence: { destinationDomain: indicatorTargetDomain(exfiltrationPair.request, pageUrl), windowMilliseconds: 15_000 },
    });
  } else if (credentialReads.length) {
    findings.push({
      id: "behavior.credential-read",
      category: "behavior",
      severity: "low",
      title: "Page code read a credential field",
      explanation: "Runtime monitoring saw page code access a credential-related field. Normal sign-in pages also do this.",
      whyItMatters: "This becomes more concerning when combined with an untrusted network destination.",
      confidence: 0.66,
      evidence: { occurrenceCount: credentialReads.length },
    });
  }

  const behaviorDefinitions: Partial<Record<BehaviorIndicator["kind"], Omit<AnalysisFinding, "id" | "category" | "confidence" | "evidence">>> = {
    "clipboard-read": {
      severity: "medium",
      title: "The page read from the clipboard",
      explanation: "Runtime monitoring observed a clipboard read.",
      whyItMatters: "Copied passwords, codes, or wallet addresses may be exposed to the page.",
      recommendation: "Review clipboard permission and avoid copying sensitive data while this page is open.",
    },
    "forced-download": {
      severity: "medium",
      title: "The page triggered a download",
      explanation: "Runtime monitoring observed a download that did not clearly follow a user action.",
      whyItMatters: "Unexpected downloads can deliver unwanted or malicious files.",
      recommendation: "Do not open the downloaded file unless its source and type are verified.",
    },
    "navigation-loop": {
      severity: "high",
      title: "The page repeatedly changed the browser location",
      explanation: "Runtime monitoring observed a navigation loop.",
      whyItMatters: "Repeated navigation can hide the final destination or keep users trapped on a page.",
      recommendation: "Close the tab and reopen the intended site from a trusted bookmark.",
    },
    "popup-loop": {
      severity: "high",
      title: "The page repeatedly opened new windows",
      explanation: "Runtime monitoring observed repeated popup creation.",
      whyItMatters: "Popup loops are commonly used for coercive alerts and deceptive support scams.",
      recommendation: "Close the tab without calling phone numbers or installing software shown by the page.",
    },
    "devtools-interference": {
      severity: "low",
      title: "The page interfered with browser inspection",
      explanation: "Runtime monitoring observed behavior intended to discourage inspection.",
      whyItMatters: "Some malicious pages use this to make their scripts harder to examine.",
      recommendation: "Treat other warnings on this page more seriously.",
    },
    "dynamic-script": {
      severity: "low",
      title: "The page added executable code after loading",
      explanation: "Runtime monitoring observed a script element being added dynamically.",
      whyItMatters: "Dynamic scripts are common on modern sites, but can also load behavior that was absent from the initial page.",
      recommendation: "Consider this signal alongside the script destination and other warnings.",
    },
  };

  for (const [kind, definition] of Object.entries(behaviorDefinitions) as Array<
    [BehaviorIndicator["kind"], NonNullable<(typeof behaviorDefinitions)[BehaviorIndicator["kind"]]>]
  >) {
    const count = ordered.filter((item) => item.kind === kind).length;
    if (!count) continue;
    findings.push({
      id: `behavior.${kind}`,
      category: "behavior",
      confidence: 0.84,
      evidence: { occurrenceCount: count },
      ...definition,
    });
  }
  return findings;
}
