import type { AnalysisFinding, ElementReference } from "./types";
import { getRegistrableDomain, parseHttpUrl } from "./url";

export interface DOMInspectionOptions {
  currentUrl: string;
  maxElements?: number;
  useComputedStyles?: boolean;
}

export interface DOMInspection {
  findings: AnalysisFinding[];
  formsInspected: number;
  elementsInspected: number;
  loginForms: number;
  hiddenSensitiveElements: number;
  truncated: boolean;
}

const LOGIN_WORDS = /\b(log[ -]?in|sign[ -]?in|password|passcode|authenticate|verification)\b/i;
const SENSITIVE_FIELD_WORDS = /(?:pass(?:word|code)?|otp|one.?time|2fa|mfa|cvv|cvc|card.?number|credit.?card|ssn|social.?security|seed.?phrase|private.?key)/i;

function escapeCss(value: string): string {
  if (typeof CSS !== "undefined" && typeof CSS.escape === "function") return CSS.escape(value);
  return value.replace(/[^a-zA-Z0-9_-]/g, (character) => `\\${character.codePointAt(0)?.toString(16)} `);
}

export function selectorForElement(element: Element): string {
  const id = element.getAttribute("id");
  if (id) return `#${escapeCss(id)}`;

  const parts: string[] = [];
  let current: Element | null = element;
  while (current && parts.length < 5) {
    let part = current.tagName.toLowerCase();
    const currentTagName = current.tagName;
    const parent: HTMLElement | null = current.parentElement;
    if (parent) {
      const siblings = Array.from(parent.children).filter((child) => child.tagName === currentTagName);
      if (siblings.length > 1) part += `:nth-of-type(${siblings.indexOf(current) + 1})`;
    }
    parts.unshift(part);
    current = parent;
    if (current?.tagName.toLowerCase() === "body") {
      parts.unshift("body");
      break;
    }
  }
  return parts.join(" > ");
}

function elementReference(element: Element, description?: string): ElementReference {
  return {
    selector: selectorForElement(element),
    tagName: element.tagName.toLowerCase(),
    description,
  };
}

function fieldDescription(field: HTMLInputElement): string {
  if (field.type.toLowerCase() === "password") return "password field";
  const autocomplete = field.autocomplete.toLowerCase();
  if (autocomplete.includes("one-time-code")) return "one-time code field";
  if (autocomplete.includes("cc-")) return "payment-card field";
  return "sensitive field";
}

function fieldSearchText(field: HTMLInputElement): string {
  return [
    field.type,
    field.name,
    field.id,
    field.autocomplete,
    field.getAttribute("aria-label") ?? "",
    field.getAttribute("placeholder") ?? "",
  ].join(" ");
}

function isSensitiveField(field: HTMLInputElement): boolean {
  return field.type.toLowerCase() === "password" || SENSITIVE_FIELD_WORDS.test(fieldSearchText(field));
}

type HiddenReason = "hidden-attribute" | "display-none" | "visibility-hidden" | "transparent" | "off-screen" | null;

function hiddenReason(element: Element, useComputedStyles: boolean): HiddenReason {
  if (element.hasAttribute("hidden") || element.getAttribute("aria-hidden") === "true") return "hidden-attribute";
  const inline = element.getAttribute("style") ?? "";
  if (/display\s*:\s*none/i.test(inline)) return "display-none";
  if (/visibility\s*:\s*(?:hidden|collapse)/i.test(inline)) return "visibility-hidden";
  if (/opacity\s*:\s*(?:0(?:\.0*)?)(?:\s|;|$)/i.test(inline)) return "transparent";
  if (/(?:left|top)\s*:\s*-\d{3,}(?:px|rem|vw|vh)/i.test(inline)) return "off-screen";

  if (useComputedStyles) {
    try {
      const style = element.ownerDocument.defaultView?.getComputedStyle(element);
      if (style?.display === "none") return "display-none";
      if (style?.visibility === "hidden" || style?.visibility === "collapse") return "visibility-hidden";
      if (style && Number.parseFloat(style.opacity) <= 0.01) return "transparent";
      const left = style ? Number.parseFloat(style.left) : 0;
      const top = style ? Number.parseFloat(style.top) : 0;
      if (style && (style.position === "absolute" || style.position === "fixed") && (left < -500 || top < -500)) {
        return "off-screen";
      }
    } catch {
      // Detached or restricted documents can reject computed-style access.
    }
  }
  return null;
}

function finding(
  id: string,
  severity: AnalysisFinding["severity"],
  title: string,
  explanation: string,
  element: Element,
  evidence: Record<string, unknown>,
  confidence: number,
): AnalysisFinding {
  return {
    id,
    category: element.matches("form,input,button,select,textarea") ? "form" : "hidden-content",
    severity,
    title,
    explanation,
    confidence,
    element: elementReference(element),
    evidence,
    recommendation: "Do not enter sensitive information until the page and destination domain are verified.",
  };
}

function formContext(form: HTMLFormElement): string {
  const text = [
    form.getAttribute("name") ?? "",
    form.getAttribute("id") ?? "",
    form.getAttribute("aria-label") ?? "",
    ...Array.from(form.querySelectorAll("button,input[type=submit]")).map(
      (element) => element.getAttribute("aria-label") ?? element.getAttribute("value") ?? element.textContent ?? "",
    ),
  ]
    .join(" ")
    .slice(0, 1_000);
  return text;
}

function inspectForm(form: HTMLFormElement, currentUrl: URL | null, index: number): AnalysisFinding[] {
  const findings: AnalysisFinding[] = [];
  const inputs = Array.from(form.querySelectorAll<HTMLInputElement>("input"));
  const passwordFields = inputs.filter((field) => field.type.toLowerCase() === "password");
  const loginLike = passwordFields.length > 0 || LOGIN_WORDS.test(formContext(form));

  if (passwordFields.length > 0) {
    findings.push({
      id: `form.login:${index}`,
      category: "form",
      severity: "info",
      title: "This page contains a sign-in form",
      explanation: `The form asks for ${passwordFields.length === 1 ? "a password" : `${passwordFields.length} password values`}. This is normal on verified sites but important context for the other checks.`,
      confidence: 0.98,
      scoreImpact: 0,
      element: elementReference(form, "sign-in form"),
      evidence: { passwordFieldCount: passwordFields.length },
    });
  }

  const rawAction = form.getAttribute("action")?.trim() ?? "";
  if (/^javascript:/i.test(rawAction)) {
    findings.push(
      finding(
        `form.javascript-action:${index}`,
        "high",
        "A sign-in form runs JavaScript as its destination",
        "The form does not show a normal web destination, which makes credential handling harder to verify.",
        form,
        { loginLike, actionScheme: "javascript" },
        0.86,
      ),
    );
  } else if (rawAction && currentUrl) {
    let action: URL | null = null;
    try {
      action = new URL(rawAction, currentUrl);
    } catch {
      // A malformed form target is reported only when it handles sensitive data.
    }
    if (!action && loginLike) {
      findings.push(
        finding(
          `form.invalid-action:${index}`,
          "medium",
          "The sign-in form has an invalid destination",
          "PhishLens could not determine where this form would send the entered information.",
          form,
          { loginLike },
          0.79,
        ),
      );
    } else if (action && loginLike) {
      const currentRoot = getRegistrableDomain(currentUrl.hostname);
      const actionRoot = getRegistrableDomain(action.hostname);
      if (currentUrl.protocol === "https:" && action.protocol === "http:") {
        findings.push(
          finding(
            `form.insecure-action:${index}`,
            "critical",
            "The sign-in form sends information without encryption",
            "Passwords submitted here would be sent to an HTTP address instead of a protected HTTPS address.",
            form,
            { destinationDomain: actionRoot, protocol: action.protocol },
            0.99,
          ),
        );
      } else if (action.protocol === "http:" || action.protocol === "https:") {
        if (currentRoot && actionRoot && currentRoot !== actionRoot) {
          findings.push(
            finding(
              `form.cross-domain-action:${index}`,
              "medium",
              "The sign-in form sends information to another domain",
              `Information entered here would be sent to ${actionRoot}, not ${currentRoot}. Some federated sign-ins do this legitimately, so verify both domains.`,
              form,
              { pageDomain: currentRoot, destinationDomain: actionRoot },
              0.75,
            ),
          );
        }
      }
    }
  }

  return findings;
}

function inspectDisplayedLinks(document: Document, currentUrl: URL | null): AnalysisFinding[] {
  const findings: AnalysisFinding[] = [];
  if (!currentUrl) return findings;
  const anchors = Array.from(document.querySelectorAll<HTMLAnchorElement>("a[href]")).slice(0, 500);
  for (const [index, anchor] of anchors.entries()) {
    if (findings.length >= 5) break;
    const text = (anchor.textContent ?? "").trim().replace(/\s+/g, " ").slice(0, 300);
    const displayedMatch = text.match(/https?:\/\/([^/\s]+)/i) ?? text.match(/^([a-z0-9.-]+\.[a-z]{2,})(?:\/|$)/i);
    if (!displayedMatch) continue;
    let target: URL;
    try {
      target = new URL(anchor.href, currentUrl);
    } catch {
      continue;
    }
    const displayedHost = (displayedMatch[1] ?? "").replace(/[),.;:]+$/, "");
    const displayedRoot = getRegistrableDomain(displayedHost);
    const targetRoot = getRegistrableDomain(target.hostname);
    if (displayedRoot && targetRoot && displayedRoot !== targetRoot) {
      findings.push({
        id: `page.misleading-link:${index}`,
        category: "page",
        severity: "medium",
        title: "A link's text and destination do not match",
        explanation: `The link appears to point to ${displayedRoot}, but clicking it would open ${targetRoot}.`,
        whyItMatters: "Misleading links are commonly used to send users to imitation sign-in pages.",
        recommendation: "Inspect the real destination before following the link.",
        confidence: 0.9,
        element: elementReference(anchor, "link with a different displayed destination"),
        evidence: { displayedDomain: displayedRoot, destinationDomain: targetRoot },
      });
    }
  }
  return findings;
}

export function inspectDocument(document: Document, options: DOMInspectionOptions): DOMInspection {
  const maxElements = Math.max(100, options.maxElements ?? 2_500);
  const allElements = Array.from(document.querySelectorAll("*")).slice(0, maxElements);
  const truncated = document.querySelectorAll("*").length > maxElements;
  const currentUrl = parseHttpUrl(options.currentUrl);
  const forms = Array.from(document.querySelectorAll<HTMLFormElement>("form"));
  const findings = forms.flatMap((form, index) => inspectForm(form, currentUrl, index));
  const useComputedStyles = options.useComputedStyles ?? true;
  let hiddenSensitiveElements = 0;

  const sensitiveInputs = Array.from(document.querySelectorAll<HTMLInputElement>("input")).filter(isSensitiveField);
  for (const [index, field] of sensitiveInputs.entries()) {
    const reason = hiddenReason(field, useComputedStyles);
    if (reason && field.type.toLowerCase() !== "hidden") {
      hiddenSensitiveElements += 1;
      findings.push(
        finding(
          `form.hidden-sensitive-field:${index}`,
          "high",
          "A sensitive field is concealed on the page",
          `A ${fieldDescription(field)} is hidden using ${reason.replace(/-/g, " ")}.`,
          field,
          { hiddenReason: reason, fieldType: field.type.toLowerCase() },
          0.92,
        ),
      );
    } else if (field.type.toLowerCase() === "hidden") {
      hiddenSensitiveElements += 1;
      findings.push(
        finding(
          `form.sensitive-hidden-input:${index}`,
          "medium",
          "A hidden form field is named like sensitive information",
          "The page contains a hidden input whose name suggests a password, verification code, or financial value.",
          field,
          { fieldType: "hidden" },
          0.72,
        ),
      );
    }

    if (!field.form && field.type.toLowerCase() !== "hidden") {
      findings.push(
        finding(
          `form.detached-sensitive-field:${index}`,
          "medium",
          "A sensitive field sits outside a normal form",
          `The ${fieldDescription(field)} is handled entirely by page scripts, so its destination is not visible in a form action.`,
          field,
          { fieldType: field.type.toLowerCase() },
          0.68,
        ),
      );
    }
  }

  const iframes = Array.from(document.querySelectorAll<HTMLIFrameElement>("iframe"));
  for (const [index, iframe] of iframes.entries()) {
    const reason = hiddenReason(iframe, useComputedStyles);
    if (reason === "transparent" || reason === "off-screen") {
      hiddenSensitiveElements += 1;
      let sourceDomain = "unknown";
      try {
        sourceDomain = new URL(iframe.src, currentUrl ?? undefined).hostname || "inline";
      } catch {
        // Keep the evidence value generic; never include the complete URL.
      }
      findings.push({
        id: `hidden-content.concealed-frame:${index}`,
        category: "hidden-content",
        severity: "high",
        title: "A concealed embedded page can receive clicks",
        explanation: `An embedded frame from ${sourceDomain} is ${reason.replace(/-/g, " ")}. This can be used to disguise where a click goes.`,
        whyItMatters: "Transparent frames are a common component of clickjacking attacks.",
        recommendation: "Avoid interacting with the page unless you trust both the page and embedded domain.",
        confidence: 0.87,
        element: elementReference(iframe, "concealed embedded page"),
        evidence: { hiddenReason: reason, sourceDomain },
      });
    }
  }

  findings.push(...inspectDisplayedLinks(document, currentUrl));
  return {
    findings,
    formsInspected: forms.length,
    elementsInspected: allElements.length,
    loginForms: findings.filter((item) => item.id.startsWith("form.login:")).length,
    hiddenSensitiveElements,
    truncated,
  };
}
