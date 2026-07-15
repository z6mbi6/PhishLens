import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { AnalysisFinding } from "../../src/analysis/types";
import {
  CREDENTIAL_GUARD_HOST_ATTRIBUTE,
  CredentialSubmissionGuard,
  createCredentialConfirmation,
  deriveCredentialGuardMessage,
  parseSafeFormAction,
  validateCredentialGuardMessage,
} from "../../src/protection/credential-guard";
import { MESSAGE, type ReplaceCredentialGuardMessage } from "../../src/shared/messages";

function finding(id: string, evidence?: Record<string, unknown>): AnalysisFinding {
  return {
    id,
    category: "domain",
    severity: "critical",
    title: "Test evidence",
    explanation: "Deterministic test evidence.",
    confidence: 1,
    evidence,
  };
}

function brandGuardMessage(): ReplaceCredentialGuardMessage {
  return {
    type: MESSAGE.credentialGuard,
    command: "replace",
    scannedUrl: window.location.href,
    signals: [{
      kind: "brand-impersonation",
      brand: "PayPal",
      source: "static-lookalike-login",
      officialUrl: "https://paypal.com/",
    }],
  };
}

function formWith(type: string = "password"): { form: HTMLFormElement; button: HTMLButtonElement } {
  const form = document.createElement("form");
  form.action = "/session";
  const input = document.createElement("input");
  input.type = type;
  const button = document.createElement("button");
  button.type = "submit";
  button.textContent = "Continue";
  form.append(input, button);
  document.body.append(form);
  return { form, button };
}

function submit(form: HTMLFormElement, button: HTMLButtonElement): SubmitEvent {
  const event = new SubmitEvent("submit", { bubbles: true, cancelable: true, submitter: button });
  form.dispatchEvent(event);
  return event;
}

describe("credential guard evidence contract", () => {
  it("derives brand protection only from lookalike plus login evidence", () => {
    const guarded = deriveCredentialGuardMessage([
      finding("form.login:0"),
      finding("domain.lookalike:paypal", { brand: "PayPal", technique: "ascii-confusable" }),
    ], window.location.href);
    expect(guarded).toMatchObject({
      command: "replace",
      signals: [{ kind: "brand-impersonation", brand: "PayPal", source: "static-lookalike-login" }],
    });

    const noLogin = deriveCredentialGuardMessage([
      finding("domain.lookalike:paypal", { brand: "PayPal" }),
    ], window.location.href);
    expect(noLogin).toEqual({ type: MESSAGE.credentialGuard, command: "clear" });
  });

  it("accepts a signed exact local threat hit without using a score", () => {
    const guarded = deriveCredentialGuardMessage([
      finding("threat-intel.local-match:hostname", {
        matchedScope: "hostname",
        checkedLocally: true,
        signatureVerified: true,
      }),
    ], window.location.href);
    expect(guarded).toMatchObject({
      command: "replace",
      signals: [{
        kind: "trusted-exact-threat-match",
        exact: true,
        checkedLocally: true,
        signatureVerified: true,
      }],
    });
  });

  it("does not enforce from raw scores, MAIN-world behavior, unsigned feeds, or parent matches", () => {
    expect(deriveCredentialGuardMessage([
      finding("form.login:0"),
      finding("behavior.credential-exfiltration"),
      finding("page.compound.new-domain-login"),
    ], window.location.href).command).toBe("clear");
    expect(deriveCredentialGuardMessage([
      finding("threat-intel.local-match:hostname", {
        matchedScope: "hostname",
        checkedLocally: true,
        signatureVerified: false,
      }),
      finding("threat-intel.local-match:parent-domain", {
        matchedScope: "parent-domain",
        checkedLocally: true,
        signatureVerified: true,
      }),
    ], window.location.href).command).toBe("clear");
  });

  it("validates the scanned document and every signal", () => {
    expect(validateCredentialGuardMessage(brandGuardMessage(), window.location.href)).not.toBeNull();
    expect(validateCredentialGuardMessage({
      ...brandGuardMessage(),
      scannedUrl: new URL("/another-document", window.location.href).href,
    }, window.location.href)).toBeNull();
    expect(validateCredentialGuardMessage({
      ...brandGuardMessage(),
      signals: [{ kind: "brand-impersonation", brand: "PayPal", source: "raw-score", score: 100 }],
    }, window.location.href)).toBeNull();
  });
});

describe("safe form destinations", () => {
  beforeEach(() => { document.body.replaceChildren(); });

  it("uses registrable domains and rejects active non-web schemes", () => {
    const { form } = formWith();
    form.setAttribute("action", "/session");
    expect(parseSafeFormAction(form, window.location.href)).toMatchObject({ valid: true, sameRegistrableDomain: true });

    form.setAttribute("action", "https://collector.example/receive");
    expect(parseSafeFormAction(form, window.location.href)).toMatchObject({
      valid: true,
      registrableDomain: "collector.example",
      sameRegistrableDomain: false,
    });

    form.setAttribute("action", "javascript:steal()");
    expect(parseSafeFormAction(form, window.location.href)).toMatchObject({ valid: false });
  });
});

describe("credential submission interception", () => {
  const guards: CredentialSubmissionGuard[] = [];

  beforeEach(() => { document.body.replaceChildren(); });
  afterEach(() => {
    for (const guard of guards.splice(0)) guard.uninstall();
    document.querySelectorAll(`[${CREDENTIAL_GUARD_HOST_ATTRIBUTE}]`).forEach((element) => element.remove());
  });

  function installed(options: ConstructorParameters<typeof CredentialSubmissionGuard>[2] = {}): CredentialSubmissionGuard {
    const guard = new CredentialSubmissionGuard(document, window, options);
    guard.install();
    guards.push(guard);
    expect(guard.handleMessage(brandGuardMessage())).toEqual({ ok: true, armed: true });
    return guard;
  }

  it("blocks only forms containing a password input and never reads its value", () => {
    const guard = installed();
    const textForm = formWith("text");
    expect(submit(textForm.form, textForm.button).defaultPrevented).toBe(false);

    const passwordForm = formWith();
    const password = passwordForm.form.querySelector("input")!;
    Object.defineProperty(password, "value", { configurable: true, get: () => { throw new Error("value read"); } });
    expect(() => submit(passwordForm.form, passwordForm.button)).not.toThrow();
    expect(guard.hasPendingConfirmation()).toBe(true);
    expect(document.querySelectorAll(`[${CREDENTIAL_GUARD_HOST_ATTRIBUTE}]`)).toHaveLength(1);
  });

  it("renders one accessible confirmation in a closed shadow root", () => {
    const guard = installed();
    const { form, button } = formWith();
    const event = submit(form, button);
    expect(event.defaultPrevented).toBe(true);
    const host = document.querySelector<HTMLElement>(`[${CREDENTIAL_GUARD_HOST_ATTRIBUTE}]`)!;
    expect(host).toBeTruthy();
    expect(host.shadowRoot).toBeNull();

    guard.install();
    submit(form, button);
    expect(document.querySelectorAll(`[${CREDENTIAL_GUARD_HOST_ATTRIBUTE}]`)).toHaveLength(1);
    guard.cancelPending();
    expect(guard.isArmed()).toBe(true);
    expect(guard.hasPendingConfirmation()).toBe(false);
  });

  it("allows exactly one requestSubmit path for the same form and action", () => {
    let bypassEvent: SubmitEvent | undefined;
    let requestCount = 0;
    const guard = installed({
      requestSubmit: (form, submitter) => {
        requestCount += 1;
        bypassEvent = new SubmitEvent("submit", { bubbles: true, cancelable: true, submitter });
        form.dispatchEvent(bypassEvent);
      },
    });
    const { form, button } = formWith();
    expect(submit(form, button).defaultPrevented).toBe(true);
    guard.allowPendingOnce();
    expect(requestCount).toBe(1);
    expect(bypassEvent?.defaultPrevented).toBe(false);

    const later = submit(form, button);
    expect(later.defaultPrevented).toBe(true);
    expect(guard.hasPendingConfirmation()).toBe(true);
  });

  it("does not reuse approval if the form action changes", () => {
    const requestSubmit = vi.fn();
    const guard = installed({ requestSubmit });
    const { form, button } = formWith();
    form.setAttribute("action", "/first");
    submit(form, button);
    form.setAttribute("action", "/second");
    guard.allowPendingOnce();
    expect(requestSubmit).not.toHaveBeenCalled();
    expect(guard.hasPendingConfirmation()).toBe(true);
  });

  it("replaces, clears, and drops state on navigation", () => {
    const guard = installed();
    const { form, button } = formWith();
    submit(form, button);
    expect(guard.hasPendingConfirmation()).toBe(true);

    expect(guard.handleMessage({ type: MESSAGE.credentialGuard, command: "clear" })).toEqual({ ok: true, armed: false });
    expect(document.querySelector(`[${CREDENTIAL_GUARD_HOST_ATTRIBUTE}]`)).toBeNull();

    expect(guard.handleMessage(brandGuardMessage()).armed).toBe(true);
    window.dispatchEvent(new PopStateEvent("popstate"));
    expect(guard.isArmed()).toBe(false);
    expect(submit(form, button).defaultPrevented).toBe(false);
  });
});

describe("confirmation UI", () => {
  it("is accessible, closed, and offers an official-site action only when supplied", () => {
    const open = vi.fn();
    const view = createCredentialConfirmation(document, {
      reason: "This page may imitate PayPal.",
      actionDescription: "The destination differs from this page.",
      officialUrl: "https://paypal.com/",
    }, {
      cancel: vi.fn(),
      allowOnce: vi.fn(),
      openOfficialSite: open,
    });
    expect(view.host.shadowRoot).toBeNull();
    expect(view.dialog.getAttribute("role")).toBe("alertdialog");
    expect(view.dialog.getAttribute("aria-modal")).toBe("true");
    expect(view.cancelButton.textContent).toBe("Cancel");
    expect(view.allowButton.textContent).toBe("Allow once");
    view.officialButton?.click();
    expect(open).toHaveBeenCalledWith("https://paypal.com/");
    view.destroy();
  });
});

