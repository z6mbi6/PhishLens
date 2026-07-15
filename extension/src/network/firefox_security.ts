import type { CertificateMetadata } from "../analysis/types";

interface FirefoxCertificateInfo {
  fingerprint?: { sha256?: string };
  issuer?: string;
  subject?: string;
  validity?: { start?: number; end?: number };
  rawDER?: unknown;
}

interface FirefoxSecurityInfo {
  state?: "broken" | "insecure" | "secure" | "weak" | string;
  certificates?: FirefoxCertificateInfo[];
  isDomainMismatch?: boolean;
  isNotValidAtThisTime?: boolean;
  isUntrusted?: boolean;
  protocolVersion?: string;
}

interface HeadersReceivedDetails {
  requestId: string;
  tabId: number;
  url: string;
  type?: string;
}

type HeadersReceivedListener = (details: HeadersReceivedDetails) => Record<string, never> | void;

interface HeadersReceivedEvent {
  addListener(
    listener: HeadersReceivedListener,
    filter: { urls: string[]; types: string[] },
    extraInfoSpec: string[]
  ): void;
  removeListener?(listener: HeadersReceivedListener): void;
}

export interface FirefoxSecurityApi {
  getSecurityInfo(
    requestId: string,
    options: { certificateChain: false; rawDER: false }
  ): Promise<FirefoxSecurityInfo>;
  onHeadersReceived?: HeadersReceivedEvent;
}

export interface FirefoxCertificateObservation {
  tabId: number;
  url: string;
  metadata: CertificateMetadata;
}

export interface FirefoxCertificateObserverOptions {
  onObservation(observation: FirefoxCertificateObservation): void;
  onError?(error: unknown): void;
}

function cleanText(value: unknown, maxLength = 500): string | undefined {
  if (typeof value !== "string") return undefined;
  const cleaned = value.replace(/[\u0000-\u001f\u007f]/g, " ").trim();
  return cleaned ? cleaned.slice(0, maxLength) : undefined;
}

function isoFromEpoch(value: unknown): string | undefined {
  if (typeof value !== "number" || !Number.isFinite(value)) return undefined;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? undefined : date.toISOString();
}

function looksSelfSigned(certificate: FirefoxCertificateInfo | undefined): boolean | undefined {
  const issuer = cleanText(certificate?.issuer);
  const subject = cleanText(certificate?.subject);
  return issuer && subject ? issuer === subject : undefined;
}

/** Map Firefox's parsed SecurityInfo to the existing serializable contract. */
export function securityInfoToCertificateMetadata(info: FirefoxSecurityInfo): CertificateMetadata | undefined {
  if (info.state === "insecure") return undefined;
  const leaf = info.certificates?.[0];
  const hasTrustFailure = info.state === "broken" || info.isUntrusted === true;
  const hasIdentityFailure = info.isDomainMismatch === true || info.isNotValidAtThisTime === true;
  return {
    valid: info.state === "secure" || info.state === "weak" ? !hasTrustFailure && !hasIdentityFailure : false,
    hostnameMatches: info.isDomainMismatch === undefined ? undefined : !info.isDomainMismatch,
    isSelfSigned: looksSelfSigned(leaf),
    issuer: cleanText(leaf?.issuer),
    subject: cleanText(leaf?.subject),
    validFrom: isoFromEpoch(leaf?.validity?.start),
    validTo: isoFromEpoch(leaf?.validity?.end),
    protocol: cleanText(info.protocolVersion, 40),
    fingerprintSha256: cleanText(leaf?.fingerprint?.sha256, 128),
    source: "Firefox webRequest.getSecurityInfo"
  };
}

/** Feature-detect the Firefox-only API without referencing a Firefox global. */
export function firefoxSecurityApi(value: unknown): FirefoxSecurityApi | undefined {
  if (!value || typeof value !== "object") return undefined;
  const webRequest = (value as { webRequest?: unknown }).webRequest;
  if (!webRequest || typeof webRequest !== "object") return undefined;
  const candidate = webRequest as Partial<FirefoxSecurityApi>;
  return typeof candidate.getSecurityInfo === "function" ? candidate as FirefoxSecurityApi : undefined;
}

/**
 * Read parsed leaf-certificate facts. rawDER and the full chain are explicitly
 * disabled, so certificate bytes never enter extension memory or messages.
 */
export async function readFirefoxCertificate(
  api: FirefoxSecurityApi,
  requestId: string
): Promise<CertificateMetadata | undefined> {
  const info = await api.getSecurityInfo(requestId, { certificateChain: false, rawDER: false });
  return securityInfoToCertificateMetadata(info);
}

/**
 * Install the Firefox listener if supported. Firefox requires this call to be
 * made synchronously from a blocking onHeadersReceived listener.
 */
export function installFirefoxCertificateObserver(
  browserLike: unknown,
  options: FirefoxCertificateObserverOptions
): (() => void) | undefined {
  const api = firefoxSecurityApi(browserLike);
  const event = api?.onHeadersReceived;
  if (!api || !event?.addListener) return undefined;

  const listener: HeadersReceivedListener = (details) => {
    if (details.tabId < 0 || !details.url.startsWith("https://")) return {};
    // Invoke getSecurityInfo before returning from the listener; only result
    // processing is deferred.
    let pending: Promise<FirefoxSecurityInfo>;
    try {
      pending = api.getSecurityInfo(details.requestId, { certificateChain: false, rawDER: false });
    } catch (error) {
      options.onError?.(error);
      return {};
    }
    void pending
      .then((info) => {
        const metadata = securityInfoToCertificateMetadata(info);
        if (metadata) options.onObservation({ tabId: details.tabId, url: details.url, metadata });
      })
      .catch((error: unknown) => options.onError?.(error));
    return {};
  };

  event.addListener(
    listener,
    { urls: ["https://*/*"], types: ["main_frame"] },
    ["blocking"]
  );
  return (): void => event.removeListener?.(listener);
}
