import type { KnownBrand } from "./types";

/**
 * A deliberately compact offline seed list. Callers can replace or extend it
 * with a locally stored catalogue without sending the visited URL anywhere.
 */
export const DEFAULT_KNOWN_BRANDS: readonly KnownBrand[] = Object.freeze([
  {
    name: "Microsoft",
    domains: [
      "microsoft.com",
      "microsoftonline.com",
      "live.com",
      "office.com",
      "office365.com",
      "outlook.com",
    ],
    aliases: ["microsoftonline", "office365"],
  },
  { name: "Google", domains: ["google.com", "gmail.com", "googleusercontent.com"] },
  { name: "Apple", domains: ["apple.com", "icloud.com"] },
  { name: "Amazon", domains: ["amazon.com", "amazon.co.uk", "amazon.de", "amazon.ca"] },
  { name: "PayPal", domains: ["paypal.com"] },
  { name: "Meta", domains: ["meta.com", "facebook.com", "instagram.com"], aliases: ["facebook", "instagram"] },
  { name: "Netflix", domains: ["netflix.com"] },
  { name: "Dropbox", domains: ["dropbox.com"] },
  { name: "DocuSign", domains: ["docusign.com", "docusign.net"] },
  { name: "GitHub", domains: ["github.com", "githubusercontent.com"] },
  { name: "Coinbase", domains: ["coinbase.com"] },
  { name: "Chase", domains: ["chase.com"] },
  { name: "LinkedIn", domains: ["linkedin.com", "licdn.com"] },
  { name: "Adobe", domains: ["adobe.com", "adobelogin.com"] },
]);
