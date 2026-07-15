/**
 * Firefox exposes Promise-based WebExtension APIs as `browser`, while Chrome
 * exposes them as `chrome`. Selecting once keeps the rest of the extension
 * Promise-based without requesting a broad compatibility polyfill.
 */
type CrossBrowserGlobal = typeof globalThis & { browser?: typeof chrome };

export const webext: typeof chrome =
  (globalThis as CrossBrowserGlobal).browser ?? chrome;
