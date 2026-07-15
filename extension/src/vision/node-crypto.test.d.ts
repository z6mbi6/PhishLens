/** Test-only typing for Node's standards-compatible WebCrypto implementation. */
declare module "node:crypto" {
  export const webcrypto: Crypto;
}
