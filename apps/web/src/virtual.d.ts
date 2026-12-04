// SPDX-License-Identifier: Apache-2.0
//
// The modules that build/plugin.ts makes.

declare module "virtual:p2pc-wasm" {
  /** The URL of the WebAssembly file; `null` in a build without it. */
  export const wasmUrl: string | null;
  /** Its SHA-384, in SRI form. */
  export const wasmIntegrity: string | null;
}
