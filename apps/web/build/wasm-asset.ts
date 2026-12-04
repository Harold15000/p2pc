// SPDX-License-Identifier: Apache-2.0
//
// `virtual:p2pc-wasm`, which the loader (src/transport/load.ts) imports: the URL of the WebAssembly file and its
// SHA-384. The loader fetches the file with that integrity, so the code that holds the device key gets the same
// Subresource Integrity check as the scripts index.html loads (§9.5); a browser refuses a file that differs.

import { integrityOf } from "./html.ts";

export const WASM_MODULE_ID = "virtual:p2pc-wasm";

/** The module's source: `wasm.path` is the file as an import from the project root (`/wasm-pkg/…_bg.wasm`). */
export function wasmAssetModule(wasm: { path: string; bytes: Uint8Array } | null): string {
  if (wasm === null) return "export const wasmUrl = null;\nexport const wasmIntegrity = null;\n";
  return (
    `export { default as wasmUrl } from ${JSON.stringify(`${wasm.path}?url`)};\n` +
    `export const wasmIntegrity = ${JSON.stringify(integrityOf(wasm.bytes))};\n`
  );
}
