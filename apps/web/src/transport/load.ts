// SPDX-License-Identifier: Apache-2.0
//
// The browser's transport, loaded on first use: `p2pc-device-wasm` is wasm-bindgen's output for
// crates/p2pc-device-wasm, which scripts/build-web.sh writes to apps/web/wasm-pkg/ (vite.config.ts resolves the name).
// Its JavaScript is part of the one bundle that index.html loads with SRI. The WebAssembly file is fetched with its
// SHA-384 as the integrity (`virtual:p2pc-wasm`, build/wasm-asset.ts), so a file altered on the way is refused too.
//
// The loader then checks that digest itself before the module runs (H2 §9.5, R-11). The fetch's integrity is the
// browser's check, and the service worker's install checks the same digest, but under the CSP's Trusted Types the
// worker is not registered (src/sw/register.ts): there, the fetch would be the only check, and a browser that
// ignored its integrity would run any module the host served. Here the module runs only from bytes that this page
// has hashed, in every browser.

import * as binding from "p2pc-device-wasm";
import { wasmIntegrity, wasmUrl } from "virtual:p2pc-wasm";

import type { DeviceTransport } from "./types";
import { WasmTransport, checkExports } from "./wasm";

/** One SHA-384 in SRI form, as build/wasm-asset.ts writes it: 48 bytes are 64 base64 characters, with no padding. */
const SHA384_INTEGRITY = /^sha384-([A-Za-z0-9+/]{64})$/;

/** The base64 SHA-384 that `integrity` names; refuses anything else, the empty string too (a fetch without a check). */
function sha384Of(integrity: string): string {
  const digest = SHA384_INTEGRITY.exec(integrity)?.[1];
  if (digest === undefined) throw new Error("this build names no SHA-384 for its WebAssembly module");
  return digest;
}

/** `bytes` if their SHA-384 is `expected` (base64); refuses them otherwise. */
async function checked(bytes: ArrayBuffer, expected: string): Promise<ArrayBuffer> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-384", bytes));
  if (btoa(String.fromCharCode(...digest)) !== expected) {
    throw new Error("the WebAssembly module the host served is not this build's");
  }
  return bytes;
}

let loading: Promise<DeviceTransport> | null = null;

/** The transport, once the WebAssembly module runs. A failure stays: reloading the page tries again. */
export function loadWasmTransport(): Promise<DeviceTransport> {
  loading ??= (async () => {
    if (wasmUrl === null || wasmIntegrity === null) {
      throw new Error("this build of the web app has no WebAssembly module");
    }
    const module = checkExports(binding);
    // Before the fetch, so that a build with no usable digest never fetches without one.
    const expected = sha384Of(wasmIntegrity);
    const response = await fetch(wasmUrl, { integrity: wasmIntegrity, credentials: "omit" });
    if (!response.ok) throw new Error(`the WebAssembly module could not be fetched: HTTP ${response.status}`);
    const bytes = await checked(await response.arrayBuffer(), expected);
    await module.default({ module_or_path: bytes });
    return new WasmTransport(module);
  })();
  return loading;
}
