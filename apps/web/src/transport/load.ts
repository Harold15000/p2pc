// SPDX-License-Identifier: Apache-2.0
//
// The browser's transport, loaded on first use: `p2pc-device-wasm` is wasm-bindgen's output for
// crates/p2pc-device-wasm, which scripts/build-web.sh writes to apps/web/wasm-pkg/ (vite.config.ts resolves the name).
// Its JavaScript is part of the one bundle that index.html loads with SRI. The WebAssembly file is fetched with its
// SHA-384 as the integrity (`virtual:p2pc-wasm`, build/wasm-asset.ts), so a file altered on the way is refused too.

import * as binding from "p2pc-device-wasm";
import { wasmIntegrity, wasmUrl } from "virtual:p2pc-wasm";

import type { DeviceTransport } from "./types";
import { WasmTransport, checkExports } from "./wasm";

let loading: Promise<DeviceTransport> | null = null;

/** The transport, once the WebAssembly module runs. A failure stays: reloading the page tries again. */
export function loadWasmTransport(): Promise<DeviceTransport> {
  loading ??= (async () => {
    if (wasmUrl === null || wasmIntegrity === null) {
      throw new Error("this build of the web app has no WebAssembly module");
    }
    const module = checkExports(binding);
    await module.default({ module_or_path: fetch(wasmUrl, { integrity: wasmIntegrity, credentials: "omit" }) });
    return new WasmTransport(module);
  })();
  return loading;
}
