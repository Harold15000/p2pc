// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";

import { integrityOf } from "./html";
import { wasmAssetModule } from "./wasm-asset";

describe("wasmAssetModule", () => {
  it("names the WebAssembly file and its SHA-384, which the loader's fetch checks", () => {
    const bytes = Uint8Array.of(0, 97, 115, 109);
    expect(wasmAssetModule({ path: "/wasm-pkg/p2pc_device_wasm_bg.wasm", bytes })).toBe(
      'export { default as wasmUrl } from "/wasm-pkg/p2pc_device_wasm_bg.wasm?url";\n' +
        `export const wasmIntegrity = "${integrityOf(bytes)}";\n`,
    );
  });

  it("names none in a build without the module", () => {
    expect(wasmAssetModule(null)).toBe("export const wasmUrl = null;\nexport const wasmIntegrity = null;\n");
  });
});
