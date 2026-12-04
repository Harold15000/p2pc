// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";

import { loadWasmTransport } from "./load";

describe("loadWasmTransport", () => {
  it("says so in a build without the WebAssembly module (the tests are one), and only loads once", async () => {
    const first = loadWasmTransport();
    expect(loadWasmTransport()).toBe(first);
    await expect(first).rejects.toThrow("no WebAssembly module");
  });
});
