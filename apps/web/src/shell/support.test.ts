// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";

import { missingFeatures } from "./support";

const FULL = {
  WebAssembly: {},
  WebSocket: function WebSocket() {},
  indexedDB: {},
  crypto: { subtle: {}, getRandomValues: () => undefined },
};

describe("missingFeatures (H2 §9.1)", () => {
  it("is empty in a browser that has what P2PC needs", () => {
    expect(missingFeatures(FULL)).toEqual([]);
  });

  it("names what is missing", () => {
    expect(missingFeatures({})).toEqual(["WebAssembly", "WebSocket", "IndexedDB", "WebCrypto"]);
    // Outside a secure context, browsers leave crypto.subtle out.
    expect(missingFeatures({ ...FULL, crypto: { getRandomValues: () => undefined } })).toEqual(["WebCrypto"]);
    expect(missingFeatures({ ...FULL, indexedDB: null })).toEqual(["IndexedDB"]);
  });
});
