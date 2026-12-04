// SPDX-License-Identifier: Apache-2.0
//
// What a browser needs to run P2PC (H2 §9.1): WebAssembly, WebSocket, IndexedDB and WebCrypto (AES-GCM and
// `crypto.getRandomValues`). Checked before anything starts, so that a browser without one says so instead of failing
// somewhere later.

interface Scope {
  WebAssembly?: unknown;
  WebSocket?: unknown;
  indexedDB?: unknown;
  crypto?: { subtle?: unknown; getRandomValues?: unknown };
}

/** The names of the features that `scope` (the global object) lacks. */
export function missingFeatures(scope: Scope): string[] {
  const missing: string[] = [];
  if (typeof scope.WebAssembly !== "object" || scope.WebAssembly === null) missing.push("WebAssembly");
  if (typeof scope.WebSocket !== "function") missing.push("WebSocket");
  if (typeof scope.indexedDB !== "object" || scope.indexedDB === null) missing.push("IndexedDB");
  if (typeof scope.crypto?.subtle !== "object" || typeof scope.crypto.getRandomValues !== "function") {
    missing.push("WebCrypto");
  }
  return missing;
}
