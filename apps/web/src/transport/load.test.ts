// SPDX-License-Identifier: Apache-2.0

import { createHash } from "node:crypto";

import { afterEach, describe, expect, it, vi } from "vitest";

import { loadWasmTransport } from "./load";

describe("loadWasmTransport", () => {
  it("says so in a build without the WebAssembly module (the tests are one), and only loads once", async () => {
    const first = loadWasmTransport();
    expect(loadWasmTransport()).toBe(first);
    await expect(first).rejects.toThrow("no WebAssembly module");
  });
});

// A build with the module (H2 §9.5, R-11): `virtual:p2pc-wasm` names the file and its SHA-384, as build/wasm-asset.ts
// writes them, and the binding is a stand-in that records what it is started with.

const WASM_URL = "/assets/p2pc_device_wasm_bg-test.wasm";
const MODULE: Uint8Array<ArrayBuffer> = Uint8Array.from({ length: 256 }, (_, i) => (i * 7) & 0xff);

function integrityOf(bytes: Uint8Array): string {
  return `sha384-${createHash("sha384").update(bytes).digest("base64")}`;
}

interface Loaded {
  load: () => Promise<unknown>;
  fetch: ReturnType<typeof vi.fn>;
  /** What the binding's `default` (wasm-bindgen's init) was called with. */
  started: unknown[];
}

/** The loader of a build whose module has `integrity`, with a `fetch` that answers `served`. */
async function loaderWith(integrity: string, served: Response): Promise<Loaded> {
  const started: unknown[] = [];
  vi.resetModules();
  vi.doMock("virtual:p2pc-wasm", () => ({ wasmUrl: WASM_URL, wasmIntegrity: integrity }));
  vi.doMock("p2pc-device-wasm", () => ({
    default: async (input: unknown) => void started.push(input),
    pair: async () => {
      throw new Error("not in this test");
    },
    Connection: {
      open: async () => {
        throw new Error("not in this test");
      },
    },
  }));
  const fetch = vi.fn(async () => served);
  vi.stubGlobal("fetch", fetch);
  const { loadWasmTransport: load } = await import("./load");
  const { WasmTransport } = await import("./wasm");
  return {
    load: async () => {
      const transport = await load();
      expect(transport).toBeInstanceOf(WasmTransport);
      return transport;
    },
    fetch,
    started,
  };
}

function wasmResponse(bytes: Uint8Array<ArrayBuffer>, status = 200): Response {
  return new Response(bytes, { status, headers: { "content-type": "application/wasm" } });
}

describe("loadWasmTransport with the WebAssembly module", () => {
  afterEach(() => {
    vi.doUnmock("virtual:p2pc-wasm");
    vi.doUnmock("p2pc-device-wasm");
    vi.unstubAllGlobals();
    vi.resetModules();
  });

  it("fetches the module with its SHA-384 as the integrity and without credentials, then starts it", async () => {
    const integrity = integrityOf(MODULE);
    const loader = await loaderWith(integrity, wasmResponse(MODULE));
    await loader.load();
    expect(loader.fetch).toHaveBeenCalledTimes(1);
    expect(loader.fetch).toHaveBeenCalledWith(WASM_URL, { integrity, credentials: "omit" });
    expect(loader.started).toHaveLength(1);
    const input = loader.started[0] as { module_or_path: unknown };
    expect(new Uint8Array(input.module_or_path as ArrayBuffer)).toEqual(MODULE);
  });

  // The fetch's integrity is the browser's check, and where Trusted Types are enforced the service worker, which checks
  // the same digest, is not registered (src/sw/register.ts). The loader checks the bytes itself too, so that a module
  // that reached the page without the browser's check never runs.
  it("refuses a module whose bytes are not the build's, without starting it", async () => {
    const altered = MODULE.slice();
    altered.set([(MODULE[0] ?? 0) ^ 1], 0);
    const loader = await loaderWith(integrityOf(MODULE), wasmResponse(altered));
    await expect(loader.load()).rejects.toThrow("not this build's");
    expect(loader.started).toEqual([]);
  });

  it("refuses an integrity that is not one SHA-384, without starting the module", async () => {
    const sha256 = `sha256-${createHash("sha256").update(MODULE).digest("base64")}`;
    for (const integrity of [sha256, `${integrityOf(MODULE)} ${sha256}`, "sha384-", ""]) {
      const loader = await loaderWith(integrity, wasmResponse(MODULE));
      await expect(loader.load()).rejects.toThrow("no SHA-384");
      expect(loader.fetch).not.toHaveBeenCalled();
      expect(loader.started).toEqual([]);
    }
  });

  it("refuses an HTTP error, without starting the module", async () => {
    const loader = await loaderWith(integrityOf(MODULE), wasmResponse(MODULE, 404));
    await expect(loader.load()).rejects.toThrow("HTTP 404");
    expect(loader.started).toEqual([]);
  });
});
