// SPDX-License-Identifier: Apache-2.0
//
// The real binding (crates/p2pc-device-wasm), as scripts/build-web.sh builds it into wasm-pkg/, against what wasm.ts
// reads; the other tests use a stand-in module. Only inputs the binding refuses before it dials. Skipped without the
// build, unless P2PC_WEB_BINDING=required (scripts/build-web.sh sets it).

import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import { DeviceError, PairError } from "./types";
import { WasmTransport, checkExports } from "./wasm";

const GLUE = fileURLToPath(new URL("../../wasm-pkg/p2pc_device_wasm.js", import.meta.url));
const WASM = fileURLToPath(new URL("../../wasm-pkg/p2pc_device_wasm_bg.wasm", import.meta.url));
const REQUIRED = process.env.P2PC_WEB_BINDING === "required";

const HUB = "ae58ff8833241ac82d6ff7611046ed67b5072d142c588d0063e942d9a75502b6";
const KEY = new Uint8Array(32);

let loading: Promise<WasmTransport> | undefined;

/** The binding, started once from the module's bytes (the web app fetches it with its SRI hash instead). */
function binding(): Promise<WasmTransport> {
  loading ??= (async () => {
    const module = checkExports(await import(/* @vite-ignore */ GLUE));
    await module.default({ module_or_path: readFileSync(WASM) });
    return new WasmTransport(module);
  })();
  return loading;
}

async function failureOf(promise: Promise<unknown>): Promise<unknown> {
  return promise.then(
    () => "resolved",
    (error: unknown) => error,
  );
}

describe.skipIf(!REQUIRED && !existsSync(GLUE))("the binding built by scripts/build-web.sh", () => {
  it("refuses a ticket it cannot decode, and names the field", async () => {
    const transport = await binding();
    const failure = await failureOf(
      transport.pair({ deviceKey: KEY, ticket: "p2pc_pair_broken", label: "Phone", platform: "Web" }),
    );
    expect(failure).toEqual(new PairError("invalid_input", "ticket"));
    expect((failure as PairError).field).toBe("ticket");
  });

  it("refuses a device key that is not 32 bytes", async () => {
    const transport = await binding();
    const failure = await failureOf(
      transport.pair({ deviceKey: new Uint8Array(31), ticket: "p2pc_pair_broken", label: "Phone", platform: "Web" }),
    );
    expect(failure).toEqual(new PairError("invalid_input", "device_key"));
  });

  it("refuses a stored hub that is not a hub address", async () => {
    const transport = await binding();
    for (const hub of [
      { nodeId: HUB.toUpperCase(), relays: [] },
      { nodeId: HUB, relays: ["ftp://relay.example.com/"] },
    ]) {
      expect(await failureOf(transport.open(KEY, hub)), JSON.stringify(hub)).toEqual(new DeviceError("invalid_hub"));
    }
  });
});
