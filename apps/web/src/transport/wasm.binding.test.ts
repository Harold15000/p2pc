// SPDX-License-Identifier: Apache-2.0
//
// The real binding (crates/p2pc-device-wasm), as scripts/build-web.sh builds it into wasm-pkg/, against what wasm.ts
// reads; the other tests use a stand-in module. Only what the binding does without a hub: inputs it refuses before
// it dials, and a hub without relays, which it has no way to dial. Skipped without the build, unless
// P2PC_WEB_BINDING=required (scripts/build-web.sh sets it).

import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import { DeviceError, JoinError, PairError } from "./types";
import { type WasmConnection, type WasmExports, WasmTransport, checkExports } from "./wasm";

const GLUE = fileURLToPath(new URL("../../wasm-pkg/p2pc_device_wasm.js", import.meta.url));
const WASM = fileURLToPath(new URL("../../wasm-pkg/p2pc_device_wasm_bg.wasm", import.meta.url));
const REQUIRED = process.env.P2PC_WEB_BINDING === "required";

const HUB = "ae58ff8833241ac82d6ff7611046ed67b5072d142c588d0063e942d9a75502b6";
const KEY = new Uint8Array(32);
/** A hub without relays: a connection to it has nowhere to dial. */
const NOWHERE = { nodeId: HUB, relays: [] };

let loading: Promise<WasmExports> | undefined;

/** The module, started once from its bytes (the web app fetches it with its SRI hash instead). */
function started(): Promise<WasmExports> {
  loading ??= (async () => {
    const module = checkExports(await import(/* @vite-ignore */ GLUE));
    await module.default({ module_or_path: readFileSync(WASM) });
    return module;
  })();
  return loading;
}

async function binding(): Promise<WasmTransport> {
  return new WasmTransport(await started());
}

async function failureOf(promise: Promise<unknown>): Promise<unknown> {
  return promise.then(
    () => "resolved",
    (error: unknown) => error,
  );
}

/** What `call` throws, read as the binding's failure (JSON). */
function thrownBy(call: () => unknown): unknown {
  try {
    call();
  } catch (error) {
    return typeof error === "string" ? JSON.parse(error) : error;
  }
  return "returned";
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

  it("starts no join with a text that is not an invite, and names the field", async () => {
    const connection = await (await binding()).open(KEY, NOWHERE);
    try {
      for (const invite of ["", "p2pc_inv_broken", "p2pc_pair_broken", "https://app.example.com/invite#p2pc_inv_x"]) {
        const failure = await failureOf(connection.join(invite));
        expect(failure, invite).toEqual(new JoinError("invalid_input", { field: "invite" }));
        expect((failure as JoinError).field, invite).toBe("invite");
      }
    } finally {
      await connection.close();
    }
  });

  it("starts no upload that cannot be made", async () => {
    const connection: WasmConnection = await (await started()).Connection.open(KEY, HUB, []);
    try {
      const refused: Array<[string, string[], string]> = [
        // Not a path.
        ["v1/blobs", [], "3"],
        // Not a length, or not one the request can carry.
        ["/v1/blobs", [], ""],
        ["/v1/blobs", [], "-3"],
        ["/v1/blobs", [], "+3"],
        ["/v1/blobs", [], "3.0"],
        ["/v1/blobs", [], "1e3"],
        ["/v1/blobs", [], "18446744073709551616"],
        // The length is the binding's to say.
        ["/v1/blobs", ["content-length", "3"], "3"],
        ["/v1/blobs", ["transfer-encoding", "chunked"], "3"],
        // Not headers.
        ["/v1/blobs", ["x-p2pc-sha256"], "3"],
        ["/v1/blobs", ["x-p2pc-sha256", "a\nb"], "3"],
      ];
      for (const [path, headers, length] of refused) {
        const thrown = thrownBy(() => connection.upload(path, headers, length));
        expect(thrown, JSON.stringify([path, headers, length])).toEqual({ code: "invalid_request" });
      }
    } finally {
      connection.close();
    }
  });

  it("fails an upload at once when its hub has no address to dial", async () => {
    // Through the web app's wrapper, which connects first: the failure is the call's, not the answer's.
    const connection = await (await binding()).open(KEY, NOWHERE);
    try {
      const failure = await failureOf(connection.upload({ path: "/v1/blobs", length: 3 }));
      expect(failure).toEqual(new DeviceError("unreachable"));
    } finally {
      await connection.close();
    }
  });

  it("gives an upload one answer, and takes or refuses a piece without throwing", async () => {
    const connection: WasmConnection = await (await started()).Connection.open(KEY, HUB, []);
    try {
      const upload = connection.upload("/v1/blobs", [], "3");
      const answer = upload.answer();
      expect(upload.answer()).toBe(answer);
      expect(typeof (await upload.write(new Uint8Array(3)))).toBe("boolean");
      // The request went nowhere: the answer says so, as the binding's failure.
      expect(JSON.parse(String(await failureOf(answer)))).toEqual({ code: "unreachable" });
      upload.abort();
      expect(await upload.write(new Uint8Array(1))).toBe(false);
    } finally {
      connection.close();
    }
  });
});
