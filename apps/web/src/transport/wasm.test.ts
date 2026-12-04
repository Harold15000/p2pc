// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";

import { DeviceError, PairError } from "./types";
import { type WasmConnection, type WasmExports, WasmTransport, checkExports } from "./wasm";

const HUB = "ae58ff8833241ac82d6ff7611046ed67b5072d142c588d0063e942d9a75502b6";
const KEY = Uint8Array.from({ length: 32 }, (_, i) => i);

const PAIRED_JSON = JSON.stringify({
  device_id: "dev_1",
  hub_name: "Home",
  account_id: "acc_1",
  scopes: ["templates:launch"],
  server_version: "0.2.0",
  api_version: 2,
  hub: { node_id: HUB, relays: ["https://relay.example.com/"] },
});

const SERVER_JSON = JSON.stringify({
  node_id: HUB,
  relays: ["https://relay.example.com/"],
  version: "0.2.0",
  api_version: 2,
  min_web_version: null,
  hub_name: null,
});

function rejectWith(error: object | string): () => Promise<never> {
  return () => Promise.reject(typeof error === "string" ? error : JSON.stringify(error));
}

/** A module with the binding's exports, made of plain functions. */
function fakeModule(overrides: { pair?: WasmExports["pair"]; connection?: Partial<WasmConnection> } = {}) {
  const calls: unknown[][] = [];
  const connection: WasmConnection = {
    connect: async () => SERVER_JSON,
    request: async (...args) => {
      calls.push(["request", ...args]);
      const chunks = [Uint8Array.of(1, 2), undefined];
      return {
        status: () => 201,
        headers: () => ["content-type", "application/json", "x-a", "b"],
        chunk: async () => chunks.shift(),
        bytes: async () => Uint8Array.of(1, 2),
      };
    },
    openPort: async (...args) => {
      calls.push(["openPort", ...args]);
      const reads = [Uint8Array.of(9), undefined];
      return {
        read: async () => reads.shift(),
        write: async (data) => void calls.push(["write", data]),
        shutdown: async () => void calls.push(["shutdown"]),
        close: () => void calls.push(["close"]),
      };
    },
    hub: () => JSON.stringify({ node_id: HUB, relays: ["https://relay.example.com/"] }),
    relay: () => "https://relay.example.com/",
    status: () => "connected",
    statusChanged: async () => "not_paired",
    close: () => void calls.push(["close"]),
    ...overrides.connection,
  };
  const module: WasmExports = {
    default: async () => undefined,
    pair:
      overrides.pair ??
      (async (...args) => {
        calls.push(["pair", ...args]);
        return PAIRED_JSON;
      }),
    Connection: {
      open: async (...args) => {
        calls.push(["open", ...args]);
        return connection;
      },
    },
  };
  return { module, calls };
}

describe("WasmTransport.pair", () => {
  it("pairs through the binding and reads the hub's answer", async () => {
    const { module, calls } = fakeModule();
    const paired = await new WasmTransport(module).pair({ deviceKey: KEY, ticket: "t", label: "Phone", platform: "Web" });
    expect(calls).toEqual([["pair", KEY, "t", "Phone", "Web"]]);
    expect(paired).toEqual({
      deviceId: "dev_1",
      hubName: "Home",
      accountId: "acc_1",
      scopes: ["templates:launch"],
      serverVersion: "0.2.0",
      apiVersion: 2,
      hub: { nodeId: HUB, relays: ["https://relay.example.com/"] },
    });
  });

  it("turns the binding's errors into PairErrors", async () => {
    const cases: Array<[object | string, PairError]> = [
      [{ code: "invalid_input", field: "label" }, new PairError("invalid_input", "label")],
      [{ code: "invalid_ticket" }, new PairError("invalid_ticket")],
      [{ code: "rate_limited" }, new PairError("rate_limited")],
      [{ code: "hub_too_old" }, new PairError("hub_too_old")],
      [{ code: "expired" }, new PairError("expired")],
      [{ code: "unreachable" }, new PairError("unreachable")],
      [{ code: "something new" }, new PairError("protocol")],
      ["not json", new PairError("protocol")],
    ];
    for (const [error, expected] of cases) {
      const { module } = fakeModule({ pair: rejectWith(error) });
      const failure = await new WasmTransport(module)
        .pair({ deviceKey: KEY, ticket: "t", label: "l", platform: "p" })
        .catch((e: unknown) => e);
      expect(failure, JSON.stringify(error)).toEqual(expected);
      expect((failure as PairError).field).toBe(expected.field);
    }
  });

  it("refuses an answer that is not the binding's", async () => {
    const { module } = fakeModule({ pair: async () => JSON.stringify({ device_id: 5 }) });
    await expect(
      new WasmTransport(module).pair({ deviceKey: KEY, ticket: "t", label: "l", platform: "p" }),
    ).rejects.toEqual(new PairError("protocol"));
  });
});

describe("WasmTransport.open", () => {
  it("opens the device connection with the stored hub, and reads GET /v1/server", async () => {
    const { module, calls } = fakeModule();
    const connection = await new WasmTransport(module).open(KEY, { nodeId: HUB, relays: ["https://relay.example.com/"] });
    expect(calls).toEqual([["open", KEY, HUB, ["https://relay.example.com/"]]]);
    expect(await connection.connect()).toEqual({
      nodeId: HUB,
      relays: ["https://relay.example.com/"],
      version: "0.2.0",
      apiVersion: 2,
      minWebVersion: null,
      hubName: null,
    });
    expect(connection.hub()).toEqual({ nodeId: HUB, relays: ["https://relay.example.com/"] });
    expect(connection.relay()).toBe("https://relay.example.com/");
    expect(connection.status()).toBe("connected");
    expect(await connection.statusChanged("connected")).toBe("not_paired");
  });

  it("sends requests and reads their responses piece by piece", async () => {
    const { module, calls } = fakeModule();
    const connection = await new WasmTransport(module).open(KEY, { nodeId: HUB, relays: [] });
    const body = Uint8Array.of(7);
    const response = await connection.request({ method: "POST", path: "/v1/x", headers: [["a", "b"]], body });
    expect(calls.at(-1)).toEqual(["request", "POST", "/v1/x", ["a", "b"], body]);
    expect(response.status).toBe(201);
    expect(response.headers).toEqual([
      ["content-type", "application/json"],
      ["x-a", "b"],
    ]);
    expect(await response.chunk()).toEqual(Uint8Array.of(1, 2));
    expect(await response.chunk()).toBeNull();
  });

  it("turns the binding's errors into DeviceErrors", async () => {
    const cases: Array<[object | string, DeviceError]> = [
      [{ code: "api", status: 409, api_code: "last_admin_device" }, new DeviceError("api", 409, "last_admin_device")],
      [{ code: "not_paired" }, new DeviceError("not_paired")],
      [{ code: "unreachable" }, new DeviceError("unreachable")],
      [{ code: "too_large" }, new DeviceError("too_large")],
      [{ code: "something new" }, new DeviceError("other")],
      ["not json", new DeviceError("other")],
    ];
    for (const [error, expected] of cases) {
      const { module } = fakeModule({ connection: { connect: rejectWith(error) } });
      const connection = await new WasmTransport(module).open(KEY, { nodeId: HUB, relays: [] });
      const failure = await connection.connect().catch((e: unknown) => e);
      expect(failure, JSON.stringify(error)).toEqual(expected);
      expect((failure as DeviceError).status).toBe(expected.status);
      expect((failure as DeviceError).apiCode).toBe(expected.apiCode);
    }
  });

  it("reads GET /v1/server as the API writes it: api_version 1 and unset names are left out", async () => {
    const h1 = JSON.stringify({ node_id: HUB, relays: [], address: "p2pc_srv_x", version: "0.1.0" });
    const { module } = fakeModule({ connection: { connect: async () => h1 } });
    const connection = await new WasmTransport(module).open(KEY, { nodeId: HUB, relays: [] });
    expect(await connection.connect()).toEqual({
      nodeId: HUB,
      relays: [],
      version: "0.1.0",
      apiVersion: 1,
      minWebVersion: null,
      hubName: null,
    });
  });

  it("refuses a GET /v1/server answer that is not the binding's", async () => {
    const { module } = fakeModule({ connection: { connect: async () => JSON.stringify({ node_id: HUB }) } });
    const connection = await new WasmTransport(module).open(KEY, { nodeId: HUB, relays: [] });
    await expect(connection.connect()).rejects.toEqual(new DeviceError("protocol"));
  });

  it("reads a service port until the service has finished, and writes to it", async () => {
    const { module, calls } = fakeModule();
    const connection = await new WasmTransport(module).open(KEY, { nodeId: HUB, relays: [] });
    const port = await connection.openPort("job_1", 8080, true);
    expect(calls.at(-1)).toEqual(["openPort", "job_1", 8080, true]);
    expect(await port.read()).toEqual(Uint8Array.of(9));
    expect(await port.read()).toBeNull();
    await port.write(Uint8Array.of(3));
    await port.shutdown();
    expect(calls.slice(-2)).toEqual([["write", Uint8Array.of(3)], ["shutdown"]]);
  });

  it("reads a status it does not know as disconnected", async () => {
    const { module } = fakeModule({ connection: { status: () => "dreaming" } });
    const connection = await new WasmTransport(module).open(KEY, { nodeId: HUB, relays: [] });
    expect(connection.status()).toBe("disconnected");
  });
});

describe("checkExports", () => {
  it("accepts the binding's exports, and refuses a module that is not the binding", () => {
    const { module } = fakeModule();
    expect(checkExports(module)).toBe(module);
    // wasm-bindgen exports a struct as a class: a function with static methods.
    class Connection {
      static async open(): Promise<never> {
        throw new Error("unused");
      }
    }
    const withClass = { ...module, Connection };
    expect(checkExports(withClass)).toBe(withClass);
    expect(() => checkExports({ default: async () => undefined })).toThrow("not this web app's");
    expect(() => checkExports({ ...module, Connection: {} })).toThrow("not this web app's");
  });
});
