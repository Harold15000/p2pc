// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";

import { DeviceError, JoinError, PairError } from "./types";
import {
  type WasmConnection,
  type WasmExports,
  type WasmJoin,
  type WasmResponse,
  WasmTransport,
  type WasmUpload,
  checkExports,
} from "./wasm";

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

/** Six words of the check phrases' list. */
const PHRASE = ["abandon", "ability", "able", "about", "above", "absent"];

/** The binding's `Join`, made of plain functions. */
function fakeJoin(calls: unknown[][], overrides: Partial<WasmJoin> = {}): WasmJoin {
  return {
    id: () => "jr_1",
    hubPhrase: () => [...PHRASE],
    reveal: async () => void calls.push(["reveal"]),
    approved: async () => void calls.push(["approved"]),
    deliver: async () => void calls.push(["deliver"]),
    withdraw: async () => void calls.push(["withdraw"]),
    close: () => void calls.push(["closeJoin"]),
    ...overrides,
  };
}

/** The binding's `HttpResponse` of an upload that the hub stored. */
function stored(): WasmResponse {
  return {
    status: () => 201,
    headers: () => ["content-type", "application/json"],
    chunk: async () => undefined,
    bytes: async () => Uint8Array.of(123, 125),
  };
}

/** The binding's `Upload`, made of plain functions: it takes every piece and answers `201`. */
function fakeUpload(calls: unknown[][], overrides: Partial<WasmUpload> = {}): WasmUpload {
  const answer = Promise.resolve(stored());
  return {
    write: async (piece) => {
      calls.push(["writePiece", piece]);
      return true;
    },
    answer: () => answer,
    abort: () => void calls.push(["abort"]),
    ...overrides,
  };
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
    join: async (...args) => {
      calls.push(["join", ...args]);
      return fakeJoin(calls);
    },
    upload: (...args) => {
      calls.push(["upload", ...args]);
      return fakeUpload(calls);
    },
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

describe("a phone-assisted join through the binding (H2 §5.4)", () => {
  const INVITE = "p2pc_inv_made_up"; // gitleaks:allow

  async function connected(connection: Partial<WasmConnection> = {}) {
    const { module, calls } = fakeModule({ connection });
    return { connection: await new WasmTransport(module).open(KEY, { nodeId: HUB, relays: [] }), calls };
  }

  it("starts the join with the invite, and takes it through its steps", async () => {
    const { connection, calls } = await connected();
    const join = await connection.join(INVITE);
    expect(calls.at(-1)).toEqual(["join", INVITE]);
    expect(join.id).toBe("jr_1");
    expect(join.hubPhrase).toEqual(PHRASE);
    await join.reveal();
    await join.approved();
    await join.deliver();
    join.close();
    await join.withdraw();
    expect(calls.slice(-5)).toEqual([["reveal"], ["approved"], ["deliver"], ["closeJoin"], ["withdraw"]]);
  });

  it("gives nothing of what a step resolves with", async () => {
    const calls: unknown[][] = [];
    const leaky = fakeJoin(calls, {
      reveal: (async () => "a nonce") as unknown as WasmJoin["reveal"],
      deliver: (async () => "a token") as unknown as WasmJoin["deliver"],
    });
    const { connection } = await connected({ join: async () => leaky });
    const join = await connection.join(INVITE);
    expect(await join.reveal()).toBeUndefined();
    expect(await join.deliver()).toBeUndefined();
  });

  const failures: Array<[object | string, JoinError | DeviceError]> = [
    [{ code: "invalid_input", field: "invite" }, new JoinError("invalid_input", { field: "invite" })],
    [{ code: "request", state: "rejected" }, new JoinError("request", { state: "rejected" })],
    [{ code: "request", state: "expired" }, new JoinError("request", { state: "expired" })],
    [{ code: "request", state: "delivered" }, new JoinError("request", { state: "delivered" })],
    [{ code: "request", state: "awaiting_reveal" }, new JoinError("request", { state: "awaiting_reveal" })],
    [{ code: "refused", reason: "invalid_code" }, new JoinError("refused", { reason: "invalid_code" })],
    [{ code: "refused", reason: "expired" }, new JoinError("refused", { reason: "expired" })],
    [{ code: "refused", reason: "already_open" }, new JoinError("refused", { reason: "already_open" })],
    [{ code: "refused", reason: "hub_mismatch" }, new JoinError("refused", { reason: "hub_mismatch" })],
    // A reason of a newer app, or none: a refusal this build cannot name.
    [{ code: "refused", reason: "something new" }, new JoinError("refused", { reason: "unknown" })],
    [{ code: "refused" }, new JoinError("refused", { reason: "unknown" })],
    [{ code: "unreachable" }, new JoinError("unreachable")],
    [{ code: "protocol" }, new JoinError("protocol")],
    [{ code: "closed" }, new JoinError("closed")],
    // A call of the hub that failed is the DeviceError that any request would give.
    [
      { code: "hub", hub: { code: "api", status: 422, api_code: "invalid_join_request" } },
      new DeviceError("api", 422, "invalid_join_request"),
    ],
    [
      { code: "hub", hub: { code: "api", status: 429, api_code: "too_many_join_requests" } },
      new DeviceError("api", 429, "too_many_join_requests"),
    ],
    [{ code: "hub", hub: { code: "not_paired" } }, new DeviceError("not_paired")],
    [{ code: "hub", hub: { code: "unreachable" } }, new DeviceError("unreachable")],
    // Not the binding's failures: a module of another build, or a bug.
    [{ code: "hub" }, new DeviceError("other")],
    [{ code: "hub", hub: "words" }, new DeviceError("other")],
    [{ code: "hub", hub: { code: "something new" } }, new DeviceError("other")],
    [{ code: "request", state: "dreaming" }, new DeviceError("other")],
    [{ code: "request" }, new DeviceError("other")],
    [{ code: "something new" }, new DeviceError("other")],
    ["not json", new DeviceError("other")],
  ];

  function expectSame(failure: unknown, expected: JoinError | DeviceError, what: string): void {
    expect(failure, what).toEqual(expected);
    expect((failure as Error).constructor, what).toBe(expected.constructor);
    if (expected instanceof JoinError) {
      const got = failure as JoinError;
      expect([got.code, got.field, got.state, got.reason], what).toEqual([
        expected.code,
        expected.field,
        expected.state,
        expected.reason,
      ]);
    } else {
      const got = failure as DeviceError;
      expect([got.code, got.status, got.apiCode], what).toEqual([expected.code, expected.status, expected.apiCode]);
    }
  }

  it("turns the failures of the join request into JoinErrors, and a failed call of the hub into a DeviceError", async () => {
    for (const [error, expected] of failures) {
      const { connection } = await connected({ join: rejectWith(error) });
      expectSame(await connection.join(INVITE).catch((e: unknown) => e), expected, JSON.stringify(error));
    }
  });

  it("turns the failures of every step the same way", async () => {
    for (const step of ["reveal", "approved", "deliver", "withdraw"] as const) {
      for (const [error, expected] of failures) {
        const { connection } = await connected({ join: async () => fakeJoin([], { [step]: rejectWith(error) }) });
        const join = await connection.join(INVITE);
        expectSame(await join[step]().catch((e: unknown) => e), expected, `${step} ${JSON.stringify(error)}`);
      }
    }
  });

  it("says nothing of the invite in a failure", async () => {
    const { connection } = await connected({ join: rejectWith({ code: "invalid_input", field: "invite" }) });
    const failure = (await connection.join(INVITE).catch((e: unknown) => e)) as JoinError;
    expect(failure.message).toBe("joining a PC failed: invalid_input (invite)");
    expect(JSON.stringify(failure) + String(failure)).not.toContain(INVITE);
  });

  it("refuses a join whose id or hub phrase is not what the binding gives", async () => {
    const broken: Array<Partial<WasmJoin>> = [
      { id: (() => 5) as unknown as WasmJoin["id"] },
      { hubPhrase: () => PHRASE.slice(0, 5) },
      { hubPhrase: () => [...PHRASE, "abstract"] },
      { hubPhrase: () => ["<b>abandon</b>", ...PHRASE.slice(1)] },
      { hubPhrase: () => ["Abandon", ...PHRASE.slice(1)] },
      { hubPhrase: (() => "abandon ability able about above absent") as unknown as WasmJoin["hubPhrase"] },
    ];
    for (const overrides of broken) {
      const { connection } = await connected({ join: async () => fakeJoin([], overrides) });
      expectSame(await connection.join(INVITE).catch((e: unknown) => e), new DeviceError("protocol"), "broken");
    }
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

describe("an upload through the binding (H2 §7.5)", () => {
  async function connection(overrides: Partial<WasmConnection> = {}) {
    const { module, calls } = fakeModule({ connection: overrides });
    const opened = await new WasmTransport(module).open(KEY, { nodeId: HUB, relays: [] });
    calls.length = 0;
    return { opened, calls };
  }

  it("starts the upload with its length as a decimal number, and hands the pieces over", async () => {
    const { opened, calls } = await connection();
    const upload = await opened.upload({
      path: "/v1/blobs",
      headers: [["x-p2pc-sha256", "ab"]],
      // More than a 32-bit count holds: the length never passes through the module's memory size.
      length: 5_000_000_000,
    });
    expect(calls).toEqual([["upload", "/v1/blobs", ["x-p2pc-sha256", "ab"], "5000000000"]]);

    expect(await upload.write(Uint8Array.of(1, 2))).toBe(true);
    expect(calls.at(-1)).toEqual(["writePiece", Uint8Array.of(1, 2)]);
    const response = await upload.response();
    expect(response.status).toBe(201);
    expect(await response.bytes(16)).toEqual(Uint8Array.of(123, 125));
    // The answer is one promise, whoever asks.
    expect(upload.response()).toBe(upload.response());
    upload.abort();
    expect(calls.at(-1)).toEqual(["abort"]);
  });

  it("connects before it starts, so that a hub out of reach fails the call itself", async () => {
    const { opened, calls } = await connection({ connect: rejectWith({ code: "unreachable" }) });
    await expect(opened.upload({ path: "/v1/blobs", length: 1 })).rejects.toEqual(new DeviceError("unreachable"));
    expect(calls).toEqual([]);
  });

  it("refuses a length that is not a whole number of bytes, without calling the binding", async () => {
    const { opened, calls } = await connection();
    for (const length of [-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, 2 ** 53]) {
      await expect(opened.upload({ path: "/v1/blobs", length }), String(length)).rejects.toEqual(
        new DeviceError("invalid_request"),
      );
    }
    expect(calls).toEqual([]);
  });

  it("turns what the binding throws for a request it cannot make into a DeviceError", async () => {
    const { opened } = await connection({
      upload: () => {
        throw JSON.stringify({ code: "invalid_request" });
      },
    });
    await expect(opened.upload({ path: "no path", length: 1 })).rejects.toEqual(new DeviceError("invalid_request"));
  });

  it("says when the request takes no more of the body", async () => {
    const { opened } = await connection({ upload: () => fakeUpload([], { write: async () => false }) });
    const upload = await opened.upload({ path: "/v1/blobs", length: 4 });
    expect(await upload.write(Uint8Array.of(1))).toBe(false);
  });

  it("reads anything but `true` from the binding as a body that is not taken", async () => {
    const write = (async () => "yes") as unknown as WasmUpload["write"];
    const { opened } = await connection({ upload: () => fakeUpload([], { write }) });
    const upload = await opened.upload({ path: "/v1/blobs", length: 4 });
    expect(await upload.write(Uint8Array.of(1))).toBe(false);
  });

  it("gives the hub's refusal and the request's failure as the answer", async () => {
    const cases: Array<[object | string, DeviceError]> = [
      [{ code: "request_body" }, new DeviceError("request_body")],
      [{ code: "unreachable" }, new DeviceError("unreachable")],
      [{ code: "timeout" }, new DeviceError("timeout")],
      [{ code: "not_paired" }, new DeviceError("not_paired")],
      ["not json", new DeviceError("other")],
    ];
    for (const [error, expected] of cases) {
      const failed = rejectWith(error)();
      failed.catch(() => {});
      const { opened } = await connection({ upload: () => fakeUpload([], { answer: () => failed }) });
      const upload = await opened.upload({ path: "/v1/blobs", length: 4 });
      await expect(upload.response(), JSON.stringify(error)).rejects.toEqual(expected);
    }
  });

  it("does not leave the failure of an upload that nobody asks about unhandled", async () => {
    const unhandled: unknown[] = [];
    const listener = (reason: unknown): void => void unhandled.push(reason);
    process.on("unhandledRejection", listener);
    try {
      const failed = rejectWith({ code: "request_body" })();
      failed.catch(() => {});
      const { opened } = await connection({ upload: () => fakeUpload([], { answer: () => failed }) });
      const upload = await opened.upload({ path: "/v1/blobs", length: 4 });
      upload.abort();
      // A turn of the event loop: an unhandled rejection is reported after the microtasks ran.
      await new Promise((resolve) => setImmediate(resolve));
      expect(unhandled).toEqual([]);
    } finally {
      process.off("unhandledRejection", listener);
    }
  });

  it("refuses an answer that is not the binding's response", async () => {
    const answer = Promise.resolve({ status: () => "ok", headers: () => [] } as unknown as WasmResponse);
    const { opened } = await connection({ upload: () => fakeUpload([], { answer: () => answer }) });
    const upload = await opened.upload({ path: "/v1/blobs", length: 4 });
    await expect(upload.response()).rejects.toEqual(new DeviceError("protocol"));
  });
});
