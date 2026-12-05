// SPDX-License-Identifier: Apache-2.0
//
// The transport contract (H2 §9.1, D3): the browser's transport (wasm.ts, over the WebAssembly binding) and the desktop
// app's (tauri.ts, over the app's `device_*` commands) give the web app the same values and the same errors for the same
// device connection. This suite runs against both, over one fake native side (src/testing/fake-native.ts).

import { describe, expect, it } from "vitest";

import { type Answer, FakeNative, HUB, type JoinStepName, PHRASE, RELAY, invokeOver, wasmModuleOver } from "../testing/fake-native";
import { TauriTransport } from "./tauri";
import { type DeviceConnection, DeviceError, type DeviceTransport, JoinError } from "./types";
import { WasmTransport } from "./wasm";

const KEY = Uint8Array.from({ length: 32 }, (_, i) => i);
const INVITE = "p2pc_inv_made_up"; // gitleaks:allow
const decoder = new TextDecoder();

const TRANSPORTS: Array<[string, (native: FakeNative) => DeviceTransport]> = [
  ["the browser's transport (WebAssembly)", (native) => new WasmTransport(wasmModuleOver(native))],
  ["the desktop app's transport (Tauri commands)", (native) => new TauriTransport(invokeOver(native).invoke)],
];

function expectSame(failure: unknown, expected: DeviceError | JoinError, what = ""): void {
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

/** The failures the native side sends, and the error each is to the web app. */
const DEVICE_FAILURES: Array<[unknown, DeviceError]> = [
  [{ code: "api", status: 409, api_code: "last_admin_device" }, new DeviceError("api", 409, "last_admin_device")],
  [{ code: "not_paired" }, new DeviceError("not_paired")],
  [{ code: "closed" }, new DeviceError("closed")],
  [{ code: "unreachable" }, new DeviceError("unreachable")],
  [{ code: "busy" }, new DeviceError("busy")],
  [{ code: "timeout" }, new DeviceError("timeout")],
  [{ code: "too_large" }, new DeviceError("too_large")],
  // Not the native side's failures: a module of another build, a bug, or the IPC's own refusal (a text).
  [{ code: "something new" }, new DeviceError("other")],
  [{ status: 500 }, new DeviceError("other")],
  ["not a failure", new DeviceError("other")],
];

const JOIN_FAILURES: Array<[unknown, JoinError | DeviceError]> = [
  [{ code: "invalid_input", field: "invite" }, new JoinError("invalid_input", { field: "invite" })],
  [{ code: "request", state: "rejected" }, new JoinError("request", { state: "rejected" })],
  [{ code: "request", state: "expired" }, new JoinError("request", { state: "expired" })],
  [{ code: "request", state: "delivered" }, new JoinError("request", { state: "delivered" })],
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
  [{ code: "hub", hub: { code: "busy" } }, new DeviceError("busy")],
  // Not the native side's failures.
  [{ code: "hub" }, new DeviceError("other")],
  [{ code: "hub", hub: "words" }, new DeviceError("other")],
  [{ code: "request", state: "dreaming" }, new DeviceError("other")],
  [{ code: "something new" }, new DeviceError("other")],
  ["not a failure", new DeviceError("other")],
];

describe.each(TRANSPORTS)("%s", (_name, transportOver) => {
  async function opened(
    setup: (native: FakeNative) => void = () => {},
  ): Promise<{ native: FakeNative; connection: DeviceConnection }> {
    const native = new FakeNative();
    setup(native);
    const connection = await transportOver(native).open(KEY, { nodeId: HUB, relays: [RELAY] });
    return { native, connection };
  }

  function answering(key: string, answer: Answer): (native: FakeNative) => void {
    return (native) => void native.answers.set(key, answer);
  }

  describe("the connection", () => {
    it("connects, and reads GET /v1/server as the API writes it", async () => {
      const { connection } = await opened((native) => {
        // `api_version` 1 and the names that are not set are left out.
        native.server = { node_id: HUB, relays: [], address: "p2pc_srv_x", version: "0.1.0" };
      });
      expect(await connection.connect()).toEqual({
        nodeId: HUB,
        relays: [],
        version: "0.1.0",
        apiVersion: 1,
        minWebVersion: null,
        hubName: null,
      });
      expect(connection.status()).toBe("connected");
    });

    it("reads the hub's name, its web version rule and its API version", async () => {
      const { connection } = await opened((native) => {
        native.server = { ...native.server, min_web_version: "0.3.0" };
      });
      expect(await connection.connect()).toEqual({
        nodeId: HUB,
        relays: [RELAY],
        version: "0.2.0",
        apiVersion: 2,
        minWebVersion: "0.3.0",
        hubName: "Home",
      });
    });

    it("shows the hub as it is dialled, and the relay, as each connection refreshes them", async () => {
      const { native, connection } = await opened();
      expect(connection.hub()).toEqual({ nodeId: HUB, relays: [RELAY] });
      expect(connection.relay()).toBe(RELAY);
      native.hub = { node_id: HUB, relays: ["https://other.example.invalid/"] };
      native.relay = null;
      await connection.connect();
      expect(connection.hub()).toEqual({ nodeId: HUB, relays: ["https://other.example.invalid/"] });
      expect(connection.relay()).toBeNull();
    });

    it("gives the status once it changes", async () => {
      const { native, connection } = await opened();
      native.nextStatus = "not_paired";
      expect(await connection.statusChanged("disconnected")).toBe("not_paired");
    });

    it("reads a status it does not know as disconnected", async () => {
      const { connection } = await opened((native) => {
        native.status = "dreaming";
      });
      expect(connection.status()).toBe("disconnected");
    });

    it("turns the native side's failures into DeviceErrors", async () => {
      for (const [failure, expected] of DEVICE_FAILURES) {
        const { connection } = await opened((native) => {
          native.failConnect = failure;
        });
        expectSame(await connection.connect().catch((e: unknown) => e), expected, JSON.stringify(failure));
      }
    });

    it("refuses an answer to GET /v1/server that is not one", async () => {
      const { connection } = await opened((native) => {
        native.server = { node_id: HUB };
      });
      expectSame(await connection.connect().catch((e: unknown) => e), new DeviceError("protocol"));
    });

    it("ends with close: its status is closed, and a call after it fails closed", async () => {
      const { connection } = await opened();
      await connection.connect();
      await connection.close();
      expect(connection.status()).toBe("closed");
      expectSame(await connection.connect().catch((e: unknown) => e), new DeviceError("closed"));
    });
  });

  describe("a request", () => {
    it("is sent as it is given, and its answer is read piece by piece to its end, which stays its end", async () => {
      const { native, connection } = await opened(
        answering("POST /v1/x", {
          status: 201,
          headers: [
            ["content-type", "application/json"],
            ["x-a", "b"],
          ],
          pieces: [Uint8Array.of(1, 2), Uint8Array.of(3)],
        }),
      );
      const response = await connection.request({
        method: "POST",
        path: "/v1/x",
        headers: [["a", "b"]],
        body: Uint8Array.of(7),
      });
      expect(native.calls.at(-1)).toEqual(["request", "POST", "/v1/x", [["a", "b"]], Uint8Array.of(7)]);
      expect(response.status).toBe(201);
      expect(response.headers).toEqual([
        ["content-type", "application/json"],
        ["x-a", "b"],
      ]);
      expect(await response.chunk()).toEqual(Uint8Array.of(1, 2));
      expect(await response.chunk()).toEqual(Uint8Array.of(3));
      expect(await response.chunk()).toBeNull();
      expect(await response.chunk()).toBeNull();
      expect(await response.bytes(10)).toEqual(new Uint8Array());
    });

    it("without a body is sent without one", async () => {
      const { native, connection } = await opened();
      const response = await connection.request({ method: "GET", path: "/v1/jobs?kind=service" });
      expect(native.calls.at(-1)).toEqual(["request", "GET", "/v1/jobs?kind=service", [], null]);
      expect(response.status).toBe(404);
      expect(decoder.decode(await response.bytes(1024))).toBe('{"status":404,"code":"not_found"}');
    });

    it("gives a whole body within its limit, and refuses one beyond it, which then stays refused", async () => {
      const big: Answer = { status: 200, headers: [], pieces: [Uint8Array.of(1, 2), Uint8Array.of(3)] };
      const { connection } = await opened(answering("GET /v1/big", big));
      const whole = await connection.request({ method: "GET", path: "/v1/big" });
      expect(await whole.bytes(3)).toEqual(Uint8Array.of(1, 2, 3));
      const cut = await connection.request({ method: "GET", path: "/v1/big" });
      expectSame(await cut.bytes(2).catch((e: unknown) => e), new DeviceError("too_large"));
      expectSame(await cut.chunk().catch((e: unknown) => e), new DeviceError("too_large"));
    });

    it("gives the failure of a body that fails, and keeps it", async () => {
      const { connection } = await opened(
        answering("GET /v1/stream", {
          status: 200,
          headers: [],
          pieces: [Uint8Array.of(1)],
          failure: { code: "unreachable" },
        }),
      );
      const response = await connection.request({ method: "GET", path: "/v1/stream" });
      expect(await response.chunk()).toEqual(Uint8Array.of(1));
      expectSame(await response.chunk().catch((e: unknown) => e), new DeviceError("unreachable"));
      expectSame(await response.chunk().catch((e: unknown) => e), new DeviceError("unreachable"));
    });
  });

  describe("a service port", () => {
    it("carries bytes both ways until each side ends", async () => {
      const { native, connection } = await opened();
      const port = await connection.openPort("job_1", 8080, true);
      expect(native.calls.at(-1)).toEqual(["openPort", "job_1", 8080, true]);
      expect(await port.read()).toEqual(Uint8Array.of(9));
      expect(await port.read()).toEqual(Uint8Array.of(8, 7));
      expect(await port.read()).toBeNull();
      expect(await port.read()).toBeNull();
      await port.write(Uint8Array.of(3));
      await port.shutdown();
      expectSame(await port.write(Uint8Array.of(4)).catch((e: unknown) => e), new DeviceError("closed"));
      expect(native.ports[0]?.sent).toEqual(Uint8Array.of(3));
    });

    it("takes a write of any length whole", async () => {
      const { native, connection } = await opened();
      const port = await connection.openPort("job_1", 8080, false);
      const big = Uint8Array.from({ length: 3 * 1024 * 1024 + 5 }, (_, i) => i % 251);
      await port.write(big);
      expect(Buffer.from(native.ports[0]?.sent ?? []).equals(Buffer.from(big))).toBe(true);
    });

    it("ends its reads once it is closed", async () => {
      const { connection } = await opened();
      const port = await connection.openPort("job_1", 8080, false);
      port.close();
      expect(await port.read()).toBeNull();
    });

    it("that the hub refuses is its failure", async () => {
      const { connection } = await opened((native) => {
        native.failPort = { code: "api", status: 409, api_code: "service_not_ready" };
      });
      expectSame(
        await connection.openPort("job_1", 8080, false).catch((e: unknown) => e),
        new DeviceError("api", 409, "service_not_ready"),
      );
    });
  });

  describe("an upload", () => {
    it("starts with its length as a decimal number, and takes its body piece by piece to the hub's answer", async () => {
      const { native, connection } = await opened();
      const upload = await connection.upload({ path: "/v1/blobs", headers: [["x-p2pc-sha256", "ab"]], length: 5 });
      expect(native.calls.at(-1)).toEqual(["upload", "/v1/blobs", [["x-p2pc-sha256", "ab"]], "5"]);
      expect(await upload.write(Uint8Array.of(1, 2, 3))).toBe(true);
      expect(await upload.write(Uint8Array.of(4, 5))).toBe(true);
      const response = await upload.response();
      expect(response.status).toBe(201);
      expect(decoder.decode(await response.bytes(100))).toBe('{"stored":5}');
      // The answer is one promise, whoever asks.
      expect(upload.response()).toBe(upload.response());
      // The body is out: the request takes no more.
      expect(await upload.write(Uint8Array.of(6))).toBe(false);
      expect(native.uploads[0]?.received).toEqual([Uint8Array.of(1, 2, 3), Uint8Array.of(4, 5)]);
    });

    it("sends a length beyond 4 GiB as it is", async () => {
      const { native, connection } = await opened();
      await connection.upload({ path: "/v1/blobs", length: 5_000_000_000 });
      expect(native.calls.at(-1)).toEqual(["upload", "/v1/blobs", [], "5000000000"]);
    });

    it("connects before it starts, so that a hub out of reach fails the call itself", async () => {
      const { native, connection } = await opened((n) => {
        n.failConnect = { code: "unreachable" };
      });
      expectSame(
        await connection.upload({ path: "/v1/blobs", length: 1 }).catch((e: unknown) => e),
        new DeviceError("unreachable"),
      );
      expect(native.calls).toEqual([]);
    });

    it("refuses a length that is not a whole number of bytes, before anything is sent", async () => {
      const { native, connection } = await opened();
      for (const length of [-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, 2 ** 53]) {
        expectSame(
          await connection.upload({ path: "/v1/blobs", length }).catch((e: unknown) => e),
          new DeviceError("invalid_request"),
          String(length),
        );
      }
      expect(native.calls).toEqual([]);
    });

    it("that is given up fails its request, and takes no more of its body", async () => {
      const { native, connection } = await opened();
      const upload = await connection.upload({ path: "/v1/blobs", length: 5 });
      expect(await upload.write(Uint8Array.of(1, 2))).toBe(true);
      upload.abort();
      expectSame(await upload.response().catch((e: unknown) => e), new DeviceError("request_body"));
      expect(await upload.write(Uint8Array.of(3))).toBe(false);
      expect(native.calls.at(-1)).toEqual(["abort"]);
    });

    it("that the hub refuses has the refusal as its answer", async () => {
      const { connection } = await opened((native) => {
        native.refuseUpload = { code: "api", status: 413, api_code: "blob_too_large" };
      });
      const upload = await connection.upload({ path: "/v1/blobs", length: 5 });
      expectSame(await upload.response().catch((e: unknown) => e), new DeviceError("api", 413, "blob_too_large"));
      expect(await upload.write(Uint8Array.of(1))).toBe(false);
    });

    it("leaves no failure unhandled when nobody asks for its answer", async () => {
      const unhandled: unknown[] = [];
      const listener = (reason: unknown): void => void unhandled.push(reason);
      process.on("unhandledRejection", listener);
      try {
        const { connection } = await opened();
        const upload = await connection.upload({ path: "/v1/blobs", length: 4 });
        upload.abort();
        // A turn of the event loop: an unhandled rejection is reported after the microtasks ran.
        await new Promise((resolve) => setImmediate(resolve));
        expect(unhandled).toEqual([]);
      } finally {
        process.off("unhandledRejection", listener);
      }
    });
  });

  describe("a phone-assisted join (H2 §5.4)", () => {
    it("starts with the invite, and goes through its steps; its withdrawal works once it is closed", async () => {
      const { native, connection } = await opened();
      const join = await connection.join(INVITE);
      expect(native.calls.at(-1)).toEqual(["join", INVITE]);
      expect(join.id).toBe("jr_1");
      expect(join.hubPhrase).toEqual(PHRASE);
      await join.reveal();
      await join.approved();
      await join.deliver();
      join.close();
      await join.withdraw();
      expect(native.calls.slice(-5)).toEqual([["reveal"], ["approved"], ["deliver"], ["closeJoin"], ["withdraw"]]);
    });

    it("takes no step but its withdrawal once it is closed", async () => {
      const { connection } = await opened();
      const join = await connection.join(INVITE);
      join.close();
      expectSame(await join.reveal().catch((e: unknown) => e), new JoinError("closed"));
    });

    it("gives nothing of what a step resolves with", async () => {
      const { connection } = await opened((native) => {
        native.stepResult = "a join token";
      });
      const join = await connection.join(INVITE);
      expect(await join.reveal()).toBeUndefined();
      expect(await join.deliver()).toBeUndefined();
    });

    it("turns the failures of the request into JoinErrors, and a failed call of the hub into a DeviceError", async () => {
      for (const [failure, expected] of JOIN_FAILURES) {
        const { connection } = await opened((native) => {
          native.failJoin = failure;
        });
        expectSame(await connection.join(INVITE).catch((e: unknown) => e), expected, JSON.stringify(failure));
      }
    });

    it("turns the failures of every step the same way", async () => {
      for (const step of ["reveal", "approved", "deliver", "withdraw"] as const satisfies readonly JoinStepName[]) {
        for (const [failure, expected] of JOIN_FAILURES) {
          const { connection } = await opened((native) => {
            native.failSteps[step] = failure;
          });
          const join = await connection.join(INVITE);
          expectSame(await join[step]().catch((e: unknown) => e), expected, `${step} ${JSON.stringify(failure)}`);
        }
      }
    });

    it("says nothing of the invite in a failure", async () => {
      const { connection } = await opened((native) => {
        native.failJoin = { code: "invalid_input", field: "invite" };
      });
      const failure = (await connection.join(INVITE).catch((e: unknown) => e)) as JoinError;
      expect(failure.message).toBe("joining a PC failed: invalid_input (invite)");
      expect(JSON.stringify(failure) + String(failure)).not.toContain(INVITE);
    });

    it("refuses a join whose id or hub phrase is not one", async () => {
      const broken: Array<(native: FakeNative) => void> = [
        (native) => void (native.joinId = 5),
        (native) => void (native.joinPhrase = PHRASE.slice(0, 5)),
        (native) => void (native.joinPhrase = [...PHRASE, "abstract"]),
        (native) => void (native.joinPhrase = ["<b>abandon</b>", ...PHRASE.slice(1)]),
        (native) => void (native.joinPhrase = ["Abandon", ...PHRASE.slice(1)]),
        (native) => void (native.joinPhrase = PHRASE.join(" ")),
      ];
      for (const setup of broken) {
        const { connection } = await opened(setup);
        expectSame(await connection.join(INVITE).catch((e: unknown) => e), new DeviceError("protocol"));
      }
    });
  });
});
