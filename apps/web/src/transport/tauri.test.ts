// SPDX-License-Identifier: Apache-2.0
//
// What only the desktop app's transport does: what crosses the IPC (sessions and handles, raw pieces of at most
// 1 MiB, never the key or the hub), the two ways the IPC gives bytes, what it refuses before any call, and that its
// command names are the app's. contract.test.ts checks the values and errors it shares with the browser's transport.

import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import { type FakeIpc, FakeNative, HUB, RELAY, invokeOver } from "../testing/fake-native";
import { DEVICE_COMMANDS, type Invoke, MAX_PIECE, MAX_REQUEST_BODY, TauriTransport } from "./tauri";
import { type DeviceConnection, DeviceError, JoinError, PairError } from "./types";

const KEY = Uint8Array.from({ length: 32 }, (_, i) => 200 + (i % 50));
const INVITE = "p2pc_inv_made_up"; // gitleaks:allow

async function opened(
  options: { numbers?: boolean; setup?: (native: FakeNative) => void; wrap?: (invoke: Invoke) => Invoke } = {},
): Promise<{ native: FakeNative; ipc: FakeIpc; connection: DeviceConnection }> {
  const native = new FakeNative();
  options.setup?.(native);
  const ipc = invokeOver(native, { numbers: options.numbers ?? false });
  const invoke = options.wrap?.(ipc.invoke) ?? ipc.invoke;
  const connection = await new TauriTransport(invoke).open(KEY, { nodeId: HUB, relays: [RELAY] });
  return { native, ipc, connection };
}

/** `invoke`, except that `command` answers `answer`. */
function answering(command: string, answer: unknown): (invoke: Invoke) => Invoke {
  return (invoke) => async (name, args, options) => (name === command ? answer : invoke(name, args, options));
}

function commandsOf(ipc: FakeIpc): string[] {
  return ipc.calls.map((call) => call.command);
}

describe("the desktop app's transport", () => {
  it("never hands the device key or the hub to the app: the app uses its own", async () => {
    const { ipc, connection } = await opened();
    await connection.connect();
    expect(ipc.calls[0]).toEqual({ command: "device_open", args: undefined, headers: undefined });
    const sent = JSON.stringify(ipc.calls, (_key, value: unknown) =>
      value instanceof Uint8Array ? Array.from(value) : value,
    );
    expect(sent).not.toContain(HUB);
    expect(sent).not.toContain(JSON.stringify(Array.from(KEY.subarray(0, 4))).slice(1, -1));
  });

  it("names its session in every call, and what the session holds by the app's number", async () => {
    const { ipc, connection } = await opened();
    const response = await connection.request({ method: "GET", path: "/v1/jobs" });
    await response.chunk();
    const port = await connection.openPort("job_1", 8080, false);
    await port.read();
    port.close();
    for (const call of ipc.calls.slice(1)) {
      expect(call.args, call.command).toMatchObject({ session: 1 });
    }
    expect(ipc.calls.map((call) => [call.command, call.args])).toEqual([
      ["device_open", undefined],
      ["device_request", { session: 1, call: { method: "GET", path: "/v1/jobs", headers: [], body: null } }],
      ["device_body_chunk", { session: 1, response: 2 }],
      ["device_port_open", { session: 1, job_id: "job_1", port: 8080, wait_ready: false }],
      ["device_port_read", { session: 1, port: 3 }],
      ["device_port_close", { session: 1, port: 3 }],
    ]);
  });

  it("sends a request's body as numbers, which the IPC's JSON carries", async () => {
    const { ipc, connection } = await opened();
    await connection.request({ method: "PUT", path: "/v1/x", headers: [["a", "b"]], body: Uint8Array.of(0, 255) });
    expect(ipc.calls.at(-1)?.args).toEqual({
      session: 1,
      call: { method: "PUT", path: "/v1/x", headers: [["a", "b"]], body: [0, 255] },
    });
  });

  it("refuses a request body that one call cannot carry, before any call: it is an upload's", async () => {
    const { ipc, connection } = await opened();
    const failure = await connection
      .request({ method: "POST", path: "/v1/x", body: new Uint8Array(MAX_REQUEST_BODY + 1) })
      .catch((e: unknown) => e);
    expect(failure).toEqual(new DeviceError("invalid_request"));
    expect(commandsOf(ipc)).toEqual(["device_open"]);
  });

  it("writes raw pieces of at most 1 MiB, each with its session and its port in the IPC headers", async () => {
    const { native, ipc, connection } = await opened();
    const port = await connection.openPort("job_1", 8080, false);
    const big = Uint8Array.from({ length: 2 * MAX_PIECE + 7 }, (_, i) => i % 253);
    await port.write(big);
    const writes = ipc.calls.filter((call) => call.command === "device_port_write");
    expect(writes.map((call) => (call.args as Uint8Array).length)).toEqual([MAX_PIECE, MAX_PIECE, 7]);
    for (const write of writes) {
      expect(write.args).toBeInstanceOf(Uint8Array);
      expect(write.headers).toEqual({ "p2pc-session": "1", "p2pc-handle": "2" });
    }
    expect(Buffer.from(native.ports[0]?.sent ?? []).equals(Buffer.from(big))).toBe(true);
  });

  it("makes an empty write one call, so that a write to a closed port fails as any other", async () => {
    const { ipc, connection } = await opened();
    const port = await connection.openPort("job_1", 8080, false);
    await port.write(new Uint8Array());
    expect(ipc.calls.at(-1)).toMatchObject({ command: "device_port_write", args: new Uint8Array() });
    await port.shutdown();
    expect(await port.write(new Uint8Array()).catch((e: unknown) => e)).toEqual(new DeviceError("closed"));
  });

  it("writes an upload's body in the same pieces, and stops at the first the app does not take", async () => {
    const { native, ipc, connection } = await opened();
    const upload = await connection.upload({ path: "/v1/blobs", length: MAX_PIECE });
    expect(ipc.calls.find((call) => call.command === "device_upload_start")?.args).toEqual({
      session: 1,
      start: { path: "/v1/blobs", headers: [], length: String(MAX_PIECE) },
    });
    // Three pieces offered: the body is whole after the first, the app takes no second, and the third is not sent.
    expect(await upload.write(new Uint8Array(3 * MAX_PIECE))).toBe(false);
    const writes = ipc.calls.filter((call) => call.command === "device_upload_write");
    expect(writes.map((call) => (call.args as Uint8Array).length)).toEqual([MAX_PIECE, MAX_PIECE]);
    expect(writes[0]?.headers).toEqual({ "p2pc-session": "1", "p2pc-handle": "2" });
    expect(native.uploads[0]?.received.map((piece) => piece.length)).toEqual([MAX_PIECE]);
  });

  it("reads the bytes of both ways the IPC gives them: an ArrayBuffer, or numbers", async () => {
    for (const numbers of [false, true]) {
      const { native, connection } = await opened({ numbers });
      native.answers.set("GET /v1/x", { status: 200, headers: [], pieces: [Uint8Array.of(1, 255)] });
      const response = await connection.request({ method: "GET", path: "/v1/x" });
      expect(await response.chunk(), String(numbers)).toEqual(Uint8Array.of(1, 255));
      expect(await response.chunk(), String(numbers)).toBeNull();
      const port = await connection.openPort("job_1", 8080, false);
      expect(await port.read(), String(numbers)).toEqual(Uint8Array.of(9));
    }
  });

  it("refuses bytes that are not bytes", async () => {
    for (const answer of ["text", [1, 256], [-1], [1.5], { 0: 1 }, null]) {
      const { connection } = await opened({ wrap: answering("device_body_chunk", answer) });
      const response = await connection.request({ method: "GET", path: "/v1/x" });
      expect(await response.chunk().catch((e: unknown) => e), JSON.stringify(answer)).toEqual(
        new DeviceError("protocol"),
      );
    }
  });

  it("refuses a port or a limit that the app cannot take, before any call", async () => {
    const { ipc, connection } = await opened();
    for (const port of [-1, 65536, 1.5, Number.NaN]) {
      expect(await connection.openPort("job_1", port, false).catch((e: unknown) => e), String(port)).toEqual(
        new DeviceError("invalid_request"),
      );
    }
    const response = await connection.request({ method: "GET", path: "/v1/x" });
    for (const limit of [-1, 1.5, Number.POSITIVE_INFINITY]) {
      expect(await response.bytes(limit).catch((e: unknown) => e), String(limit)).toEqual(
        new DeviceError("invalid_request"),
      );
    }
    expect(commandsOf(ipc)).toEqual(["device_open", "device_request"]);
  });

  it("reads Tauri's own refusal of a call, a text, as other", async () => {
    const { connection } = await opened({
      wrap: (invoke) => async (name, args, options) => {
        if (name === "device_connect") throw "invalid args `session` for command `device_connect`";
        return invoke(name, args, options);
      },
    });
    expect(await connection.connect().catch((e: unknown) => e)).toEqual(new DeviceError("other"));
  });

  it("makes no call once it is closed", async () => {
    const { ipc, connection } = await opened();
    const port = await connection.openPort("job_1", 8080, false);
    await connection.close();
    expect(ipc.calls.at(-1)).toEqual({ command: "device_close", args: { session: 1 }, headers: undefined });
    const before = ipc.calls.length;
    expect(await connection.connect().catch((e: unknown) => e)).toEqual(new DeviceError("closed"));
    expect(await port.write(Uint8Array.of(1)).catch((e: unknown) => e)).toEqual(new DeviceError("closed"));
    expect(await connection.statusChanged("connected")).toBe("closed");
    expect(connection.status()).toBe("closed");
    port.close();
    expect(ipc.calls.length).toBe(before);
  });

  it("follows the status the app reports, and a session the app let go of is closed", async () => {
    const { native, ipc, connection } = await opened();
    native.nextStatus = "connected";
    expect(await connection.statusChanged("disconnected")).toBe("connected");
    expect(connection.status()).toBe("connected");
    // The app let go of the session (a newer window took its place): the connection is closed for good.
    await ipc.invoke("device_close", { session: 1 });
    expect(await connection.statusChanged("connected")).toBe("closed");
    expect(connection.status()).toBe("closed");
  });

  it("lets go of what it holds: a closed port, a given-up upload, a closed join", async () => {
    const { ipc, connection } = await opened();
    const port = await connection.openPort("job_1", 8080, false);
    port.close();
    port.close();
    expect(await port.read()).toBeNull();
    expect(await port.write(Uint8Array.of(1)).catch((e: unknown) => e)).toEqual(new DeviceError("closed"));
    const upload = await connection.upload({ path: "/v1/blobs", length: 3 });
    upload.abort();
    upload.abort();
    expect(await upload.write(Uint8Array.of(1))).toBe(false);
    const join = await connection.join(INVITE);
    join.close();
    join.close();
    expect(await join.reveal().catch((e: unknown) => e)).toEqual(new JoinError("closed"));
    await join.withdraw();
    expect(commandsOf(ipc).filter((command) => !command.startsWith("device_open"))).toEqual([
      "device_port_open",
      "device_port_close",
      "device_upload_start",
      "device_upload_answer",
      "device_upload_abort",
      "device_join",
      "device_join_close",
      "device_join_step",
    ]);
    // The port is 2, the upload 3 (its answer, a failure, holds nothing), the join 4.
    expect(ipc.calls.at(-1)?.args).toEqual({ session: 1, join: 4, step: "withdraw" });
  });

  it("lets go of a join whose answer is not one", async () => {
    const { ipc, connection } = await opened({ setup: (native) => void (native.joinPhrase = ["only"]) });
    expect(await connection.join(INVITE).catch((e: unknown) => e)).toEqual(new DeviceError("protocol"));
    expect(ipc.calls.at(-1)).toEqual({ command: "device_join_close", args: { session: 1, join: 2 }, headers: undefined });
  });

  it("lets go of a session whose answer is not one", async () => {
    const native = new FakeNative();
    native.hub = { node_id: HUB } as unknown as FakeNative["hub"];
    const ipc = invokeOver(native);
    const failure = await new TauriTransport(ipc.invoke).open(KEY, { nodeId: HUB, relays: [] }).catch((e: unknown) => e);
    expect(failure).toEqual(new DeviceError("protocol"));
    expect(commandsOf(ipc)).toEqual(["device_open", "device_close"]);
  });

  it("does not pair: the desktop app is paired by first run", async () => {
    const transport = new TauriTransport(invokeOver(new FakeNative()).invoke);
    const failure = await transport
      .pair({ deviceKey: KEY, ticket: "p2pc_pair_made_up", label: "PC", platform: "Windows" }) // gitleaks:allow
      .catch((e: unknown) => e);
    expect(failure).toBeInstanceOf(Error);
    expect(failure).not.toBeInstanceOf(PairError);
    expect(failure).not.toBeInstanceOf(DeviceError);
  });

  it("calls only the app's own commands, by their names in the app's list", () => {
    const list = readFileSync(new URL("../../../desktop/src-tauri/src/commands.rs", import.meta.url), "utf8");
    const app = [...list.matchAll(/^\s*"(device_[a-z_]+)",$/gm)].map((match) => match[1]);
    expect(Object.values(DEVICE_COMMANDS)).toEqual(app);
  });
});
