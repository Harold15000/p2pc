// SPDX-License-Identifier: Apache-2.0
//
// The native side of a device transport, for the transport contract (src/transport/contract.test.ts): one fake device
// connection that both of the web app's transports can run over. `wasmModuleOver` puts it behind the exports of
// crates/p2pc-device-wasm, which wasm.ts reads; `invokeOver` behind the desktop app's `device_*` commands
// (apps/desktop/src-tauri/src/bridge), which tauri.ts calls. Each gives the fake's values and failures in its own shapes:
// the binding's JSON text and flat header lists, the app's IPC objects, raw bytes and handles. So one suite can check
// that both transports turn them into the same values and the same errors.
//
// A failure is what the native side sends: `{code, …}` (crates/p2pc-device-wasm/src/convert.rs, and the app's
// bridge/wire.rs, which gives the same). The fake throws it as it is; each side then carries it its own way.

import type { Invoke, IpcOptions } from "../transport/tauri";
import type {
  WasmConnection,
  WasmExports,
  WasmJoin,
  WasmPort,
  WasmResponse,
  WasmUpload,
} from "../transport/wasm";

export const HUB = "ae58ff8833241ac82d6ff7611046ed67b5072d142c588d0063e942d9a75502b6";
export const RELAY = "https://relay.example.invalid/";
/** Six words of the check phrases' list. */
export const PHRASE = ["abandon", "ability", "able", "about", "above", "absent"];

export type JoinStepName = "reveal" | "approved" | "deliver" | "withdraw";

/** What the fake answers a request with. */
export interface Answer {
  status: number;
  headers: Array<[string, string]>;
  /** The body's pieces, in order. */
  pieces: Uint8Array[];
  /** The failure that ends the body after its pieces, if it fails. */
  failure?: unknown;
}

const encoder = new TextEncoder();

function concat(parts: readonly Uint8Array[]): Uint8Array {
  const all = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let at = 0;
  for (const part of parts) {
    all.set(part, at);
    at += part.length;
  }
  return all;
}

const NOT_FOUND: Answer = {
  status: 404,
  headers: [["content-type", "application/problem+json"]],
  pieces: [encoder.encode('{"status":404,"code":"not_found"}')],
};

/** An answer's body: its pieces, then its end or its failure, which stay. */
export class NativeBody {
  readonly status: number;
  readonly headers: Array<[string, string]>;
  #pieces: Uint8Array[];
  #failure: unknown;

  constructor(answer: Answer) {
    this.status = answer.status;
    this.headers = answer.headers.map(([name, value]) => [name, value]);
    this.#pieces = [...answer.pieces];
    this.#failure = answer.failure;
  }

  async chunk(): Promise<Uint8Array | null> {
    const piece = this.#pieces.shift();
    if (piece !== undefined) return piece;
    if (this.#failure !== undefined) throw this.#failure;
    return null;
  }

  async bytes(limit: number): Promise<Uint8Array> {
    const parts: Uint8Array[] = [];
    let length = 0;
    for (let piece = await this.chunk(); piece !== null; piece = await this.chunk()) {
      length += piece.length;
      if (length > limit) {
        this.#pieces = [];
        this.#failure = { code: "too_large" };
        throw this.#failure;
      }
      parts.push(piece);
    }
    return concat(parts);
  }
}

/** A service port: it sends its pieces, and keeps what it is sent. */
export class NativePort {
  /** What the service was sent, piece by piece as it came. */
  readonly received: Uint8Array[] = [];
  #sends: Uint8Array[];
  #shut = false;
  #closed = false;
  readonly #calls: unknown[][];

  constructor(sends: readonly Uint8Array[], calls: unknown[][]) {
    this.#sends = [...sends];
    this.#calls = calls;
  }

  async read(): Promise<Uint8Array | null> {
    if (this.#closed) return null;
    return this.#sends.shift() ?? null;
  }

  async write(bytes: Uint8Array): Promise<void> {
    if (this.#closed || this.#shut) throw { code: "closed" };
    this.received.push(bytes.slice());
  }

  async shutdown(): Promise<void> {
    this.#calls.push(["shutdown"]);
    this.#shut = true;
  }

  close(): void {
    this.#calls.push(["closePort"]);
    this.#closed = true;
  }

  /** Everything the service was sent, as one run of bytes. */
  get sent(): Uint8Array {
    return concat(this.received);
  }
}

/** An upload: it takes its body until it has its length, then the hub answers `201` with what it stored. */
export class NativeUpload {
  readonly received: Uint8Array[] = [];
  readonly answer: Promise<NativeBody>;
  #length: number;
  #taken = 0;
  #done = false;
  #settle!: { resolve(body: NativeBody): void; reject(failure: unknown): void };
  readonly #calls: unknown[][];

  constructor(length: number, refusal: unknown, calls: unknown[][]) {
    this.#length = length;
    this.#calls = calls;
    this.answer = new Promise<NativeBody>((resolve, reject) => {
      this.#settle = { resolve, reject };
    });
    // Nobody may ask for the answer of an upload that is given up.
    this.answer.catch(() => {});
    if (refusal !== undefined) this.#end(refusal);
    else if (length === 0) this.#stored();
  }

  #end(failure: unknown): void {
    this.#done = true;
    this.#settle.reject(failure);
  }

  #stored(): void {
    this.#done = true;
    this.#settle.resolve(
      new NativeBody({
        status: 201,
        headers: [["content-type", "application/json"]],
        pieces: [encoder.encode(`{"stored":${this.#taken}}`)],
      }),
    );
  }

  async write(piece: Uint8Array): Promise<boolean> {
    if (this.#done) return false;
    this.received.push(piece.slice());
    this.#taken += piece.length;
    if (this.#taken > this.#length) this.#end({ code: "request_body" });
    else if (this.#taken === this.#length) this.#stored();
    return true;
  }

  abort(): void {
    this.#calls.push(["abort"]);
    if (!this.#done) this.#end({ code: "request_body" });
  }
}

/** A join, from its request on. */
export class NativeJoin {
  readonly id: unknown;
  readonly phrase: unknown;
  #closed = false;
  readonly #native: FakeNative;

  constructor(native: FakeNative) {
    this.#native = native;
    this.id = native.joinId;
    this.phrase = native.joinPhrase;
  }

  async step(name: JoinStepName): Promise<unknown> {
    this.#native.calls.push([name]);
    // A closed join takes no step, but its withdrawal.
    if (this.#closed && name !== "withdraw") throw { code: "closed" };
    const failure = this.#native.failSteps[name];
    if (failure !== undefined) throw failure;
    return this.#native.stepResult;
  }

  close(): void {
    this.#native.calls.push(["closeJoin"]);
    this.#closed = true;
  }
}

/** One device connection, as the native side has it. Its fields set what it answers. */
export class FakeNative {
  /** What reached the native side, in order. */
  readonly calls: unknown[][] = [];
  /** `GET /v1/server`, as the API writes it. */
  server: Record<string, unknown> = {
    node_id: HUB,
    relays: [RELAY],
    version: "0.2.0",
    api_version: 2,
    hub_name: "Home",
  };
  hub: { node_id: string; relays: string[] } = { node_id: HUB, relays: [RELAY] };
  relay: string | null = RELAY;
  status = "disconnected";
  /** The status that `statusChanged` gives. */
  nextStatus = "not_paired";
  /** What `connect` throws, when set. */
  failConnect: unknown = undefined;
  /** The answer to a request, by `METHOD path`; anything else is `404 not_found`. */
  readonly answers = new Map<string, Answer>();
  /** What a service port sends. */
  portSends: Uint8Array[] = [Uint8Array.of(9), Uint8Array.of(8, 7)];
  /** What opening a port throws, when set. */
  failPort: unknown = undefined;
  readonly ports: NativePort[] = [];
  readonly uploads: NativeUpload[] = [];
  /** The hub's refusal of an upload, as its answer, when set. */
  refuseUpload: unknown = undefined;
  /** What a join request throws, when set. */
  failJoin: unknown = undefined;
  joinId: unknown = "jr_1";
  joinPhrase: unknown = [...PHRASE];
  /** What each step throws, when set. */
  readonly failSteps: Partial<Record<JoinStepName, unknown>> = {};
  /** What a step resolves with. */
  stepResult: unknown = undefined;
  #closed = false;

  #live(): void {
    if (this.#closed) throw { code: "closed" };
  }

  async connect(): Promise<Record<string, unknown>> {
    this.#live();
    if (this.failConnect !== undefined) throw this.failConnect;
    this.status = "connected";
    return this.server;
  }

  async request(
    method: string,
    path: string,
    headers: Array<[string, string]>,
    body: Uint8Array | null,
  ): Promise<NativeBody> {
    this.#live();
    this.calls.push(["request", method, path, headers, body]);
    return new NativeBody(this.answers.get(`${method} ${path}`) ?? NOT_FOUND);
  }

  async openPort(jobId: string, port: number, waitReady: boolean): Promise<NativePort> {
    this.#live();
    this.calls.push(["openPort", jobId, port, waitReady]);
    if (this.failPort !== undefined) throw this.failPort;
    const opened = new NativePort(this.portSends, this.calls);
    this.ports.push(opened);
    return opened;
  }

  async statusChanged(_current: string): Promise<string> {
    return this.nextStatus;
  }

  /** Starts an upload of `length` bytes, a decimal number. */
  upload(path: string, headers: Array<[string, string]>, length: string): NativeUpload {
    this.#live();
    this.calls.push(["upload", path, headers, length]);
    const started = new NativeUpload(Number(length), this.refuseUpload, this.calls);
    this.uploads.push(started);
    return started;
  }

  async join(invite: string): Promise<NativeJoin> {
    this.#live();
    this.calls.push(["join", invite]);
    if (this.failJoin !== undefined) throw this.failJoin;
    return new NativeJoin(this);
  }

  close(): void {
    this.#closed = true;
    this.status = "closed";
  }
}

// --- Behind the WebAssembly binding ---

/** A failure as the binding sends one: its JSON text. Anything else stays as it is. */
function asBinding(failure: unknown): unknown {
  return typeof failure === "object" && failure !== null ? JSON.stringify(failure) : failure;
}

async function binding<T>(call: () => Promise<T>): Promise<T> {
  try {
    return await call();
  } catch (failure) {
    throw asBinding(failure);
  }
}

function pairsOf(flat: readonly string[]): Array<[string, string]> {
  const pairs: Array<[string, string]> = [];
  for (let i = 0; i + 1 < flat.length; i += 2) pairs.push([flat[i] ?? "", flat[i + 1] ?? ""]);
  return pairs;
}

function wasmResponse(body: NativeBody): WasmResponse {
  return {
    status: () => body.status,
    headers: () => body.headers.flat(),
    chunk: () => binding(async () => (await body.chunk()) ?? undefined),
    bytes: (limit) => binding(() => body.bytes(limit)),
  };
}

function wasmPort(port: NativePort): WasmPort {
  return {
    read: () => binding(async () => (await port.read()) ?? undefined),
    write: (data) => binding(() => port.write(data)),
    shutdown: () => binding(() => port.shutdown()),
    close: () => port.close(),
  };
}

function wasmUpload(upload: NativeUpload): WasmUpload {
  const answer = binding(async () => wasmResponse(await upload.answer));
  answer.catch(() => {});
  return {
    write: (piece) => binding(() => upload.write(piece)),
    answer: () => answer,
    abort: () => upload.abort(),
  };
}

function wasmJoin(join: NativeJoin): WasmJoin {
  const step = (name: JoinStepName) => binding(() => join.step(name)) as Promise<void>;
  return {
    id: () => join.id as string,
    hubPhrase: () => join.phrase as string[],
    reveal: () => step("reveal"),
    approved: () => step("approved"),
    deliver: () => step("deliver"),
    withdraw: () => step("withdraw"),
    close: () => join.close(),
  };
}

/** The binding's exports over `native`. */
export function wasmModuleOver(native: FakeNative): WasmExports {
  const connection: WasmConnection = {
    connect: () => binding(async () => JSON.stringify(await native.connect())),
    request: (method, path, headers, body) =>
      binding(async () => wasmResponse(await native.request(method, path, pairsOf(headers), body ?? null))),
    openPort: (jobId, port, waitReady) => binding(async () => wasmPort(await native.openPort(jobId, port, waitReady))),
    hub: () => JSON.stringify(native.hub),
    relay: () => native.relay ?? undefined,
    status: () => native.status,
    statusChanged: (current) => binding(() => native.statusChanged(current)),
    close: () => native.close(),
    join: (invite) => binding(async () => wasmJoin(await native.join(invite))),
    upload: (path, headers, length) => {
      try {
        return wasmUpload(native.upload(path, pairsOf(headers), length));
      } catch (failure) {
        throw asBinding(failure);
      }
    },
  };
  return {
    default: async () => undefined,
    pair: async () => {
      throw JSON.stringify({ code: "protocol" });
    },
    Connection: { open: async () => connection },
  };
}

// --- Behind the desktop app's commands ---

/** One call of the window, as the IPC carries it. */
export interface IpcCall {
  command: string;
  args: unknown;
  headers: Record<string, string> | undefined;
}

export interface FakeIpc {
  invoke: Invoke;
  /** Every call the window made, in order. */
  readonly calls: IpcCall[];
}

/** Tauri's refusal of a call whose arguments do not fit the command: a text, not a failure of the app's. */
function refused(command: string): string {
  return `invalid args for command ${command}`;
}

function idOf(value: unknown, command: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) throw refused(command);
  return value;
}

/**
 * The app's `device_*` commands over `native`, as `invoke` reaches them. It keeps what the app's bridge keeps:
 * sessions, and the answers, ports, uploads and joins each holds under an id (apps/desktop/src-tauri/src/bridge).
 * Bytes come back raw: an ArrayBuffer, or with `numbers`, as the numbers of the IPC's fallback.
 */
export function invokeOver(native: FakeNative, options: { numbers?: boolean } = {}): FakeIpc {
  const calls: IpcCall[] = [];
  let lastId = 0;
  const sessions = new Set<number>();
  const held = new Map<number, { session: number; item: unknown }>();
  const raw = (bytes: Uint8Array): unknown =>
    options.numbers === true ? Array.from(bytes) : bytes.slice().buffer;

  function hold(session: number, item: unknown): number {
    lastId += 1;
    held.set(lastId, { session, item });
    return lastId;
  }

  function sessionOf(args: Record<string, unknown>, command: string): number {
    const session = idOf(args.session, command);
    if (!sessions.has(session)) throw { code: "closed" };
    return session;
  }

  function heldBy<T>(session: number, id: unknown, kind: new (...args: never[]) => T, command: string): T | null {
    const entry = held.get(idOf(id, command));
    return entry !== undefined && entry.session === session && entry.item instanceof kind ? (entry.item as T) : null;
  }

  function answerOf(session: number, body: NativeBody): Record<string, unknown> {
    return { response: hold(session, body), status: body.status, headers: body.headers };
  }

  function rawIds(headers: Record<string, string> | undefined, command: string): [number, number] {
    const session = Number(headers?.["p2pc-session"] ?? Number.NaN);
    const handle = Number(headers?.["p2pc-handle"] ?? Number.NaN);
    if (!/^\d+$/.test(headers?.["p2pc-session"] ?? "") || !/^\d+$/.test(headers?.["p2pc-handle"] ?? "")) {
      throw { code: "invalid_request" };
    }
    if (!sessions.has(session)) throw { code: "closed" };
    return [idOf(session, command), idOf(handle, command)];
  }

  const commands: Record<
    string,
    (args: Record<string, unknown>, raw: Uint8Array | null, headers: Record<string, string> | undefined) => unknown
  > = {
    device_open: () => {
      lastId += 1;
      sessions.add(lastId);
      return { session: lastId, status: native.status, hub: native.hub, relay: native.relay };
    },
    device_close: (args) => {
      sessions.delete(idOf(args.session, "device_close"));
      return null;
    },
    device_connect: async (args) => {
      sessionOf(args, "device_connect");
      const server = await native.connect();
      return { server, status: native.status, hub: native.hub, relay: native.relay };
    },
    device_status_changed: async (args) => {
      sessionOf(args, "device_status_changed");
      if (typeof args.current !== "string") throw refused("device_status_changed");
      return await native.statusChanged(args.current);
    },
    device_request: async (args) => {
      const session = sessionOf(args, "device_request");
      const call = args.call as { method: string; path: string; headers: Array<[string, string]>; body: unknown };
      const body = Array.isArray(call.body) ? Uint8Array.from(call.body as number[]) : null;
      return answerOf(session, await native.request(call.method, call.path, call.headers, body));
    },
    device_body_chunk: async (args) => {
      const session = sessionOf(args, "device_body_chunk");
      const body = heldBy(session, args.response, NativeBody, "device_body_chunk");
      if (body === null) throw { code: "closed" };
      return raw((await body.chunk()) ?? new Uint8Array());
    },
    device_body_bytes: async (args) => {
      const session = sessionOf(args, "device_body_bytes");
      const body = heldBy(session, args.response, NativeBody, "device_body_bytes");
      if (body === null) throw { code: "closed" };
      return raw(await body.bytes(idOf(args.limit, "device_body_bytes")));
    },
    device_port_open: async (args) => {
      const session = sessionOf(args, "device_port_open");
      const port = await native.openPort(args.job_id as string, args.port as number, args.wait_ready as boolean);
      return hold(session, port);
    },
    device_port_read: async (args) => {
      const session = sessionOf(args, "device_port_read");
      const port = heldBy(session, args.port, NativePort, "device_port_read");
      return raw((port === null ? null : await port.read()) ?? new Uint8Array());
    },
    device_port_write: async (_args, piece, headers) => {
      const [session, id] = rawIds(headers, "device_port_write");
      const port = heldBy(session, id, NativePort, "device_port_write");
      if (port === null || piece === null) throw { code: "closed" };
      await port.write(piece);
      return null;
    },
    device_port_shutdown: async (args) => {
      const session = sessionOf(args, "device_port_shutdown");
      await heldBy(session, args.port, NativePort, "device_port_shutdown")?.shutdown();
      return null;
    },
    device_port_close: (args) => {
      const session = sessionOf(args, "device_port_close");
      const id = idOf(args.port, "device_port_close");
      heldBy(session, id, NativePort, "device_port_close")?.close();
      held.delete(id);
      return null;
    },
    device_upload_start: async (args) => {
      const session = sessionOf(args, "device_upload_start");
      const start = args.start as { path: string; headers: Array<[string, string]>; length: string };
      // As the app does: connected first.
      await native.connect();
      return hold(session, native.upload(start.path, start.headers, start.length));
    },
    device_upload_write: async (_args, piece, headers) => {
      const [session, id] = rawIds(headers, "device_upload_write");
      const upload = heldBy(session, id, NativeUpload, "device_upload_write");
      if (upload === null || piece === null) return false;
      return await upload.write(piece);
    },
    device_upload_answer: async (args) => {
      const session = sessionOf(args, "device_upload_answer");
      const id = idOf(args.upload, "device_upload_answer");
      const upload = heldBy(session, id, NativeUpload, "device_upload_answer");
      if (upload === null) throw { code: "closed" };
      try {
        return answerOf(session, await upload.answer);
      } finally {
        held.delete(id);
      }
    },
    device_upload_abort: (args) => {
      const session = sessionOf(args, "device_upload_abort");
      const id = idOf(args.upload, "device_upload_abort");
      heldBy(session, id, NativeUpload, "device_upload_abort")?.abort();
      held.delete(id);
      return null;
    },
    device_join: async (args) => {
      const session = sessionOf(args, "device_join");
      if (typeof args.invite !== "string") throw refused("device_join");
      const join = await native.join(args.invite);
      return { join: hold(session, join), id: join.id, hub_phrase: join.phrase };
    },
    device_join_step: async (args) => {
      const session = sessionOf(args, "device_join_step");
      const join = heldBy(session, args.join, NativeJoin, "device_join_step");
      if (join === null) throw { code: "closed" };
      return (await join.step(args.step as JoinStepName)) ?? null;
    },
    device_join_close: (args) => {
      const session = sessionOf(args, "device_join_close");
      heldBy(session, args.join, NativeJoin, "device_join_close")?.close();
      return null;
    },
  };

  const invoke: Invoke = async (command: string, args?: unknown, ipc?: IpcOptions) => {
    calls.push({ command, args, headers: ipc?.headers });
    const run = commands[command];
    if (run === undefined) throw `command ${command} not found`;
    const piece = args instanceof Uint8Array ? args : null;
    const fields = piece === null && typeof args === "object" && args !== null ? (args as Record<string, unknown>) : {};
    return await run(fields, piece, ipc?.headers);
  };
  return { invoke, calls };
}
