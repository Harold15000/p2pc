// SPDX-License-Identifier: Apache-2.0
//
// The desktop app's DeviceTransport (H2 §9.1, D3): the app's own device connection to its hub, through its `device_*`
// commands (apps/desktop/src-tauri/src/bridge). The device key and the hub's address stay in Rust: the window holds a
// session, and the answers, service ports, uploads and joins of that session, each by a number the app gives it.
//
// Bytes cross raw, as Tauri's IPC body: a read's are the answer (empty at the end), a write's piece is the body, with
// its session and its port or upload in the IPC headers. The rest crosses as JSON. A failure is the app's
// `{code, …}` (bridge/wire.rs, the same as the WebAssembly binding's), turned into the same DeviceErrors and JoinErrors
// as wasm.ts gives: src/transport/contract.test.ts runs one suite against both transports.

import {
  Malformed,
  deviceErrorFrom,
  headerPairs,
  hubOf,
  integer,
  joinErrorFrom,
  nullableString,
  phraseOf,
  record,
  serverInfoOf,
  statusOf,
  string,
} from "./decode";
import {
  type AssistedJoin,
  type BodyUpload,
  type ConnectionStatus,
  type DeviceConnection,
  DeviceError,
  type DeviceTransport,
  type HttpRequest,
  type HttpResponse,
  type HubAddress,
  JoinError,
  type PairRequest,
  type Paired,
  type PortStream,
  type ServerInfo,
  type UploadRequest,
} from "./types";

/** Tauri's options of one call: the IPC headers. */
export interface IpcOptions {
  headers?: Record<string, string>;
}

/** `window.__TAURI__.core.invoke`. */
export type Invoke = (command: string, args?: unknown, options?: IpcOptions) => Promise<unknown>;

/** The app's commands that this transport calls: the `device_*` entries of src-tauri/src/commands.rs. */
export const DEVICE_COMMANDS = {
  open: "device_open",
  close: "device_close",
  connect: "device_connect",
  statusChanged: "device_status_changed",
  request: "device_request",
  bodyChunk: "device_body_chunk",
  bodyBytes: "device_body_bytes",
  portOpen: "device_port_open",
  portRead: "device_port_read",
  portWrite: "device_port_write",
  portShutdown: "device_port_shutdown",
  portClose: "device_port_close",
  uploadStart: "device_upload_start",
  uploadWrite: "device_upload_write",
  uploadAnswer: "device_upload_answer",
  uploadAbort: "device_upload_abort",
  join: "device_join",
  joinStep: "device_join_step",
  joinClose: "device_join_close",
} as const;

/** The most bytes one write call carries (the app's `wire::MAX_PIECE`): a longer write goes in pieces. */
export const MAX_PIECE = 1 << 20;

/** The largest body of a request (the app's `wire::MAX_REQUEST_BODY`): a larger one is an upload. */
export const MAX_REQUEST_BODY = 1 << 20;

/** The IPC headers of a write: its session and its port or upload (the app's `wire::SESSION_HEADER`, `HANDLE_HEADER`). */
const SESSION_HEADER = "p2pc-session";
const HANDLE_HEADER = "p2pc-handle";

/** The app's failure, or `null` when `reason` is not one: Tauri's own refusal of a call is a text. */
function failureOf(reason: unknown): Record<string, unknown> | null {
  if (typeof reason !== "object" || reason === null || Array.isArray(reason)) return null;
  const failure = reason as Record<string, unknown>;
  return typeof failure.code === "string" ? failure : null;
}

/** Runs `call`, turning whatever it throws into a DeviceError. */
async function device<T>(call: () => Promise<T>): Promise<T> {
  try {
    return await call();
  } catch (error) {
    if (error instanceof DeviceError) throw error;
    if (error instanceof Malformed) throw new DeviceError("protocol");
    throw deviceErrorFrom(failureOf(error));
  }
}

/** Runs a step of a join, turning whatever it throws into a JoinError or a DeviceError. */
async function joining<T>(call: () => Promise<T>): Promise<T> {
  try {
    return await call();
  } catch (error) {
    if (error instanceof JoinError || error instanceof DeviceError) throw error;
    if (error instanceof Malformed) throw new DeviceError("protocol");
    throw joinErrorFrom(failureOf(error));
  }
}

/** Bytes as the IPC gives them: an ArrayBuffer over its custom protocol, numbers over its `postMessage` fallback. */
function bytesOf(value: unknown): Uint8Array {
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  if (value instanceof Uint8Array) return value;
  if (Array.isArray(value) && value.every((b) => Number.isInteger(b) && b >= 0 && b <= 255)) {
    return Uint8Array.from(value as number[]);
  }
  throw new Malformed();
}

/** `bytes` in the pieces that one call carries; one empty piece for no bytes, so that a write is always a call. */
function* piecesOf(bytes: Uint8Array): Generator<Uint8Array> {
  let at = 0;
  do {
    yield bytes.subarray(at, at + MAX_PIECE);
    at += MAX_PIECE;
  } while (at < bytes.length);
}

/** One session of the app's connection: every call names it, and none is made once it is closed. */
class Session {
  readonly #invoke: Invoke;
  readonly #id: number;
  #closed = false;

  constructor(invoke: Invoke, id: number) {
    this.#invoke = invoke;
    this.#id = id;
  }

  get closed(): boolean {
    return this.#closed;
  }

  call(command: string, args: Record<string, unknown> = {}): Promise<unknown> {
    if (this.#closed) return Promise.reject(new DeviceError("closed"));
    return this.#invoke(command, { ...args, session: this.#id });
  }

  /** A call whose body is `piece`, raw, for what the session holds as `handle`. */
  write(command: string, handle: number, piece: Uint8Array): Promise<unknown> {
    if (this.#closed) return Promise.reject(new DeviceError("closed"));
    return this.#invoke(command, piece, {
      headers: { [SESSION_HEADER]: String(this.#id), [HANDLE_HEADER]: String(handle) },
    });
  }

  /** A call whose answer nobody waits for: something the session lets go of. */
  release(command: string, args: Record<string, unknown>): void {
    this.call(command, args).catch(() => {});
  }

  /** Lets the session go: the app drops what it held, and ends what waits. */
  async close(): Promise<void> {
    if (this.#closed) return;
    this.#closed = true;
    await this.#invoke(DEVICE_COMMANDS.close, { session: this.#id }).catch(() => {});
  }
}

class TauriHttpResponse implements HttpResponse {
  readonly status: number;
  readonly headers: ReadonlyArray<readonly [string, string]>;
  readonly #session: Session;
  readonly #id: number;

  /** `answer`: the app's `{response, status, headers}`. */
  constructor(session: Session, answer: unknown) {
    const a = record(answer);
    this.#session = session;
    this.#id = integer(a.response);
    this.status = integer(a.status);
    this.headers = headerPairs(a.headers);
  }

  chunk(): Promise<Uint8Array | null> {
    return device(async () => {
      const piece = bytesOf(await this.#session.call(DEVICE_COMMANDS.bodyChunk, { response: this.#id }));
      return piece.length === 0 ? null : piece;
    });
  }

  bytes(limit: number): Promise<Uint8Array> {
    return device(async () => {
      if (!Number.isSafeInteger(limit) || limit < 0) throw new DeviceError("invalid_request");
      return bytesOf(await this.#session.call(DEVICE_COMMANDS.bodyBytes, { response: this.#id, limit }));
    });
  }
}

class TauriBodyUpload implements BodyUpload {
  readonly #session: Session;
  readonly #id: number;
  readonly #answer: Promise<HttpResponse>;
  #given = false;

  constructor(session: Session, id: number) {
    this.#session = session;
    this.#id = id;
    // Asked for at once: the hub may answer before the body is out (§7.5), and the app gives the answer once.
    this.#answer = device(
      async () => new TauriHttpResponse(session, await session.call(DEVICE_COMMANDS.uploadAnswer, { upload: id })),
    );
    // Whoever gives an upload up may never ask for its answer: its failure is then nobody's to handle.
    this.#answer.catch(() => {});
  }

  write(bytes: Uint8Array): Promise<boolean> {
    return device(async () => {
      if (this.#given) return false;
      for (const piece of piecesOf(bytes)) {
        const taken = await this.#session.write(DEVICE_COMMANDS.uploadWrite, this.#id, piece);
        if (typeof taken !== "boolean") throw new Malformed();
        if (!taken) return false;
      }
      return true;
    });
  }

  response(): Promise<HttpResponse> {
    return this.#answer;
  }

  abort(): void {
    if (this.#given) return;
    this.#given = true;
    this.#session.release(DEVICE_COMMANDS.uploadAbort, { upload: this.#id });
  }
}

class TauriPortStream implements PortStream {
  readonly #session: Session;
  readonly #id: number;
  #closed = false;

  constructor(session: Session, id: number) {
    this.#session = session;
    this.#id = id;
  }

  read(): Promise<Uint8Array | null> {
    return device(async () => {
      if (this.#closed) return null;
      const piece = bytesOf(await this.#session.call(DEVICE_COMMANDS.portRead, { port: this.#id }));
      return piece.length === 0 ? null : piece;
    });
  }

  write(bytes: Uint8Array): Promise<void> {
    return device(async () => {
      if (this.#closed) throw new DeviceError("closed");
      for (const piece of piecesOf(bytes)) {
        await this.#session.write(DEVICE_COMMANDS.portWrite, this.#id, piece);
      }
    });
  }

  shutdown(): Promise<void> {
    return device(async () => {
      if (this.#closed) return;
      await this.#session.call(DEVICE_COMMANDS.portShutdown, { port: this.#id });
    });
  }

  close(): void {
    if (this.#closed) return;
    this.#closed = true;
    this.#session.release(DEVICE_COMMANDS.portClose, { port: this.#id });
  }
}

class TauriAssistedJoin implements AssistedJoin {
  readonly id: string;
  readonly hubPhrase: readonly string[];
  readonly #session: Session;
  readonly #handle: number;
  #closed = false;

  constructor(session: Session, handle: number, id: string, hubPhrase: readonly string[]) {
    this.#session = session;
    this.#handle = handle;
    this.id = id;
    this.hubPhrase = hubPhrase;
  }

  /** Runs one step. Whatever the app answers stays here: a step gives nothing. */
  #step(step: "reveal" | "approved" | "deliver" | "withdraw"): Promise<void> {
    return joining(async () => {
      // A closed join takes no step but its withdrawal (types.ts), whatever reaches the app first.
      if (this.#closed && step !== "withdraw") throw new JoinError("closed");
      await this.#session.call(DEVICE_COMMANDS.joinStep, { join: this.#handle, step });
    });
  }

  reveal(): Promise<void> {
    return this.#step("reveal");
  }

  approved(): Promise<void> {
    return this.#step("approved");
  }

  deliver(): Promise<void> {
    return this.#step("deliver");
  }

  withdraw(): Promise<void> {
    return this.#step("withdraw");
  }

  close(): void {
    if (this.#closed) return;
    this.#closed = true;
    this.#session.release(DEVICE_COMMANDS.joinClose, { join: this.#handle });
  }
}

class TauriDeviceConnection implements DeviceConnection {
  readonly #session: Session;
  #status: ConnectionStatus = "disconnected";
  #hub: HubAddress = { nodeId: "", relays: [] };
  #relay: string | null = null;

  /** `opened`: the app's `{session, status, hub, relay}`. */
  constructor(session: Session, opened: Record<string, unknown>) {
    this.#session = session;
    this.#see(opened);
  }

  /** The connection as the app last reported it. */
  #see(view: Record<string, unknown>): void {
    const hub = hubOf(view.hub);
    const relay = nullableString(view.relay);
    this.#hub = hub;
    this.#relay = relay;
    if (!this.#session.closed) this.#status = statusOf(view.status);
  }

  connect(): Promise<ServerInfo> {
    return device(async () => {
      const answer = record(await this.#session.call(DEVICE_COMMANDS.connect));
      this.#see(answer);
      return serverInfoOf(answer.server);
    });
  }

  request(request: HttpRequest): Promise<HttpResponse> {
    return device(async () => {
      const body = request.body;
      // A body that one call cannot carry is an upload's.
      if (body !== undefined && body.length > MAX_REQUEST_BODY) throw new DeviceError("invalid_request");
      const call = {
        method: request.method,
        path: request.path,
        headers: request.headers ?? [],
        body: body === undefined ? null : Array.from(body),
      };
      return new TauriHttpResponse(this.#session, await this.#session.call(DEVICE_COMMANDS.request, { call }));
    });
  }

  openPort(jobId: string, port: number, waitReady: boolean): Promise<PortStream> {
    return device(async () => {
      if (!Number.isInteger(port) || port < 0 || port > 0xffff) throw new DeviceError("invalid_request");
      const id = integer(
        await this.#session.call(DEVICE_COMMANDS.portOpen, { job_id: jobId, port, wait_ready: waitReady }),
      );
      return new TauriPortStream(this.#session, id);
    });
  }

  /** The hub as the app dialled it at the last `open` or `connect`. */
  hub(): HubAddress {
    return { nodeId: this.#hub.nodeId, relays: [...this.#hub.relays] };
  }

  relay(): string | null {
    return this.#relay;
  }

  /** The status as the app last reported it: at `open`, `connect`, and every `statusChanged`. */
  status(): ConnectionStatus {
    return this.#status;
  }

  async statusChanged(current: ConnectionStatus): Promise<ConnectionStatus> {
    let status: ConnectionStatus;
    try {
      status = await device(async () =>
        statusOf(await this.#session.call(DEVICE_COMMANDS.statusChanged, { current })),
      );
    } catch (error) {
      // A session that is no longer held is a closed connection, which is final.
      if (!(error instanceof DeviceError) || error.code !== "closed") throw error;
      status = "closed";
    }
    if (!this.#session.closed) this.#status = status;
    return status;
  }

  async close(): Promise<void> {
    this.#status = "closed";
    await this.#session.close();
  }

  join(invite: string): Promise<AssistedJoin> {
    return joining(async () => {
      const joined = record(await this.#session.call(DEVICE_COMMANDS.join, { invite }));
      const handle = integer(joined.join);
      try {
        return new TauriAssistedJoin(this.#session, handle, string(joined.id), phraseOf(joined.hub_phrase));
      } catch (error) {
        // An answer that is not one: the join the app holds for it is let go.
        this.#session.release(DEVICE_COMMANDS.joinClose, { join: handle });
        throw error;
      }
    });
  }

  upload(request: UploadRequest): Promise<BodyUpload> {
    return device(async () => {
      if (!Number.isSafeInteger(request.length) || request.length < 0) throw new DeviceError("invalid_request");
      // The app connects first: a hub out of reach fails this call, not the answer of an upload that never started.
      const start = { path: request.path, headers: request.headers ?? [], length: String(request.length) };
      const id = integer(await this.#session.call(DEVICE_COMMANDS.uploadStart, { start }));
      return new TauriBodyUpload(this.#session, id);
    });
  }
}

export class TauriTransport implements DeviceTransport {
  readonly #invoke: Invoke;

  constructor(invoke: Invoke) {
    this.#invoke = invoke;
  }

  /** The desktop app is paired by first run (§8.2): it never pairs as a phone (D3). */
  async pair(_request: PairRequest): Promise<Paired> {
    throw new Error("the desktop app does not pair as a phone");
  }

  /**
   * The app's own device connection. `deviceKey` and `hub` are not used, and never cross into the app: its key and
   * its hub are the ones first run stored (§8.2), which it reads itself.
   */
  open(_deviceKey: Uint8Array, _hub: HubAddress): Promise<DeviceConnection> {
    return device(async () => {
      const opened = record(await this.#invoke(DEVICE_COMMANDS.open));
      const session = new Session(this.#invoke, integer(opened.session));
      try {
        return new TauriDeviceConnection(session, opened);
      } catch (error) {
        await session.close();
        throw error;
      }
    });
  }
}
