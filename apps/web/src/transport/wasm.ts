// SPDX-License-Identifier: Apache-2.0
//
// The browser's DeviceTransport: p2pc-device compiled to WebAssembly (crates/p2pc-device-wasm). The binding passes
// bytes as Uint8Array, and everything else as JSON text: the hub's answers in snake case, and failures as
// `{"code": "...", "field"?, "status"?, "api_code"?}`, or for a phone-assisted join as
// `{"code": "...", "field"?, "state"?, "reason"?, "hub"?: <a failure>}`. This module turns both into the transport's
// types, and checks every value it reads, since a module from another build could answer anything.

import {
  type AssistedJoin,
  type BodyUpload,
  type ConnectionStatus,
  type DeviceConnection,
  DeviceError,
  type DeviceFailure,
  type DeviceTransport,
  type HttpRequest,
  type HttpResponse,
  type HubAddress,
  type InviteRefusal,
  JoinError,
  type JoinFailure,
  type JoinRequestState,
  PairError,
  type PairFailure,
  type PairRequest,
  type Paired,
  type PortStream,
  type ServerInfo,
  type UploadRequest,
} from "./types";

/** The exports of crates/p2pc-device-wasm, as wasm-bindgen makes them (`--target web`). */
export interface WasmExports {
  /** Fetches and starts the WebAssembly module (wasm-bindgen's default export). */
  default: (input?: unknown) => Promise<unknown>;
  /** Pairs; resolves with the hub's `Paired` as JSON. */
  pair(deviceKey: Uint8Array, ticket: string, label: string, platform: string): Promise<string>;
  Connection: { open(deviceKey: Uint8Array, nodeId: string, relays: string[]): Promise<WasmConnection> };
}

export interface WasmConnection {
  /** `GET /v1/server` of the live connection, as JSON. */
  connect(): Promise<string>;
  /** `headers`: names and values in turn. */
  request(method: string, path: string, headers: string[], body: Uint8Array | undefined): Promise<WasmResponse>;
  openPort(jobId: string, port: number, waitReady: boolean): Promise<WasmPort>;
  /** The hub as dialled now, as JSON. */
  hub(): string;
  relay(): string | undefined;
  status(): string;
  statusChanged(current: string): Promise<string>;
  close(): void;
  /** Starts a phone-assisted join with the invite `p2pc_inv_…` (§5.4 step 3). */
  join(invite: string): Promise<WasmJoin>;
  /**
   * Starts an upload (§7.5): a `POST` whose body of `length` bytes, a decimal number, is then written in pieces.
   * `headers`: names and values in turn. It throws for a request that cannot be made.
   */
  upload(path: string, headers: string[], length: string): WasmUpload;
}

/** The binding's `Upload`: its request is on its way, and takes its body piece by piece. */
export interface WasmUpload {
  /** `true` once there is room for another piece; `false` when the request takes no more of the body. */
  write(piece: Uint8Array): Promise<boolean>;
  /** The hub's answer: the same promise at every call. */
  answer(): Promise<WasmResponse>;
  abort(): void;
}

/** The binding's `Join`: a phone-assisted join, from its join request on. */
export interface WasmJoin {
  id(): string;
  /** The six words of the hub phrase. */
  hubPhrase(): string[];
  reveal(): Promise<void>;
  approved(): Promise<void>;
  deliver(): Promise<void>;
  withdraw(): Promise<void>;
  close(): void;
}

export interface WasmResponse {
  status(): number;
  /** Names and values in turn. */
  headers(): string[];
  chunk(): Promise<Uint8Array | undefined>;
  bytes(limit: number): Promise<Uint8Array>;
}

export interface WasmPort {
  read(): Promise<Uint8Array | undefined>;
  write(data: Uint8Array): Promise<void>;
  shutdown(): Promise<void>;
  close(): void;
}

/** `module`, if it has the binding's exports. */
export function checkExports(module: unknown): WasmExports {
  const m = module as Partial<WasmExports> | null;
  // wasm-bindgen exports `Connection` as a class; `open` is its static method.
  const connection = m?.Connection as Partial<WasmExports["Connection"]> | null | undefined;
  if (
    typeof m?.default !== "function" ||
    typeof m.pair !== "function" ||
    (typeof connection !== "function" && typeof connection !== "object") ||
    connection === null ||
    typeof connection.open !== "function"
  ) {
    throw new Error("the WebAssembly module is not this web app's");
  }
  return m as WasmExports;
}

/** The answer is not what the binding sends. */
class Malformed extends Error {}

function record(value: unknown): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw new Malformed();
  return value as Record<string, unknown>;
}

function string(value: unknown): string {
  if (typeof value !== "string") throw new Malformed();
  return value;
}

function nullableString(value: unknown): string | null {
  return value === null || value === undefined ? null : string(value);
}

function integer(value: unknown): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value)) throw new Malformed();
  return value;
}

function strings(value: unknown): string[] {
  if (!Array.isArray(value)) throw new Malformed();
  return value.map(string);
}

function parse(text: unknown): Record<string, unknown> {
  try {
    return record(JSON.parse(string(text)));
  } catch {
    throw new Malformed();
  }
}

function hubOf(value: unknown): HubAddress {
  const hub = record(value);
  return { nodeId: string(hub.node_id), relays: strings(hub.relays) };
}

function pairedOf(text: unknown): Paired {
  const p = parse(text);
  return {
    deviceId: string(p.device_id),
    hubName: string(p.hub_name),
    accountId: string(p.account_id),
    scopes: strings(p.scopes),
    serverVersion: string(p.server_version),
    apiVersion: integer(p.api_version),
    hub: hubOf(p.hub),
  };
}

/** The API's JSON of `ServerInfo` (p2pc-proto): it leaves out `api_version` when it is 1, and the names when unset. */
function serverInfoOf(text: unknown): ServerInfo {
  const s = parse(text);
  return {
    nodeId: string(s.node_id),
    relays: strings(s.relays),
    version: string(s.version),
    apiVersion: s.api_version === undefined ? 1 : integer(s.api_version),
    minWebVersion: nullableString(s.min_web_version),
    hubName: nullableString(s.hub_name),
  };
}

const PAIR_FAILURES: ReadonlySet<string> = new Set<PairFailure>([
  "invalid_ticket",
  "rate_limited",
  "hub_too_old",
  "expired",
  "unreachable",
  "invalid_input",
  "protocol",
]);

const DEVICE_FAILURES: ReadonlySet<string> = new Set<DeviceFailure>([
  "not_paired",
  "closed",
  "invalid_request",
  "request_body",
  "invalid_hub",
  "unreachable",
  "busy",
  "timeout",
  "protocol",
  "api",
  "too_large",
  "other",
]);

const STATUSES: ReadonlySet<string> = new Set<ConnectionStatus>(["disconnected", "connected", "not_paired", "closed"]);

const JOIN_FAILURES: ReadonlySet<string> = new Set<JoinFailure>([
  "invalid_input",
  "request",
  "refused",
  "unreachable",
  "protocol",
  "closed",
]);

const JOIN_STATES: ReadonlySet<string> = new Set<JoinRequestState>([
  "awaiting_reveal",
  "pending",
  "approved",
  "rejected",
  "expired",
  "delivered",
]);

const INVITE_REFUSALS: ReadonlySet<string> = new Set<InviteRefusal>([
  "invalid_code",
  "expired",
  "already_open",
  "hub_mismatch",
  "unknown",
]);

/** The binding's failure, or `null` when `reason` is not one (a broken module, a bug). */
function failureOf(reason: unknown): Record<string, unknown> | null {
  try {
    const failure = parse(reason);
    string(failure.code);
    return failure;
  } catch {
    return null;
  }
}

function pairErrorOf(reason: unknown): PairError {
  if (reason instanceof Malformed) return new PairError("protocol");
  const failure = failureOf(reason);
  const code = failure?.code;
  if (typeof code !== "string" || !PAIR_FAILURES.has(code)) return new PairError("protocol");
  const field = typeof failure?.field === "string" ? failure.field : undefined;
  return new PairError(code as PairFailure, code === "invalid_input" ? field : undefined);
}

/** The DeviceError of a failure the binding sent; one that is not the binding's is `other`. */
function deviceErrorFrom(failure: Record<string, unknown> | null): DeviceError {
  const code = failure?.code;
  if (typeof code !== "string" || !DEVICE_FAILURES.has(code)) return new DeviceError("other");
  if (code !== "api") return new DeviceError(code as DeviceFailure);
  const status = typeof failure?.status === "number" ? failure.status : undefined;
  const apiCode = typeof failure?.api_code === "string" ? failure.api_code : undefined;
  return new DeviceError("api", status, apiCode);
}

function deviceErrorOf(reason: unknown): DeviceError {
  if (reason instanceof Malformed) return new DeviceError("protocol");
  return deviceErrorFrom(failureOf(reason));
}

/**
 * Why a step of a join failed. A call of the hub that failed (`hub`) is the DeviceError that a request would give,
 * and so is anything that is not the binding's failure; the rest is a JoinError.
 */
function joinErrorOf(reason: unknown): JoinError | DeviceError {
  if (reason instanceof Malformed) return new DeviceError("protocol");
  const failure = failureOf(reason);
  const code = failure?.code;
  if (code === "hub") {
    const hub = failure?.hub;
    return deviceErrorFrom(typeof hub === "object" && hub !== null ? (hub as Record<string, unknown>) : null);
  }
  if (typeof code !== "string" || !JOIN_FAILURES.has(code)) return new DeviceError("other");
  switch (code as JoinFailure) {
    case "invalid_input":
      return new JoinError("invalid_input", { field: typeof failure?.field === "string" ? failure.field : undefined });
    case "request": {
      const state = failure?.state;
      if (typeof state !== "string" || !JOIN_STATES.has(state)) return new DeviceError("other");
      return new JoinError("request", { state: state as JoinRequestState });
    }
    case "refused": {
      const reason = failure?.reason;
      const known = typeof reason === "string" && INVITE_REFUSALS.has(reason);
      return new JoinError("refused", { reason: known ? (reason as InviteRefusal) : "unknown" });
    }
    default:
      return new JoinError(code as JoinFailure);
  }
}

/** Runs a step of a join, turning whatever it throws into a JoinError or a DeviceError. */
async function joining<T>(call: () => Promise<T>): Promise<T> {
  try {
    return await call();
  } catch (error) {
    throw error instanceof JoinError || error instanceof DeviceError ? error : joinErrorOf(error);
  }
}

/** A check phrase as the binding gives it (§5.4 step 7): six words of the fixed list, which is lowercase letters. */
function phraseOf(value: unknown): string[] {
  const words = strings(value);
  if (words.length !== 6 || !words.every((word) => /^[a-z]{1,16}$/.test(word))) throw new Malformed();
  return words;
}

/** Runs `call`, turning whatever it throws into a DeviceError. */
async function device<T>(call: () => Promise<T>): Promise<T> {
  try {
    return await call();
  } catch (error) {
    throw error instanceof DeviceError ? error : deviceErrorOf(error);
  }
}

function statusOf(value: unknown): ConnectionStatus {
  return typeof value === "string" && STATUSES.has(value) ? (value as ConnectionStatus) : "disconnected";
}

function pairsOf(flat: string[]): Array<[string, string]> {
  const pairs: Array<[string, string]> = [];
  for (let i = 0; i + 1 < flat.length; i += 2) pairs.push([string(flat[i]), string(flat[i + 1])]);
  return pairs;
}

function bytesOf(value: unknown): Uint8Array | null {
  if (value === undefined || value === null) return null;
  if (!(value instanceof Uint8Array)) throw new Malformed();
  return value;
}

class WasmHttpResponse implements HttpResponse {
  readonly status: number;
  readonly headers: ReadonlyArray<readonly [string, string]>;
  readonly #inner: WasmResponse;

  constructor(inner: WasmResponse) {
    this.#inner = inner;
    this.status = integer(inner.status());
    this.headers = pairsOf(strings(inner.headers()));
  }

  chunk(): Promise<Uint8Array | null> {
    return device(async () => bytesOf(await this.#inner.chunk()));
  }

  bytes(limit: number): Promise<Uint8Array> {
    return device(async () => bytesOf(await this.#inner.bytes(limit)) ?? new Uint8Array());
  }
}

class WasmBodyUpload implements BodyUpload {
  readonly #inner: WasmUpload;
  readonly #answer: Promise<HttpResponse>;

  constructor(inner: WasmUpload) {
    this.#inner = inner;
    this.#answer = device(async () => new WasmHttpResponse(await inner.answer()));
    // Whoever gives an upload up may never ask for its answer: its failure is then nobody's to handle.
    this.#answer.catch(() => {});
  }

  write(bytes: Uint8Array): Promise<boolean> {
    return device(async () => (await this.#inner.write(bytes)) === true);
  }

  response(): Promise<HttpResponse> {
    return this.#answer;
  }

  abort(): void {
    this.#inner.abort();
  }
}

class WasmPortStream implements PortStream {
  readonly #inner: WasmPort;

  constructor(inner: WasmPort) {
    this.#inner = inner;
  }

  read(): Promise<Uint8Array | null> {
    return device(async () => bytesOf(await this.#inner.read()));
  }

  write(bytes: Uint8Array): Promise<void> {
    return device(() => this.#inner.write(bytes));
  }

  shutdown(): Promise<void> {
    return device(() => this.#inner.shutdown());
  }

  close(): void {
    this.#inner.close();
  }
}

class WasmAssistedJoin implements AssistedJoin {
  readonly id: string;
  readonly hubPhrase: readonly string[];
  readonly #inner: WasmJoin;

  constructor(inner: WasmJoin) {
    this.#inner = inner;
    this.id = string(inner.id());
    this.hubPhrase = phraseOf(inner.hubPhrase());
  }

  /** Runs one step. Whatever the binding resolves with stays here: a step gives nothing. */
  #step(step: () => Promise<unknown>): Promise<void> {
    return joining(async () => {
      await step();
    });
  }

  reveal(): Promise<void> {
    return this.#step(() => this.#inner.reveal());
  }

  approved(): Promise<void> {
    return this.#step(() => this.#inner.approved());
  }

  deliver(): Promise<void> {
    return this.#step(() => this.#inner.deliver());
  }

  withdraw(): Promise<void> {
    return this.#step(() => this.#inner.withdraw());
  }

  close(): void {
    this.#inner.close();
  }
}

class WasmDeviceConnection implements DeviceConnection {
  readonly #inner: WasmConnection;

  constructor(inner: WasmConnection) {
    this.#inner = inner;
  }

  connect(): Promise<ServerInfo> {
    return device(async () => serverInfoOf(await this.#inner.connect()));
  }

  request(request: HttpRequest): Promise<HttpResponse> {
    const headers = (request.headers ?? []).flat();
    return device(
      async () => new WasmHttpResponse(await this.#inner.request(request.method, request.path, headers, request.body)),
    );
  }

  openPort(jobId: string, port: number, waitReady: boolean): Promise<PortStream> {
    return device(async () => new WasmPortStream(await this.#inner.openPort(jobId, port, waitReady)));
  }

  hub(): HubAddress {
    try {
      return hubOf(parse(this.#inner.hub()));
    } catch (error) {
      throw deviceErrorOf(error);
    }
  }

  relay(): string | null {
    const relay = this.#inner.relay();
    return typeof relay === "string" ? relay : null;
  }

  status(): ConnectionStatus {
    return statusOf(this.#inner.status());
  }

  async statusChanged(current: ConnectionStatus): Promise<ConnectionStatus> {
    return statusOf(await this.#inner.statusChanged(current));
  }

  async close(): Promise<void> {
    this.#inner.close();
  }

  join(invite: string): Promise<AssistedJoin> {
    return joining(async () => new WasmAssistedJoin(await this.#inner.join(invite)));
  }

  upload(request: UploadRequest): Promise<BodyUpload> {
    return device(async () => {
      if (!Number.isSafeInteger(request.length) || request.length < 0) throw new DeviceError("invalid_request");
      // Connected first: a hub out of reach fails this call, not the answer of an upload that never started.
      await this.#inner.connect();
      const headers = (request.headers ?? []).flat();
      return new WasmBodyUpload(this.#inner.upload(request.path, headers, String(request.length)));
    });
  }
}

export class WasmTransport implements DeviceTransport {
  readonly #module: WasmExports;

  constructor(module: WasmExports) {
    this.#module = module;
  }

  async pair(request: PairRequest): Promise<Paired> {
    try {
      return pairedOf(await this.#module.pair(request.deviceKey, request.ticket, request.label, request.platform));
    } catch (error) {
      throw pairErrorOf(error);
    }
  }

  async open(deviceKey: Uint8Array, hub: HubAddress): Promise<DeviceConnection> {
    return device(
      async () => new WasmDeviceConnection(await this.#module.Connection.open(deviceKey, hub.nodeId, [...hub.relays])),
    );
  }
}
