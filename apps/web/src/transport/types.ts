// SPDX-License-Identifier: Apache-2.0
//
// The web app talks to the hub only through a DeviceTransport: pairing (`p2pc/pair/1`, H2 §5.3), and the device
// connection (`p2pc/device/1`, §6.3) with its HTTP requests and service ports (§7.4). The browser build implements it
// with p2pc-device compiled to WebAssembly (wasm.ts, over crates/p2pc-device-wasm); the desktop app's build will
// implement it with Tauri commands into the native p2pc-device (§9.1); tests use an in-memory hub.

/** A hub as the device dials it. */
export interface HubAddress {
  /** The hub's NodeId: 64 lowercase hex characters. */
  nodeId: string;
  relays: string[];
}

export interface PairRequest {
  /** The device's iroh secret key: 32 bytes. The transport copies it. */
  deviceKey: Uint8Array;
  /** The pairing ticket: a secret until the hub consumes it. */
  ticket: string;
  /** The device's name in the owner's list (at most 128 bytes). */
  label: string;
  /** A short hint such as "iOS Safari" (at most 64 bytes). */
  platform: string;
}

/** The hub's `Paired` answer (§5.3 step 3). */
export interface Paired {
  deviceId: string;
  hubName: string;
  accountId: string;
  scopes: string[];
  serverVersion: string;
  apiVersion: number;
  hub: HubAddress;
}

/**
 * Why pairing failed. `invalid_ticket`, `rate_limited` and `hub_too_old` are the hub's `PairError` codes; the others
 * are p2pc-device's `PairError` variants. p2pc-device retries what a retry can cure until the ticket expires.
 */
export type PairFailure =
  | "invalid_ticket"
  | "rate_limited"
  | "hub_too_old"
  | "expired"
  | "unreachable"
  | "invalid_input"
  | "protocol";

export class PairError extends Error {
  override name = "PairError";
  constructor(
    readonly code: PairFailure,
    /** For `invalid_input`: the field (`ticket`, `label` or `platform`). */
    readonly field?: string,
  ) {
    super(field === undefined ? `pairing failed: ${code}` : `pairing failed: ${code} (${field})`);
  }
}

/** The fields of `GET /v1/server` the web app reads (§7.3, §14.3). */
export interface ServerInfo {
  nodeId: string;
  relays: string[];
  version: string;
  apiVersion: number;
  minWebVersion: string | null;
  hubName: string | null;
}

/** p2pc-device's `Status`: `not_paired` and `closed` are final. */
export type ConnectionStatus = "disconnected" | "connected" | "not_paired" | "closed";

/** p2pc-device's `DeviceError` variants, by the one-word names of its test client. */
export type DeviceFailure =
  | "not_paired"
  | "closed"
  | "invalid_request"
  | "request_body"
  | "invalid_hub"
  | "unreachable"
  | "busy"
  | "timeout"
  | "protocol"
  | "api"
  | "too_large"
  | "other";

export class DeviceError extends Error {
  override name = "DeviceError";
  constructor(
    readonly code: DeviceFailure,
    /** For `api`: the HTTP status and the API's error code. */
    readonly status?: number,
    readonly apiCode?: string,
  ) {
    super(apiCode === undefined ? `device connection: ${code}` : `device connection: ${code} (${status} ${apiCode})`);
  }
}

/** One HTTP/1.1 request on its own stream; the path is the whole target (`/v1/jobs?kind=service`). */
export interface HttpRequest {
  method: string;
  path: string;
  headers?: Array<[string, string]>;
  body?: Uint8Array;
}

export interface HttpResponse {
  readonly status: number;
  readonly headers: ReadonlyArray<readonly [string, string]>;
  /** The next piece of the body, or `null` at its end. */
  chunk(): Promise<Uint8Array | null>;
  /** The whole body; a `too_large` DeviceError beyond `limit` bytes. */
  bytes(limit: number): Promise<Uint8Array>;
}

/** A connection to a service port (§7.4): bytes both ways. */
export interface PortStream {
  /** The next bytes, or `null` once the service has finished sending. */
  read(): Promise<Uint8Array | null>;
  write(bytes: Uint8Array): Promise<void>;
  /** Finishes the sending side. */
  shutdown(): Promise<void>;
  close(): void;
}

/** A paired device's connection to its hub (p2pc-device `DeviceClient`). Nothing dials until it is used. */
export interface DeviceConnection {
  /** Connects if needed, and gives the hub's answer to `GET /v1/server` on the live connection. */
  connect(): Promise<ServerInfo>;
  request(request: HttpRequest): Promise<HttpResponse>;
  openPort(jobId: string, port: number, waitReady: boolean): Promise<PortStream>;
  /** The hub as it is dialled now: its relays are refreshed by every new connection (§10.2). */
  hub(): HubAddress;
  /** The relay this device is connected to, if any. */
  relay(): string | null;
  status(): ConnectionStatus;
  /** Resolves with the status once it differs from `current`. */
  statusChanged(current: ConnectionStatus): Promise<ConnectionStatus>;
  close(): Promise<void>;
}

export interface DeviceTransport {
  /** Pairs: one `Pair` exchange, retried by the transport while the ticket is valid (§5.3). */
  pair(request: PairRequest): Promise<Paired>;
  /** The device connection for a paired device. */
  open(deviceKey: Uint8Array, hub: HubAddress): Promise<DeviceConnection>;
}
