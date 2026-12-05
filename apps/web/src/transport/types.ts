// SPDX-License-Identifier: Apache-2.0
//
// The web app talks to the hub only through a DeviceTransport: pairing (`p2pc/pair/1`, H2 §5.3), and the device
// connection (`p2pc/device/1`, §6.3) with its HTTP requests, its service ports (§7.4) and the phone's side of a
// phone-assisted join (`p2pc/invite/1`, §5.4). The browser build implements it with p2pc-device compiled to
// WebAssembly (wasm.ts, over crates/p2pc-device-wasm); the desktop app's build will implement it with Tauri commands
// into the native p2pc-device (§9.1); tests use an in-memory hub.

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

/** An upload (§7.5): a `POST` whose body is sent piece by piece, so that a large file is never held whole. */
export interface UploadRequest {
  /** The whole target, as for a request. */
  path: string;
  headers?: Array<[string, string]>;
  /** The body's length in bytes. The transport sets `Content-Length` from it: the headers must not. */
  length: number;
}

/** An upload under way. Its request is on its way from the start, and the hub may answer before the body is out. */
export interface BodyUpload {
  /**
   * Hands over the next piece. Resolves with `true` once the transport has room for another, which sets the pace of
   * the caller to the hub's; with `false` when the request takes no more of the body: the body is out, the request
   * has failed, or the upload was given up. `response()` says which.
   */
  write(bytes: Uint8Array): Promise<boolean>;
  /**
   * The hub's answer: once the whole body is out, or earlier when the hub refuses the upload (§7.5 "Checks before
   * reading the body"). It rejects with a DeviceError: `request_body` for a body that ended before its length.
   */
  response(): Promise<HttpResponse>;
  /** Gives the upload up: a body that is not out yet fails its request. */
  abort(): void;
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

/** The state of a join request on the hub (§5.4, §7.3). */
export type JoinRequestState = "awaiting_reveal" | "pending" | "approved" | "rejected" | "expired" | "delivered";

/** Why the new PC refused (`InviteError`, §6.2). `unknown` is a reason this build does not know. */
export type InviteRefusal = "invalid_code" | "expired" | "already_open" | "hub_mismatch" | "unknown";

/**
 * Why a step of a phone-assisted join failed (p2pc-device's `JoinError`), when it is not a call of the hub that
 * failed. That one is a DeviceError, as for any request: `api` with the hub's status and code when the hub refused.
 */
export type JoinFailure =
  /** The invite cannot be used. Nothing was sent. */
  | "invalid_input"
  /** The join request cannot go on from the state the hub reports. */
  | "request"
  /** The new PC refused. */
  | "refused"
  /** The new PC could not be reached, or did not answer in time. The transport asked it again for a minute. */
  | "unreachable"
  /** The new PC's answer was not the invite protocol's. */
  | "protocol"
  /** The join was closed before the step ended. */
  | "closed";

export class JoinError extends Error {
  override name = "JoinError";
  /** For `invalid_input`: which input (`invite`). */
  readonly field: string | undefined;
  /** For `request`: the state of the join request on the hub. */
  readonly state: JoinRequestState | undefined;
  /** For `refused`: the new PC's reason. */
  readonly reason: InviteRefusal | undefined;

  constructor(
    readonly code: JoinFailure,
    detail: { field?: string | undefined; state?: JoinRequestState; reason?: InviteRefusal } = {},
  ) {
    const what = detail.field ?? detail.state ?? detail.reason;
    super(what === undefined ? `joining a PC failed: ${code}` : `joining a PC failed: ${code} (${what})`);
    this.field = detail.field;
    this.state = detail.state;
    this.reason = detail.reason;
  }
}

/**
 * A phone-assisted join of one PC (§5.4), from its join request on (p2pc-device's `AssistedJoin`). The transport
 * keeps the invite's code, the listener nonce and the join token to itself: none of them comes back, in a value or in
 * an error. Each step rejects with a JoinError, or with a DeviceError when a call of the hub failed; a step that
 * failed can be called again.
 */
export interface AssistedJoin {
  /** The id of the join request on the hub. */
  readonly id: string;
  /** The hub phrase (§5.4 step 7): six words that the new PC shows too. */
  readonly hubPhrase: readonly string[];
  /** Exchanges the nonces with the new PC and gives the PC's to the hub (step 4). The request is then `pending`. */
  reveal(): Promise<void>;
  /** Resolves once the hub PC approved the request (steps 5 and 6). It waits for the request's 15 minutes at most. */
  approved(): Promise<void>;
  /** Fetches the join token, which the hub gives once, and hands it to the new PC (step 6). */
  deliver(): Promise<void>;
  /** Withdraws the request on the hub (§7.3), so that it no longer counts as open. It works after `close`. */
  withdraw(): Promise<void>;
  /** Ends every step that waits, with `closed`, and refuses later ones. The request stays on the hub. */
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
  /**
   * Relays the invite of a new PC's QR code (`p2pc_inv_…`, without the link around it) to the hub as a join request
   * (§5.4 step 3). Nothing is sent to the new PC yet. Rejects with a JoinError (`invalid_input` for a text that is not
   * an invite), or with a DeviceError when the call failed or the hub refused it (`api`: `422 invalid_join_request`,
   * `429 too_many_join_requests`, `403 forbidden`).
   */
  join(invite: string): Promise<AssistedJoin>;
  /**
   * Starts an upload (§7.5). Rejects with a DeviceError when the hub cannot be reached, and with `invalid_request`
   * for a request that cannot be made.
   */
  upload(request: UploadRequest): Promise<BodyUpload>;
}

export interface DeviceTransport {
  /** Pairs: one `Pair` exchange, retried by the transport while the ticket is valid (§5.3). */
  pair(request: PairRequest): Promise<Paired>;
  /** The device connection for a paired device. */
  open(deviceKey: Uint8Array, hub: HubAddress): Promise<DeviceConnection>;
}
