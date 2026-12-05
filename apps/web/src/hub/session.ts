// SPDX-License-Identifier: Apache-2.0
//
// A paired device's session with its hub. It owns the device connection and puts the version rule of H2 §14.3 in
// front of it: before each request it looks at the hub's answer to `GET /v1/server` on the live connection, and when
// the hub is below this build's `min_hub_version`, or wants a newer web app, it sends nothing else. It also stores the
// hub's relay list as each new connection refreshes it (§10.2), as long as this build may use those relays (§9.5).

import { relaysAllowed } from "../pairing/relays";
import type { DeviceRecord, DeviceStore } from "../storage/keystore";
import {
  type AssistedJoin,
  type BodyUpload,
  type DeviceConnection,
  DeviceError,
  type DeviceFailure,
  type DeviceTransport,
  type HttpRequest,
  type HttpResponse,
  type PortStream,
  type ServerInfo,
  type UploadRequest,
} from "../transport/types";
import { type BuildVersions, checkCompat } from "../version";

export interface SessionEnv {
  transport: DeviceTransport;
  store: DeviceStore;
  build: BuildVersions;
  /** This build's relay origins (its CSP `connect-src`). */
  allowedRelays: readonly string[];
}

export type SessionState =
  | { kind: "connecting" }
  /** `relaysRefused`: the hub now uses relays this build does not allow; the stored ones are kept. */
  | { kind: "online"; server: ServerInfo; relaysRefused: boolean }
  | { kind: "offline"; reason: DeviceFailure }
  /** The hub is below this build's `min_hub_version`: "Update the P2PC app on your hub PC". */
  | { kind: "hub_too_old"; server: ServerInfo; minHubVersion: string }
  /** The hub wants a newer web app: reloading fetches it. */
  | { kind: "web_too_old"; server: ServerInfo; minWebVersion: string }
  /** The hub does not know this device (revoked, expired, or never paired): final. */
  | { kind: "not_paired" };

export type SessionListener = (state: SessionState) => void;

/** The hub's answer to `GET /v1/server` that `state` carries, if any. */
export function serverOf(state: SessionState | null): ServerInfo | null {
  switch (state?.kind) {
    case "online":
    case "hub_too_old":
    case "web_too_old":
      return state.server;
    default:
      return null;
  }
}

/** A request was not sent: the session is not online. */
export class SessionBlocked extends Error {
  override name = "SessionBlocked";
  constructor(readonly state: SessionState["kind"]) {
    super(`not sent: the hub connection is ${state}`);
  }
}

/** What "Forget this cloud" did. Only `forgotten` wiped this browser's storage. */
export type ForgetOutcome =
  /** The hub revoked the device, or no longer knew it, and the storage is wiped. */
  | "forgotten"
  /** The hub could not be reached. */
  | "unreachable"
  /** The hub or this web app is too old to be asked (§14.3). */
  | "blocked"
  /** The hub keeps the last device that can manage it (`409 last_admin_device`, §5.5). */
  | "refused"
  /** The hub answered with another error: it did not revoke the device. */
  | "failed";

/** At most this much of an error body is read for its `code`, as p2pc-device reads it. */
const PROBLEM_LIMIT = 64 * 1024;

/** The `code` of the hub's error body (RFC 9457 `application/problem+json`), if it has one. */
async function problemCode(response: HttpResponse): Promise<string | null> {
  try {
    const problem: unknown = JSON.parse(new TextDecoder().decode(await response.bytes(PROBLEM_LIMIT)));
    const code = typeof problem === "object" && problem !== null ? (problem as { code?: unknown }).code : null;
    return typeof code === "string" ? code : null;
  } catch {
    return null;
  }
}

function sameList(a: readonly string[], b: readonly string[]): boolean {
  return a.length === b.length && a.every((value, i) => value === b[i]);
}

export class HubSession {
  readonly #env: SessionEnv;
  readonly #connection: DeviceConnection;
  readonly #listeners = new Set<SessionListener>();
  #device: DeviceRecord;
  #state: SessionState = { kind: "connecting" };

  private constructor(env: SessionEnv, device: DeviceRecord, connection: DeviceConnection) {
    this.#env = env;
    this.#device = device;
    this.#connection = connection;
  }

  /** The session of the paired device in `env.store`. Nothing is dialled yet. */
  static async start(env: SessionEnv): Promise<HubSession> {
    const loaded = await env.store.load();
    if (loaded.kind !== "device" || loaded.record.state !== "paired") {
      throw new Error("no paired device is stored");
    }
    const key = await loaded.deviceKey();
    try {
      return new HubSession(env, loaded.record, await env.transport.open(key, loaded.record.hub));
    } finally {
      key.fill(0);
    }
  }

  get device(): DeviceRecord {
    return this.#device;
  }

  get state(): SessionState {
    return this.#state;
  }

  subscribe(listener: SessionListener): () => void {
    this.#listeners.add(listener);
    return () => this.#listeners.delete(listener);
  }

  #set(state: SessionState): SessionState {
    const same = JSON.stringify(state) === JSON.stringify(this.#state);
    this.#state = state;
    if (!same) for (const listener of [...this.#listeners]) listener(state);
    return state;
  }

  #failed(error: unknown): SessionState {
    if (error instanceof DeviceError && error.code === "not_paired") return this.#set({ kind: "not_paired" });
    return this.#set({ kind: "offline", reason: error instanceof DeviceError ? error.code : "other" });
  }

  /** Connects if needed and applies the hub's answer to `GET /v1/server`. */
  async refresh(): Promise<SessionState> {
    if (this.#state.kind === "not_paired") return this.#state;
    let server: ServerInfo;
    try {
      server = await this.#connection.connect();
    } catch (error) {
      return this.#failed(error);
    }
    const compat = checkCompat({ version: server.version, min_web_version: server.minWebVersion }, this.#env.build);
    if (compat.kind === "web_too_old") {
      return this.#set({ kind: "web_too_old", server, minWebVersion: compat.minWebVersion });
    }
    if (compat.kind === "hub_too_old") {
      return this.#set({ kind: "hub_too_old", server, minHubVersion: compat.minHubVersion });
    }
    const relays = this.#connection.hub().relays;
    let relaysRefused = false;
    if (!sameList(relays, this.#device.hub.relays)) {
      if (relaysAllowed(relays, this.#env.allowedRelays)) {
        await this.#env.store.updateRelays(relays);
        this.#device = { ...this.#device, hub: { ...this.#device.hub, relays: [...relays] } };
      } else {
        relaysRefused = true;
      }
    }
    return this.#set({ kind: "online", server, relaysRefused });
  }

  /** Sends a request, if the hub is one this build may talk to (§14.3). */
  async request(request: HttpRequest): Promise<HttpResponse> {
    const state = await this.refresh();
    if (state.kind !== "online") throw new SessionBlocked(state.kind);
    try {
      return await this.#connection.request(request);
    } catch (error) {
      this.#failed(error);
      throw error;
    }
  }

  /** Opens a service port (§7.4), under the same rule as `request`. */
  async openPort(jobId: string, port: number, waitReady: boolean): Promise<PortStream> {
    const state = await this.refresh();
    if (state.kind !== "online") throw new SessionBlocked(state.kind);
    try {
      return await this.#connection.openPort(jobId, port, waitReady);
    } catch (error) {
      // A refusal (the service is not ready, the port is not exposed...) is the hub's answer: the hub is online.
      if (!(error instanceof DeviceError && error.code === "api")) this.#failed(error);
      throw error;
    }
  }

  /**
   * Starts the phone-assisted join of a PC with its invite (§5.4 step 3), under the same rule as `request`. The steps
   * that follow run on the join itself.
   */
  async join(invite: string): Promise<AssistedJoin> {
    const state = await this.refresh();
    if (state.kind !== "online") throw new SessionBlocked(state.kind);
    try {
      return await this.#connection.join(invite);
    } catch (error) {
      // A refusal of the hub (`api`) is an answer, and an invite that is not one never left: the hub is still there.
      if (error instanceof DeviceError && error.code !== "api") this.#failed(error);
      throw error;
    }
  }

  /**
   * Starts an upload (§7.5), under the same rule as `request`. The body and the hub's answer then go through the
   * upload itself.
   */
  async upload(request: UploadRequest): Promise<BodyUpload> {
    const state = await this.refresh();
    if (state.kind !== "online") throw new SessionBlocked(state.kind);
    try {
      return await this.#connection.upload(request);
    } catch (error) {
      // A request that cannot be made never left: the hub is still there.
      if (!(error instanceof DeviceError && error.code === "invalid_request")) this.#failed(error);
      throw error;
    }
  }

  /** The relay this device is connected through, for Settings. */
  relay(): string | null {
    return this.#connection.relay();
  }

  /** "Forget this cloud" (§9.2): the device revokes itself, then the browser's storage is wiped. */
  async forget(): Promise<ForgetOutcome> {
    const state = await this.refresh();
    if (state.kind === "offline") return "unreachable";
    if (state.kind === "hub_too_old" || state.kind === "web_too_old") return "blocked";
    if (state.kind === "online") {
      const id = this.#device.paired?.deviceId ?? "";
      let response: HttpResponse | null;
      try {
        response = await this.request({ method: "DELETE", path: `/v1/devices/${encodeURIComponent(id)}` });
      } catch (error) {
        if (!(error instanceof DeviceError && error.code === "not_paired")) return "unreachable";
        // The hub closed the connection as not paired: it does not know this device any more.
        response = null;
      }
      if (response !== null && response.status !== 200 && response.status !== 204) {
        const code = await problemCode(response);
        if (response.status === 409 && code === "last_admin_device") return "refused";
        // 404 not_found: the hub does not know this device any more, which is what forgetting asks for.
        if (response.status !== 404 || code !== "not_found") return "failed";
      }
    }
    await this.forgetLocally();
    return "forgotten";
  }

  /** Wipes this browser's storage without telling the hub: the user's choice when the hub cannot be told. */
  async forgetLocally(): Promise<void> {
    await this.#connection.close();
    await this.#env.store.wipe();
    this.#set({ kind: "not_paired" });
  }

  async close(): Promise<void> {
    await this.#connection.close();
  }
}
