// SPDX-License-Identifier: Apache-2.0
//
// An in-memory hub behind the DeviceTransport interface, for tests: it pairs (with H2 §5.2's idempotent retry from
// the same key), answers `GET /v1/server`, revokes a device on `DELETE /v1/devices/{id}`, and closes a device that is
// not live with `not_paired`. A device's "NodeId" here is the hex of its key: this is a fake, not iroh. Tests that
// need more of the API add routes (`routes`) and a service port opener (`ports`), as fake-cloud.ts does.

import { base32Encode } from "../pairing/base32";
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
  PairError,
  type PairFailure,
  type PairRequest,
  type Paired,
  type PortStream,
  type ServerInfo,
  type UploadRequest,
} from "../transport/types";

export const FAKE_HUB_ID = "ae58ff8833241ac82d6ff7611046ed67b5072d142c588d0063e942d9a75502b6";

function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function ticketFor(hub: string, relays: string[], expiresAt = 4_000_000_000, code = 7): string {
  const payload = { v: 1, h: hub, r: relays, c: base32Encode(new Uint8Array(16).fill(code)), e: expiresAt };
  return `p2pc_pair_${base32Encode(new TextEncoder().encode(JSON.stringify(payload)))}`;
}

export function response(status: number, body: unknown, contentType = "application/json"): HttpResponse {
  const bytes = body === undefined ? new Uint8Array() : new TextEncoder().encode(JSON.stringify(body));
  let sent = false;
  return {
    status,
    headers: [["content-type", contentType]],
    async chunk() {
      if (sent || bytes.length === 0) return null;
      sent = true;
      return bytes;
    },
    async bytes(limit: number) {
      if (bytes.length > limit) throw new DeviceError("too_large");
      sent = true;
      return bytes;
    },
  };
}

/** An error as the hub answers it: an RFC 9457 problem (p2pc-proto `Problem`), its `code` at the top level. */
export function problem(status: number, code: string, detail?: string): HttpResponse {
  const body = { type: "about:blank", title: code, status, code, ...(detail === undefined ? {} : { detail }) };
  return response(status, body, "application/problem+json");
}

/** More of the hub's API, for the tests that need it (fake-cloud.ts): an answer, or `null` to let the next one try. */
export type FakeRoute = (request: HttpRequest, device: string) => HttpResponse | null;

/** What opens a service port (§7.4) on the fake hub; without one, `openPort` fails with `other`. */
export type FakePorts = (jobId: string, port: number, waitReady: boolean) => Promise<PortStream>;

interface Device {
  deviceId: string;
  revoked: boolean;
}

export class FakeHub implements DeviceTransport {
  nodeId = FAKE_HUB_ID;
  relays = ["https://relay.example.com/"];
  version = "0.2.0";
  apiVersion = 2;
  minWebVersion: string | null = null;
  name = "Home";
  /** False: dialling fails with `unreachable`. */
  reachable = true;
  /** Set: every `pair` fails with it. */
  failPairWith: PairFailure | null = null;
  /** Set: a device's own revocation gets this error, such as `409 last_admin_device` (§5.5). */
  revokeProblem: { status: number; code: string } | null = null;
  /** Runs inside `pair`, before the hub answers: to look at the device's state while it dials. */
  duringPair: (() => Promise<void>) | null = null;
  /** Runs inside an upload's `write`, once the hub took the piece, with the bytes it has: to look at it meanwhile. */
  duringUpload: ((received: number, request: UploadRequest) => Promise<void>) | null = null;
  /** Every `Pair` received, with a copy of the key. */
  readonly pairs: PairRequest[] = [];
  /** Every request received on a device connection, `GET /v1/server` of each new connection included. */
  readonly requests: Array<HttpRequest & { device: string }> = [];
  readonly devices = new Map<string, Device>();
  /** Routes asked, in order, before the hub answers `404 not_found`. */
  readonly routes: FakeRoute[] = [];
  ports: FakePorts | null = null;

  ticket(expiresAt?: number): string {
    return ticketFor(this.nodeId, this.relays, expiresAt);
  }

  serverInfo(): ServerInfo {
    return {
      nodeId: this.nodeId,
      relays: [...this.relays],
      version: this.version,
      apiVersion: this.apiVersion,
      minWebVersion: this.minWebVersion,
      hubName: this.name,
    };
  }

  /** Registers a live device, as `p2pc-server devices add` would. */
  addDevice(deviceKey: Uint8Array): string {
    const deviceId = `dev_${this.devices.size + 1}`;
    this.devices.set(hex(deviceKey), { deviceId, revoked: false });
    return deviceId;
  }

  async pair(request: PairRequest): Promise<Paired> {
    this.pairs.push({ ...request, deviceKey: request.deviceKey.slice() });
    await this.duringPair?.();
    if (this.failPairWith !== null) throw new PairError(this.failPairWith);
    if (!this.reachable) throw new PairError("unreachable");
    const id = hex(request.deviceKey);
    const known = this.devices.get(id);
    if (known?.revoked === true) throw new PairError("invalid_ticket");
    const deviceId = known?.deviceId ?? this.addDevice(request.deviceKey);
    return {
      deviceId,
      hubName: this.name,
      accountId: "acc_1",
      scopes: ["templates:launch", "jobs:read"],
      serverVersion: this.version,
      apiVersion: this.apiVersion,
      hub: { nodeId: this.nodeId, relays: [...this.relays] },
    };
  }

  async open(deviceKey: Uint8Array, hub: HubAddress): Promise<DeviceConnection> {
    return new FakeConnection(this, hex(deviceKey), hub);
  }

  /** Answers a request from a live device. */
  serve(device: string, request: HttpRequest): HttpResponse {
    this.requests.push({ ...request, device });
    const self = this.devices.get(device);
    if (request.method === "GET" && request.path === "/v1/server") return response(200, this.serverInfoJson());
    const revoke = /^\/v1\/devices\/([A-Za-z0-9_]+)$/.exec(request.path);
    if (request.method === "DELETE" && revoke !== null && self !== undefined && revoke[1] === self.deviceId) {
      if (this.revokeProblem !== null) return problem(this.revokeProblem.status, this.revokeProblem.code);
      self.revoked = true;
      return response(204, undefined);
    }
    for (const route of this.routes) {
      const answer = route(request, device);
      if (answer !== null) return answer;
    }
    return problem(404, "not_found");
  }

  /**
   * Starts a phone-assisted join for a live device (§5.4). This hub knows no new PC: a test that has one overrides
   * this (src/invite/testing.ts).
   */
  async join(_device: string, _invite: string): Promise<AssistedJoin> {
    throw new DeviceError("other");
  }

  /**
   * The hub's answer to an upload before it reads the body (§7.5 "Checks before reading the body"), or `null` to
   * read it. This hub reads every body, and then serves it as one `POST`: a test with blobs overrides this
   * (src/upload/testing.ts).
   */
  uploadRefusal(_device: string, _request: UploadRequest): HttpResponse | null {
    return null;
  }

  /** `GET /v1/server` as the hub sends it (snake case). */
  serverInfoJson(): unknown {
    return {
      node_id: this.nodeId,
      relays: this.relays,
      version: this.version,
      api_version: this.apiVersion,
      min_web_version: this.minWebVersion,
      hub_name: this.name,
    };
  }
}

/** An upload to the fake hub: its pieces are kept until the body is whole, and then served as one `POST`. */
class FakeUpload implements BodyUpload {
  readonly #hub: FakeHub;
  readonly #device: string;
  readonly #request: UploadRequest;
  readonly #pieces: Uint8Array[] = [];
  #received = 0;
  /** The request takes no more of the body. */
  #over = false;
  #resolve: (response: HttpResponse) => void = () => {};
  #reject: (error: unknown) => void = () => {};
  readonly #answer: Promise<HttpResponse>;

  constructor(hub: FakeHub, device: string, request: UploadRequest) {
    this.#hub = hub;
    this.#device = device;
    this.#request = request;
    this.#answer = new Promise((resolve, reject) => {
      this.#resolve = resolve;
      this.#reject = reject;
    });
    // As in the transport: whoever gives an upload up may never ask for its answer.
    this.#answer.catch(() => {});
    const refusal = hub.uploadRefusal(device, request);
    if (refusal !== null) this.#answered(() => refusal);
    else if (request.length === 0) this.#answered(() => this.#serve());
  }

  #answered(answer: () => HttpResponse): void {
    this.#over = true;
    try {
      this.#resolve(answer());
    } catch (error) {
      this.#reject(error);
    }
  }

  #failed(error: DeviceError): void {
    this.#over = true;
    this.#reject(error);
  }

  #serve(): HttpResponse {
    const body = new Uint8Array(this.#received);
    let at = 0;
    for (const piece of this.#pieces) {
      body.set(piece, at);
      at += piece.length;
    }
    return this.#hub.serve(this.#device, {
      method: "POST",
      path: this.#request.path,
      headers: [...(this.#request.headers ?? []), ["content-length", String(this.#request.length)]],
      body,
    });
  }

  async write(bytes: Uint8Array): Promise<boolean> {
    if (this.#over) return false;
    if (!this.#hub.reachable) {
      // The connection broke under the upload.
      this.#failed(new DeviceError("unreachable"));
      return false;
    }
    this.#pieces.push(bytes.slice());
    this.#received += bytes.length;
    if (this.#received > this.#request.length) {
      this.#failed(new DeviceError("request_body"));
      return false;
    }
    await this.#hub.duringUpload?.(this.#received, this.#request);
    if (this.#over) return false;
    if (this.#received === this.#request.length) this.#answered(() => this.#serve());
    return true;
  }

  response(): Promise<HttpResponse> {
    return this.#answer;
  }

  abort(): void {
    if (!this.#over) this.#failed(new DeviceError("request_body"));
  }
}

class FakeConnection implements DeviceConnection {
  readonly #hub: FakeHub;
  readonly #device: string;
  #address: HubAddress;
  #status: ConnectionStatus = "disconnected";
  /** The answer to `GET /v1/server` on the live connection, as p2pc-device keeps it. */
  #info: ServerInfo | null = null;
  readonly #waiters: Array<() => void> = [];

  constructor(hub: FakeHub, device: string, address: HubAddress) {
    this.#hub = hub;
    this.#device = device;
    this.#address = { nodeId: address.nodeId, relays: [...address.relays] };
  }

  #set(status: ConnectionStatus): void {
    if (this.#status === status) return;
    this.#status = status;
    for (const wake of this.#waiters.splice(0)) wake();
  }

  async connect(): Promise<ServerInfo> {
    if (this.#status === "not_paired") throw new DeviceError("not_paired");
    if (this.#status === "closed") throw new DeviceError("closed");
    if (!this.#hub.reachable) {
      // The hub went away: the connection is lost, as a dropped one would be.
      this.#info = null;
      this.#set("disconnected");
      throw new DeviceError("unreachable");
    }
    const device = this.#hub.devices.get(this.#device);
    if (device === undefined || device.revoked) {
      this.#info = null;
      this.#set("not_paired");
      throw new DeviceError("not_paired");
    }
    if (this.#info === null) {
      this.#hub.serve(this.#device, { method: "GET", path: "/v1/server" });
      this.#address = { nodeId: this.#address.nodeId, relays: [...this.#hub.relays] };
      this.#info = this.#hub.serverInfo();
      this.#set("connected");
    }
    return this.#info;
  }

  async request(request: HttpRequest): Promise<HttpResponse> {
    await this.connect();
    return this.#hub.serve(this.#device, request);
  }

  async openPort(jobId: string, port: number, waitReady: boolean): Promise<PortStream> {
    await this.connect();
    if (this.#hub.ports === null) throw new DeviceError("other");
    return this.#hub.ports(jobId, port, waitReady);
  }

  hub(): HubAddress {
    return { nodeId: this.#address.nodeId, relays: [...this.#address.relays] };
  }

  relay(): string | null {
    return this.#status === "connected" ? (this.#address.relays[0] ?? null) : null;
  }

  status(): ConnectionStatus {
    return this.#status;
  }

  statusChanged(current: ConnectionStatus): Promise<ConnectionStatus> {
    if (this.#status !== current) return Promise.resolve(this.#status);
    return new Promise((resolve) => this.#waiters.push(() => resolve(this.#status)));
  }

  async close(): Promise<void> {
    this.#info = null;
    this.#set("closed");
  }

  async join(invite: string): Promise<AssistedJoin> {
    await this.connect();
    return this.#hub.join(this.#device, invite);
  }

  async upload(request: UploadRequest): Promise<BodyUpload> {
    await this.connect();
    return new FakeUpload(this.#hub, this.#device, request);
  }
}
