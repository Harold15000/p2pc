// SPDX-License-Identifier: Apache-2.0
//
// For the tests of the invite page: a hub that keeps join requests (H2 §5.4, §7.3) and a PC that wants to join, with
// its invite and its invite listener (§6.2). `InviteHub.join` stands in for p2pc-device's `AssistedJoin`: it takes the
// same steps with the same calls, against this hub and this PC, so that a test can make either of them hostile and
// see what the phone does. BLAKE3 is not at hand in the web app, so the listener commitment here is a stand-in
// (SHA-256); the real one is p2pc-proto's, in the WASM client.

import { createHash } from "node:crypto";

import { base32Decode, base32Encode } from "../pairing/base32";
import { FakeHub } from "../testing/fake-hub";
import {
  type AssistedJoin,
  DeviceError,
  type HttpRequest,
  type HttpResponse,
  type InviteRefusal,
  JoinError,
  type JoinRequestState,
} from "../transport/types";
import { INVITE_PREFIX, decodeInvite } from "./invite";

/** How long a join request lives, and an invite: 15 minutes (§5.4). */
const TTL_MS = 15 * 60 * 1000;
/** The clock skew the hub allows between the two PCs (§5.4 step 3). */
const SKEW_MS = 120 * 1000;
const HEX32 = /^[0-9a-f]{64}$/;
const ANSWER_LIMIT = 64 * 1024;

/** The stand-in for `BLAKE3("p2pc-join-commit-v1" || listener nonce)`. */
export function commitmentOf(nonce: string): string {
  return createHash("sha256").update("p2pc-join-commit-v1").update(nonce).digest("hex");
}

/** The code and the commitment of an invite that `decodeInvite` accepted: the decoder keeps them to itself. */
function secretsOf(invite: string): { code: string; commitment: string } {
  const bytes = base32Decode(invite.slice(INVITE_PREFIX.length)) ?? new Uint8Array();
  const payload = JSON.parse(new TextDecoder().decode(bytes)) as { c: string; m: string };
  return { code: payload.c, commitment: payload.m };
}

/** The new PC refused (`InviteError`, §6.2). */
class Refused extends Error {
  constructor(readonly reason: InviteRefusal) {
    super(reason);
  }
}

/** A PC that wants to join the cloud: what its app shows as a QR code, and its invite listener. */
export class FakeNewPc {
  listener = "3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29"; // gitleaks:allow
  agent = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"; // gitleaks:allow
  relays = ["https://relay.example.com/"];
  /** The invite's one-time code, as the invite writes it (16 bytes). */
  code = base32Encode(new Uint8Array(16).fill(7));
  /** The listener nonce, which the QR commits to and never carries. */
  nonce = "5a".repeat(32);
  /** The invite's expiry, in unix seconds. */
  expiresAt: number;
  /** False: the listener cannot be reached (the PC is off, or its app closed the invite). */
  reachable = true;
  /** Set: the QR carries this commitment instead of the nonce's. */
  commitmentInstead: string | null = null;
  /** Set: the listener reveals this instead of its nonce. */
  revealInstead: string | null = null;
  /** The phone the listener is bound to, with the hub that phone named. */
  bound: { phone: string; hubNodeId: string; hubNonce: string } | null = null;
  /** What the phone handed over; the PC's app then shows its "Join" screen. */
  taken: { joinToken: string; hubName: string } | null = null;
  /** What the app shows instead of "Join" when the token is for another hub (§5.4 step 6). */
  refusedOtherCloud = false;
  /** The messages the listener got, by type and phone. */
  readonly messages: string[] = [];
  /** The PC's clock, in milliseconds. */
  now: () => number;

  /** A PC whose invite expires 10 minutes after `now()`. */
  constructor(now: () => number) {
    this.now = now;
    this.expiresAt = Math.floor(now() / 1000) + 600;
  }

  /** The invite of the QR code: `p2pc_inv_…`. */
  invite(): string {
    const payload = {
      v: 1,
      l: this.listener,
      a: this.agent,
      r: this.relays,
      c: this.code,
      m: this.commitmentInstead ?? commitmentOf(this.nonce),
      e: this.expiresAt,
    };
    return `${INVITE_PREFIX}${base32Encode(new TextEncoder().encode(JSON.stringify(payload)))}`;
  }

  /** What the QR code encodes (§5.4 step 2). */
  link(origin = "https://app.example.com"): string {
    return `${origin}/invite#${this.invite()}`;
  }

  /** A message reaches the listener: it accepts no connection once it has taken a join token (§6.2). */
  #receive(type: string, phone: string, code: string): void {
    if (!this.reachable || this.taken !== null) throw new JoinError("unreachable");
    this.messages.push(`${type} from ${phone}`);
    if (this.now() >= this.expiresAt * 1000) throw new Refused("expired");
    if (code !== this.code) throw new Refused("invalid_code");
  }

  /** `InviteOpen` from `phone` (§5.4 step 4): the listener binds itself to the first phone and reveals its nonce. */
  open(phone: string, message: { code: string; hubNodeId: string; hubNonce: string }): string {
    this.#receive("InviteOpen", phone, message.code);
    const bound = this.bound;
    if (bound === null) {
      this.bound = { phone, hubNodeId: message.hubNodeId, hubNonce: message.hubNonce };
    } else if (bound.phone !== phone || bound.hubNodeId !== message.hubNodeId || bound.hubNonce !== message.hubNonce) {
      throw new Refused("already_open");
    }
    return this.revealInstead ?? this.nonce;
  }

  /** `Invite` from `phone` (§5.4 step 6): the listener takes one join token, for the hub of its `InviteOpen`. */
  take(phone: string, message: { code: string; joinToken: string; hubName: string }): void {
    this.#receive("Invite", phone, message.code);
    if (this.bound === null) throw new Refused("invalid_code");
    if (this.bound.phone !== phone) throw new Refused("already_open");
    if (hubOfToken(message.joinToken) !== this.bound.hubNodeId) {
      this.refusedOtherCloud = true;
      throw new Refused("hub_mismatch");
    }
    this.taken = { joinToken: message.joinToken, hubName: message.hubName };
  }
}

/** The stand-in for the hub phrase (§5.4 step 7): six words that depend on the hub, the listener and the code. */
export function hubPhraseOf(hubNodeId: string, pc: Pick<FakeNewPc, "listener" | "code">): string[] {
  const words = ["abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract"];
  const seed = createHash("sha256").update(hubNodeId).update(pc.listener).update(pc.code).digest();
  return Array.from({ length: 6 }, (_, i) => words[(seed[i] ?? 0) % words.length] ?? "abandon");
}

/** A join token of this fake: it names the hub it is for and the agent it is bound to. */
function tokenFor(hub: string, agent: string, serial: number): string {
  return `fakejoin.${hub}.${agent}.${serial}`;
}

function hubOfToken(token: string): string {
  return token.split(".")[1] ?? "";
}

interface JoinRow {
  id: string;
  /** The device that opened it. */
  device: string;
  listener: string;
  agent: string;
  commitment: string;
  hubNonce: string;
  state: JoinRequestState;
  /** On the hub's clock, in milliseconds. */
  createdAt: number;
}

function answer(status: number, body: unknown, contentType = "application/json"): HttpResponse {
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

function problem(status: number, code: string): HttpResponse {
  return answer(status, { type: "about:blank", title: code, status, code }, "application/problem+json");
}

function bodyOf(request: HttpRequest): Record<string, unknown> | null {
  try {
    const value: unknown = JSON.parse(new TextDecoder().decode(request.body ?? new Uint8Array()));
    const isObject = typeof value === "object" && value !== null && !Array.isArray(value);
    return isObject ? (value as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

/** The routes a test can make the hub refuse, whatever the request. */
export type JoinRoute = "create" | "reveal" | "state" | "token" | "withdraw";

/** A hub with join requests. Its `nodeId` is the hub NodeId that a join names to the new PC. */
export class InviteHub extends FakeHub {
  /** The hub's clock, in milliseconds. */
  now: () => number;
  /** The PCs whose invite listener can be dialled, by listener NodeId. */
  readonly pcs = new Map<string, FakeNewPc>();
  readonly joinRequests: JoinRow[] = [];
  /** False: the device was paired without the `nodes:invite` scope. */
  mayInvite = true;
  /** Set: the hub answers this on the route, whatever the request. */
  readonly refusals = new Map<JoinRoute, { status: number; code: string }>();
  /** Set: the hub nonce the hub answers, instead of 32 bytes it draws. */
  hubNonceInstead: string | null = null;
  /** Set: the join token names this hub instead of this one. */
  tokenHubInstead: string | null = null;
  /** The join tokens the hub handed out. */
  readonly tokens: string[] = [];
  #serial = 0;
  readonly #waiters: Array<() => void> = [];

  constructor(now: () => number) {
    super();
    this.now = now;
  }

  /** A PC that shows an invite, and whose listener this hub's phones can dial. */
  newPc(listener?: string): FakeNewPc {
    const pc = new FakeNewPc(() => this.now());
    if (listener !== undefined) pc.listener = listener;
    this.pcs.set(pc.listener, pc);
    return pc;
  }

  /** The join request that was opened last. */
  get lastRequest(): JoinRow | undefined {
    return this.joinRequests.at(-1);
  }

  #changed(): void {
    for (const wake of this.#waiters.splice(0)) wake();
  }

  /** Resolves when a join request changes, or when `wake` is called. */
  changed(): { promise: Promise<void>; wake(): void } {
    let wake = (): void => {};
    const promise = new Promise<void>((resolve) => {
      wake = resolve;
    });
    this.#waiters.push(wake);
    return { promise, wake };
  }

  #set(row: JoinRow, state: JoinRequestState): void {
    row.state = state;
    this.#changed();
  }

  /** "Approve" in the hub PC's app (§5.4 step 5): only a `pending` request that is not too old. */
  approve(row = this.lastRequest): boolean {
    if (row === undefined || row.state !== "pending" || this.now() - row.createdAt >= TTL_MS) return false;
    this.#set(row, "approved");
    return true;
  }

  /** "Reject" in the hub PC's app. */
  reject(row = this.lastRequest): void {
    if (row !== undefined) this.#set(row, "rejected");
  }

  /** The expiry sweep: the request is past its 15 minutes. */
  expire(row = this.lastRequest): void {
    if (row !== undefined) this.#set(row, "expired");
  }

  #open(rows: readonly JoinRow[]): number {
    return rows.filter((row) => ["awaiting_reveal", "pending", "approved"].includes(row.state)).length;
  }

  #info(row: JoinRow): unknown {
    return {
      id: row.id,
      requested_by: { kind: "device", id: this.devices.get(row.device)?.deviceId ?? "" },
      listener_node_id: row.listener,
      iroh_node_id: row.agent,
      approval_phrase: row.state === "awaiting_reveal" ? null : "abandon ability able about above absent",
      state: row.state,
      created_at: new Date(row.createdAt).toISOString(),
      expires_at: new Date(row.createdAt + TTL_MS).toISOString(),
    };
  }

  #create(device: string, request: HttpRequest): HttpResponse {
    if (!this.mayInvite) return problem(403, "forbidden");
    const body = bodyOf(request) ?? {};
    const { listener_node_id: listener, iroh_node_id: agent, listener_commitment: commitment } = body;
    const expires = typeof body.invite_expires_at === "string" ? Date.parse(body.invite_expires_at) : Number.NaN;
    const now = this.now();
    if (
      typeof listener !== "string" ||
      !HEX32.test(listener) ||
      typeof agent !== "string" ||
      !HEX32.test(agent) ||
      typeof commitment !== "string" ||
      !HEX32.test(commitment) ||
      !(expires > now && expires <= now + TTL_MS + SKEW_MS)
    ) {
      return problem(422, "invalid_join_request");
    }
    const mine = this.joinRequests.filter((row) => row.device === device);
    const lastHour = mine.filter((row) => now - row.createdAt < 60 * 60 * 1000);
    if (this.#open(this.joinRequests) >= 4 || this.#open(mine) >= 2 || lastHour.length >= 6) {
      return problem(429, "too_many_join_requests");
    }
    this.#serial += 1;
    const row: JoinRow = {
      id: `jr_${this.#serial}`,
      device,
      listener,
      agent,
      commitment,
      hubNonce: this.hubNonceInstead ?? this.#serial.toString(16).padStart(2, "0").repeat(32),
      state: "awaiting_reveal",
      createdAt: now,
    };
    this.joinRequests.push(row);
    this.#changed();
    return answer(201, {
      id: row.id,
      expires_at: new Date(row.createdAt + TTL_MS).toISOString(),
      hub_nonce: row.hubNonce,
    });
  }

  #reveal(row: JoinRow, request: HttpRequest): HttpResponse {
    const nonce = bodyOf(request)?.listener_nonce;
    if (typeof nonce !== "string" || !HEX32.test(nonce)) return problem(422, "validation_failed");
    if (row.state !== "awaiting_reveal" || this.now() - row.createdAt >= TTL_MS) {
      return problem(409, "join_request_closed");
    }
    if (commitmentOf(nonce) !== row.commitment) {
      // A nonce that does not match ends the request (§5.4 step 4).
      this.#set(row, "rejected");
      return problem(409, "join_request_closed");
    }
    this.#set(row, "pending");
    return answer(200, this.#info(row));
  }

  #token(row: JoinRow): HttpResponse {
    if (row.state !== "approved" || this.now() - row.createdAt >= TTL_MS) return problem(409, "join_request_closed");
    this.#set(row, "delivered");
    const token = tokenFor(this.tokenHubInstead ?? this.nodeId, row.agent, this.tokens.length + 1);
    this.tokens.push(token);
    return answer(200, { join_token: token, expires_at: new Date(this.now() + TTL_MS).toISOString() });
  }

  #withdraw(row: JoinRow): HttpResponse {
    if (row.state !== "awaiting_reveal" && row.state !== "pending") return problem(409, "join_request_closed");
    this.#set(row, "rejected");
    return answer(204, undefined);
  }

  #joinRoute(device: string, request: HttpRequest): HttpResponse | null {
    const route = /^\/v1\/nodes\/join-requests(?:\/([A-Za-z0-9_]+)(\/reveal|\/token)?)?$/.exec(request.path);
    if (route === null) return null;
    const [, id, action] = route;
    const refused = (name: JoinRoute): HttpResponse | null => {
      const refusal = this.refusals.get(name);
      return refusal === undefined ? null : problem(refusal.status, refusal.code);
    };
    if (id === undefined) {
      if (request.method !== "POST") return problem(405, "method_not_allowed");
      return refused("create") ?? this.#create(device, request);
    }
    // Only the device that opened a request sees it here: the hub PC's app is another principal.
    const row = this.joinRequests.find((candidate) => candidate.id === id && candidate.device === device);
    if (row === undefined) return problem(404, "not_found");
    if (action === "/reveal" && request.method === "POST") return refused("reveal") ?? this.#reveal(row, request);
    if (action === "/token" && request.method === "POST") return refused("token") ?? this.#token(row);
    if (action === undefined && request.method === "GET") return refused("state") ?? answer(200, this.#info(row));
    if (action === undefined && request.method === "DELETE") return refused("withdraw") ?? this.#withdraw(row);
    return problem(405, "method_not_allowed");
  }

  override serve(device: string, request: HttpRequest): HttpResponse {
    const response = this.#joinRoute(device, request);
    if (response === null) return super.serve(device, request);
    this.requests.push({ ...request, device });
    return response;
  }

  /** One call of the API as p2pc-device makes it: the answer's JSON, or the DeviceError of a failure. */
  async call(device: string, method: string, path: string, body?: unknown): Promise<Record<string, unknown>> {
    if (!this.reachable) throw new DeviceError("unreachable");
    if (this.devices.get(device)?.revoked !== false) throw new DeviceError("not_paired");
    const request: HttpRequest = { method, path };
    if (body !== undefined) {
      request.headers = [["content-type", "application/json"]];
      request.body = new TextEncoder().encode(JSON.stringify(body));
    }
    const response = this.serve(device, request);
    const text = new TextDecoder().decode(await response.bytes(ANSWER_LIMIT));
    let json: unknown = null;
    try {
      json = text === "" ? {} : JSON.parse(text);
    } catch {
      // Not JSON: an error below, or a protocol failure.
    }
    const fields = typeof json === "object" && json !== null ? (json as Record<string, unknown>) : null;
    if (response.status < 200 || response.status > 299) {
      throw new DeviceError("api", response.status, typeof fields?.code === "string" ? fields.code : "");
    }
    if (fields === null) throw new DeviceError("protocol");
    return fields;
  }

  override async join(device: string, invite: string): Promise<AssistedJoin> {
    const decoded = decodeInvite(invite);
    // p2pc-device refuses an invite that cannot be dialled: a browser reaches the listener through a relay only.
    if (!decoded.ok || decoded.invite.relays.length === 0) throw new JoinError("invalid_input", { field: "invite" });
    const created = await this.call(device, "POST", "/v1/nodes/join-requests", {
      listener_node_id: decoded.invite.listener,
      iroh_node_id: decoded.invite.agent,
      invite_expires_at: new Date(decoded.invite.expiresAt * 1000).toISOString(),
      listener_commitment: secretsOf(invite).commitment,
    });
    if (typeof created.id !== "string" || typeof created.hub_nonce !== "string" || !HEX32.test(created.hub_nonce)) {
      throw new DeviceError("protocol");
    }
    return new FakeJoin(this, device, {
      id: created.id,
      listener: decoded.invite.listener,
      code: secretsOf(invite).code,
      hubNonce: created.hub_nonce,
    });
  }
}

/** The steps of p2pc-device's `AssistedJoin`, against an `InviteHub` and its PCs. */
class FakeJoin implements AssistedJoin {
  readonly id: string;
  readonly hubPhrase: readonly string[];
  readonly #hub: InviteHub;
  readonly #device: string;
  readonly #listener: string;
  readonly #code: string;
  readonly #hubNonce: string;
  readonly #path: string;
  #listenerNonce: string | null = null;
  #revealed = false;
  #joinToken: string | null = null;
  #delivered = false;
  #closed = false;
  #wake: (() => void) | null = null;

  constructor(hub: InviteHub, device: string, join: { id: string; listener: string; code: string; hubNonce: string }) {
    this.#hub = hub;
    this.#device = device;
    this.id = join.id;
    this.#listener = join.listener;
    this.#code = join.code;
    this.#hubNonce = join.hubNonce;
    this.#path = `/v1/nodes/join-requests/${join.id}`;
    this.hubPhrase = hubPhraseOf(hub.nodeId, join);
  }

  #open(): void {
    if (this.#closed) throw new JoinError("closed");
  }

  /** The new PC, as the phone reaches it: one exchange, or the failure p2pc-device gives. */
  #ask<T>(exchange: (pc: FakeNewPc) => T): T {
    const pc = this.#hub.pcs.get(this.#listener);
    if (pc === undefined) throw new JoinError("unreachable");
    try {
      return exchange(pc);
    } catch (error) {
      throw error instanceof Refused ? new JoinError("refused", { reason: error.reason }) : error;
    }
  }

  async #state(): Promise<JoinRequestState> {
    const info = await this.#hub.call(this.#device, "GET", this.#path);
    return info.state as JoinRequestState;
  }

  async reveal(): Promise<void> {
    this.#open();
    if (this.#revealed) return;
    this.#listenerNonce ??= this.#ask((pc) =>
      pc.open(this.#device, { code: this.#code, hubNodeId: this.#hub.nodeId, hubNonce: this.#hubNonce }),
    );
    try {
      await this.#hub.call(this.#device, "POST", `${this.#path}/reveal`, { listener_nonce: this.#listenerNonce });
    } catch (error) {
      const closed = error instanceof DeviceError && error.status === 409 && error.apiCode === "join_request_closed";
      if (!closed) throw error;
      const state = await this.#state();
      if (state === "awaiting_reveal") throw new JoinError("request", { state: "expired" });
      if (state !== "pending" && state !== "approved") throw new JoinError("request", { state });
    }
    this.#revealed = true;
  }

  async approved(): Promise<void> {
    for (;;) {
      this.#open();
      const change = this.#hub.changed();
      this.#wake = change.wake;
      let state: JoinRequestState | null = null;
      try {
        state = await this.#state();
      } catch (error) {
        // p2pc-device goes on waiting while the hub cannot be reached.
        const waits = error instanceof DeviceError && ["unreachable", "timeout", "busy"].includes(error.code);
        if (!waits) throw error;
      }
      if (state === "approved") return;
      if (state !== null && state !== "pending") throw new JoinError("request", { state });
      await change.promise;
    }
  }

  async deliver(): Promise<void> {
    this.#open();
    if (this.#delivered) return;
    if (this.#joinToken === null) {
      const minted = await this.#hub.call(this.#device, "POST", `${this.#path}/token`);
      if (typeof minted.join_token !== "string") throw new DeviceError("protocol");
      this.#joinToken = minted.join_token;
    }
    const joinToken = this.#joinToken;
    try {
      this.#ask((pc) => pc.take(this.#device, { code: this.#code, joinToken, hubName: this.#hub.name }));
    } catch (error) {
      // The new PC will not take this token: there is nothing left to do with it.
      if (error instanceof JoinError && error.code === "refused") this.#joinToken = null;
      throw error;
    }
    this.#joinToken = null;
    this.#delivered = true;
  }

  async withdraw(): Promise<void> {
    await this.#hub.call(this.#device, "DELETE", this.#path);
  }

  close(): void {
    this.#closed = true;
    this.#wake?.();
  }
}
