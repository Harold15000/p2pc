// SPDX-License-Identifier: Apache-2.0
//
// The hub PC's side of adding a PC (H2 §5.4 step 5, §5.4 "Fallback: invite text", §5.5 "Node approval"), over the
// app's own device connection, the hub PC's `admin` device: the join requests that wait for the owner, the nodes that
// wait for approval, the devices that say where each came from, and the invite text of "Copy invite".
//
// It reads as cloud/api.ts does: the hub's answers carry text that others set (a device's label and platform, the name
// a node reported), which is data, shown as text; every body is read up to a limit and checked field by field, and an
// answer with a field of the wrong type is refused whole (HubAnswerError); an id goes into a path only if it has the
// hub's form.
//
// The hub lists join requests in creation order and keeps closed ones. A request is open for 15 minutes at most and
// never opens again once `rejected`, `expired` or `delivered`, and new requests come after the old ones: a page of
// requests closed long ago is read once, and later looks start after it.

import { ApiError, HubAnswerError, type Requester } from "../../cloud/api";
import { DeviceError, type HttpRequest, type HttpResponse } from "../../transport/types";

/** At most this much of one page of a list is read. */
const MAX_PAGE_BYTES = 4 * 1024 * 1024;
/** At most this much of one record. */
const MAX_ONE_BYTES = 256 * 1024;
/** At most this much of an error body is read for its code and detail. */
const MAX_PROBLEM_BYTES = 64 * 1024;
/** The largest page the hub serves. */
const PAGE = 100;
/** At most this many pages of a list are read in one look. */
const MAX_PAGES = 20;
/** A page of closed requests made longer ago than this is skipped by later looks. */
const SKIP_AFTER_MS = 60 * 60 * 1000;
/** The invite text's life (§5.4: 15 minutes, single use). */
const INVITE_TTL_S = 900;
/** An H1 join token is at most this long (p2pc-proto `MAX_JOIN_TOKEN_LEN`). */
const MAX_INVITE_LEN = 8192;

/** Ids as the hub makes them; anything else never goes into a path. */
const ID = /^[A-Za-z0-9_-]{1,128}$/;

/** Who made a request or an invite (H2 §5.5): a paired device or an API key. */
export type Principal = { kind: "device"; id: string } | { kind: "key"; id: string };

const JOIN_REQUEST_STATES = ["awaiting_reveal", "pending", "approved", "rejected", "expired", "delivered"] as const;
export type JoinRequestState = (typeof JOIN_REQUEST_STATES)[number];
const CLOSED: ReadonlySet<JoinRequestState> = new Set(["rejected", "expired", "delivered"]);

/** A join request (`GET /v1/nodes/join-requests`). */
export interface JoinRequest {
  id: string;
  state: JoinRequestState;
  /** `null` for a principal of a kind this window does not know. */
  requestedBy: Principal | null;
  createdAt: string;
  /** `null` while `awaiting_reveal`: the hub computes it only after the reveal (§5.4 step 4). */
  approvalPhrase: string | null;
}

/** A node that waits for approval (`approval: pending_approval`, §5.5). */
export interface WaitingNode {
  id: string;
  /** The name the hub derived from the hostname the node reported: whatever the node chose. */
  name: string;
  /** The principal that minted its join token, as the hub recorded it; `null` for a node of H1. */
  enrolledBy: Principal | null;
  createdAt: string;
  nodePhrase: string | null;
}

/** A device as the hub recorded it at pairing. */
export interface DeviceName {
  label: string | null;
  platform: string;
  /** The hub keeps revoked devices in its list. */
  revoked: boolean;
}

/** An invite text (a join token of 15 minutes, single use), returned once. */
export interface InviteText {
  text: string;
  expiresAt: string;
}

type Obj = Record<string, unknown>;

function fail(path: string, what: string): never {
  throw new HubAnswerError(`the hub's answer has ${what} at ${path}`);
}

function object(value: unknown, path: string): Obj {
  if (typeof value !== "object" || value === null || Array.isArray(value)) fail(path, "no object");
  return value as Obj;
}

function list(value: unknown, path: string): unknown[] {
  if (!Array.isArray(value)) fail(path, "no list");
  return value;
}

function text(o: Obj, key: string, path: string): string {
  const value = o[key];
  if (typeof value !== "string") fail(`${path}.${key}`, "no text");
  return value;
}

function optText(o: Obj, key: string, path: string): string | null {
  const value = o[key];
  if (value === undefined || value === null) return null;
  if (typeof value !== "string") fail(`${path}.${key}`, "no text");
  return value;
}

/** A principal; `null` when absent, or of a kind this window does not know. */
function principal(value: unknown, path: string): Principal | null {
  if (value === undefined || value === null) return null;
  const o = object(value, path);
  const kind = text(o, "kind", path);
  const id = text(o, "id", path);
  return kind === "device" || kind === "key" ? { kind, id } : null;
}

function readJoinRequest(value: unknown, path: string): JoinRequest {
  const o = object(value, path);
  const state = text(o, "state", path);
  if (!(JOIN_REQUEST_STATES as readonly string[]).includes(state)) fail(`${path}.state`, "an unknown value");
  return {
    id: text(o, "id", path),
    state: state as JoinRequestState,
    requestedBy: principal(o.requested_by, `${path}.requested_by`),
    createdAt: text(o, "created_at", path),
    approvalPhrase: optText(o, "approval_phrase", path),
  };
}

/** A node, and whether it waits for approval. */
function readNode(value: unknown, path: string): { node: WaitingNode; waiting: boolean } {
  const o = object(value, path);
  const approval = optText(o, "approval", path);
  return {
    node: {
      id: text(o, "id", path),
      name: text(o, "name", path),
      enrolledBy: principal(o.enrolled_by, `${path}.enrolled_by`),
      createdAt: text(o, "created_at", path),
      nodePhrase: optText(o, "node_phrase", path),
    },
    waiting: approval === "pending_approval",
  };
}

function readDevice(value: unknown, path: string): [string, DeviceName] {
  const o = object(value, path);
  return [
    text(o, "id", path),
    {
      label: optText(o, "label", path),
      platform: optText(o, "platform", path) ?? "",
      revoked: optText(o, "revoked_at", path) !== null,
    },
  ];
}

/** The body as JSON, read up to `limit` bytes. */
async function body(response: HttpResponse, limit: number): Promise<unknown> {
  let bytes: Uint8Array;
  try {
    bytes = await response.bytes(limit);
  } catch (error) {
    const tooLarge = error instanceof DeviceError && error.code === "too_large";
    throw tooLarge ? new HubAnswerError("the hub's answer is too large") : error;
  }
  try {
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    throw new HubAnswerError("the hub's answer is not JSON");
  }
}

/** The error the hub answered with: its code and detail when its body is a problem, else the status alone. */
async function apiError(response: HttpResponse): Promise<ApiError> {
  let code: string | null = null;
  let detail: string | null = null;
  try {
    const problem = object(await body(response, MAX_PROBLEM_BYTES), "problem");
    code = typeof problem.code === "string" ? problem.code : null;
    detail = typeof problem.detail === "string" ? problem.detail : null;
  } catch {
    // Not a problem body: the status says enough.
  }
  return new ApiError(response.status, code, detail);
}

/** `path` with the id, which must have the hub's form. */
function withId(template: (id: string) => string, id: string): string {
  if (!ID.test(id)) throw new ApiError(404, "not_found", null);
  return template(id);
}

export class Approvals {
  readonly #session: Requester;
  /** Where the next look at the join requests starts: after the pages of requests closed long ago. */
  #requestsFrom: string | null = null;

  constructor(session: Requester) {
    this.#session = session;
  }

  /**
   * Sends `request`; the body of a 2xx answer as JSON (none for `204`), or the hub's error. Every body is read to its
   * end, an empty one too: until then the answer holds one of the device connection's streams.
   */
  async #call(request: HttpRequest, limit: number): Promise<unknown> {
    const response = await this.#session.request(request);
    if (response.status < 200 || response.status > 299) throw await apiError(response);
    if (response.status === 204) {
      await response.bytes(MAX_PROBLEM_BYTES).catch(() => undefined);
      return undefined;
    }
    return await body(response, limit);
  }

  /** One page of the list at `path`: its items, and the cursor of the next page. */
  async #page(path: string, cursor: string | null): Promise<{ items: unknown[]; next: string | null }> {
    const query = new URLSearchParams({ limit: String(PAGE) });
    if (cursor !== null) query.set("cursor", cursor);
    const page = object(await this.#call({ method: "GET", path: `${path}?${query.toString()}` }, MAX_PAGE_BYTES), "answer");
    return { items: list(page.items, "items"), next: optText(page, "next_cursor", "answer") };
  }

  /** Every item of the list at `path`, at most MAX_PAGES pages of it. */
  async #all(path: string): Promise<unknown[]> {
    const items: unknown[] = [];
    let cursor: string | null = null;
    for (let read = 0; read < MAX_PAGES; read++) {
      const page = await this.#page(path, cursor);
      items.push(...page.items);
      if (page.next === null) break;
      cursor = page.next;
    }
    return items;
  }

  /** The join requests that wait for the owner (`awaiting_reveal` and `pending`), oldest first. */
  async openJoinRequests(): Promise<JoinRequest[]> {
    const open: JoinRequest[] = [];
    let cursor = this.#requestsFrom;
    // Every page read so far in this look held only requests closed long ago.
    let skippable = true;
    for (let read = 0; read < MAX_PAGES; read++) {
      const page = await this.#page("/v1/nodes/join-requests", cursor);
      const requests = page.items.map((item, i) => readJoinRequest(item, `items[${i}]`));
      open.push(...requests.filter((r) => r.state === "awaiting_reveal" || r.state === "pending"));
      skippable &&= page.next !== null && requests.length > 0 && requests.every((r) => closedLongAgo(r));
      if (skippable) this.#requestsFrom = page.next;
      if (page.next === null) break;
      cursor = page.next;
    }
    return open;
  }

  /** "Approve" (§5.4 step 5): records the owner's approval; the hub mints nothing yet. */
  async approveRequest(id: string): Promise<void> {
    await this.#call({ method: "POST", path: withId((i) => `/v1/nodes/join-requests/${i}/approve`, id) }, MAX_ONE_BYTES);
  }

  /** "Reject": the request ends with nothing minted. */
  async rejectRequest(id: string): Promise<void> {
    await this.#call({ method: "DELETE", path: withId((i) => `/v1/nodes/join-requests/${i}`, id) }, MAX_ONE_BYTES);
  }

  /** The nodes that wait for approval (§5.5), in enrollment order. */
  async waitingNodes(): Promise<WaitingNode[]> {
    const nodes = (await this.#all("/v1/nodes")).map((item, i) => readNode(item, `items[${i}]`));
    return nodes.filter((read) => read.waiting).map((read) => read.node);
  }

  /** "Approve" a node: from then on it gets work. */
  async approveNode(id: string): Promise<void> {
    await this.#call({ method: "POST", path: withId((i) => `/v1/nodes/${i}/approve`, id) }, MAX_ONE_BYTES);
  }

  /** "Remove" (H1's `DELETE /v1/nodes/{id}`): its NodeId is no longer enrolled. */
  async removeNode(id: string): Promise<void> {
    await this.#call({ method: "DELETE", path: withId((i) => `/v1/nodes/${i}`, id) }, MAX_ONE_BYTES);
  }

  /** The account's devices by id, as the hub recorded them at pairing. */
  async devices(): Promise<Map<string, DeviceName>> {
    return new Map((await this.#all("/v1/devices")).map((item, i) => readDevice(item, `items[${i}]`)));
  }

  /**
   * "Copy invite": a join token of 15 minutes, single use. Its node starts `pending_approval`, unless `preApproved`
   * (the hub PC's explicit, unchecked option): then it is created `approved` (§5.4, §5.5).
   */
  async invite(preApproved: boolean): Promise<InviteText> {
    const request = preApproved ? { ttl_s: INVITE_TTL_S, pre_approved: true } : { ttl_s: INVITE_TTL_S };
    const answer = await this.#call(
      {
        method: "POST",
        path: "/v1/nodes/join-tokens",
        headers: [["content-type", "application/json"]],
        body: new TextEncoder().encode(JSON.stringify(request)),
      },
      MAX_ONE_BYTES,
    );
    const o = object(answer, "answer");
    const token = text(o, "join_token", "answer");
    if (!token.startsWith("p2pc_join_") || token.length > MAX_INVITE_LEN) fail("answer.join_token", "no join token");
    return { text: token, expiresAt: text(o, "expires_at", "answer") };
  }
}

/** A request that never opens again, made long enough ago that no new request can sort before it. */
function closedLongAgo(request: JoinRequest): boolean {
  const made = Date.parse(request.createdAt);
  return CLOSED.has(request.state) && !Number.isNaN(made) && Date.now() - made > SKIP_AFTER_MS;
}
