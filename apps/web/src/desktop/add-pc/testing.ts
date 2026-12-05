// SPDX-License-Identifier: Apache-2.0
//
// The hub's join requests, nodes, devices and join tokens (H2 §5.4, §5.5, §7.3) for the in-memory hub of the tests
// (testing/fake-hub.ts), in the hub's own JSON, as the hub PC's `admin` device sees them: `GET /v1/nodes/join-requests`,
// its `approve` and `DELETE`, `GET /v1/nodes`, a node's `approve` and `DELETE`, `GET /v1/devices` and
// `POST /v1/nodes/join-tokens`. Lists are served in pages, in creation order, as the hub does. Tests set the rows and
// read what was asked.

import { type NodeJson, cpuNode } from "../../testing/fake-cloud";
import { type FakeHub, problem, response } from "../../testing/fake-hub";
import type { HttpRequest, HttpResponse } from "../../transport/types";

export interface PrincipalJson {
  kind: string;
  id: string;
}

export interface JoinRequestJson {
  id: string;
  requested_by: PrincipalJson;
  listener_node_id: string;
  iroh_node_id: string;
  state: string;
  created_at: string;
  expires_at: string;
  approval_phrase: string | null;
}

export interface DeviceJson {
  id: string;
  label: string | null;
  platform: string;
  scopes: string[];
  created_at: string;
  paired_by: PrincipalJson;
  /** Revoked rows are kept. */
  revoked_at?: string | null;
}

export type WaitingNodeJson = NodeJson & { enrolled_by?: PrincipalJson | null };

/** The approval phrase and the node phrase of SI-H2-16's vectors. */
export const APPROVAL_PHRASE = "proof cheese clay parrot treat dove";
export const NODE_PHRASE = "blame swim enroll fire wagon custom";

/** `minutes` minutes before now (after it, when negative), as the hub writes a time. */
export function minutesAgo(minutes: number): string {
  return new Date(Date.now() - minutes * 60_000).toISOString();
}

/** A `pending` join request of the owner's phone, made three minutes ago, with its approval phrase. */
export function joinRequest(overrides: Partial<JoinRequestJson> = {}): JoinRequestJson {
  return {
    id: "jrq_1",
    requested_by: { kind: "device", id: "dev_2" },
    // NodeIds of the example, not keys of anything.
    listener_node_id: "22".repeat(32), // gitleaks:allow
    iroh_node_id: "33".repeat(32), // gitleaks:allow
    state: "pending",
    created_at: minutesAgo(3),
    expires_at: minutesAgo(-12),
    approval_phrase: APPROVAL_PHRASE,
    ...overrides,
  };
}

/** The owner's phone, as the hub recorded it at pairing. */
export function device(overrides: Partial<DeviceJson> = {}): DeviceJson {
  return {
    id: "dev_2",
    label: "Phone",
    platform: "iPhone",
    scopes: ["templates:launch", "jobs:read", "nodes:invite"],
    created_at: minutesAgo(24 * 60),
    paired_by: { kind: "device", id: "dev_1" },
    ...overrides,
  };
}

/** A node that joined two minutes ago with the hub PC's invite text, waiting for approval. */
export function waitingNode(overrides: Partial<WaitingNodeJson> = {}): WaitingNodeJson {
  return {
    ...cpuNode({ id: "node_new", name: "new-pc" }),
    approval: "pending_approval",
    node_phrase: NODE_PHRASE,
    enrolled_by: { kind: "device", id: "dev_1" },
    created_at: minutesAgo(2),
    ...overrides,
  };
}

function json(request: HttpRequest): unknown {
  return request.body === undefined ? undefined : JSON.parse(new TextDecoder().decode(request.body));
}

/** One page of `rows`, as the hub serves a list: `limit` (at most 100) after the `cursor`, here a row's index. */
function page(rows: readonly unknown[], query: URLSearchParams): HttpResponse {
  const limit = Number(query.get("limit") ?? "50");
  const from = Number(query.get("cursor") ?? "0");
  if (!Number.isInteger(limit) || limit < 1 || limit > 100 || !Number.isInteger(from) || from < 0) {
    return problem(422, "invalid_query");
  }
  const next = from + limit < rows.length ? String(from + limit) : null;
  return response(200, { items: rows.slice(from, from + limit), next_cursor: next });
}

export class FakeApprovals {
  /** In creation order, as the hub keeps them: closed ones too. */
  readonly requests: JoinRequestJson[] = [];
  readonly nodes: WaitingNodeJson[] = [];
  readonly devices: DeviceJson[] = [device(), device({ id: "dev_1", label: "Hub PC", platform: "Windows" })];
  /** Every request this fake answered, as `METHOD path?query`. */
  readonly asked: string[] = [];
  /** The body of every `POST /v1/nodes/join-tokens`. */
  readonly tokenBodies: unknown[] = [];
  #tokens = 0;

  constructor(hub: FakeHub) {
    hub.routes.push((request) => this.serve(request));
  }

  serve(request: HttpRequest): HttpResponse | null {
    const url = new URL(request.path, "http://hub.example.invalid");
    const path = url.pathname;
    const route = `${request.method} ${path}`;
    if (route === "GET /v1/nodes/join-requests") return this.#asked(request, page(this.requests, url.searchParams));
    if (route === "GET /v1/nodes") return this.#asked(request, page(this.nodes, url.searchParams));
    if (route === "GET /v1/devices") return this.#asked(request, page(this.devices, url.searchParams));
    if (route === "POST /v1/nodes/join-tokens") return this.#asked(request, this.#token(json(request)));
    const approveRequest = /^\/v1\/nodes\/join-requests\/([^/]+)\/approve$/.exec(path);
    if (request.method === "POST" && approveRequest !== null) {
      return this.#asked(request, this.#approveRequest(approveRequest[1] ?? ""));
    }
    const oneRequest = /^\/v1\/nodes\/join-requests\/([^/]+)$/.exec(path);
    if (request.method === "DELETE" && oneRequest !== null) {
      return this.#asked(request, this.#rejectRequest(oneRequest[1] ?? ""));
    }
    const approveNode = /^\/v1\/nodes\/([^/]+)\/approve$/.exec(path);
    if (request.method === "POST" && approveNode !== null) {
      return this.#asked(request, this.#approveNode(approveNode[1] ?? ""));
    }
    const oneNode = /^\/v1\/nodes\/([^/]+)$/.exec(path);
    if (request.method === "DELETE" && oneNode !== null) return this.#asked(request, this.#removeNode(oneNode[1] ?? ""));
    return null;
  }

  /** The requests this fake answered for `route` (`METHOD path`), with their query. */
  askedFor(route: string): string[] {
    return this.asked.filter((asked) => asked === route || asked.startsWith(`${route}?`));
  }

  #asked(request: HttpRequest, answer: HttpResponse): HttpResponse {
    this.asked.push(`${request.method} ${request.path}`);
    return answer;
  }

  #approveRequest(id: string): HttpResponse {
    const row = this.requests.find((r) => r.id === id);
    if (row === undefined) return problem(404, "not_found");
    if (row.state !== "pending") return problem(409, "join_request_closed");
    row.state = "approved";
    return response(200, row);
  }

  #rejectRequest(id: string): HttpResponse {
    const row = this.requests.find((r) => r.id === id);
    if (row === undefined) return problem(404, "not_found");
    if (row.state !== "awaiting_reveal" && row.state !== "pending" && row.state !== "rejected") {
      return problem(409, "join_request_closed");
    }
    row.state = "rejected";
    return response(204, undefined);
  }

  #approveNode(id: string): HttpResponse {
    const node = this.nodes.find((n) => n.id === id);
    if (node === undefined) return problem(404, "not_found");
    delete node.approval;
    return response(200, node);
  }

  #removeNode(id: string): HttpResponse {
    const at = this.nodes.findIndex((n) => n.id === id);
    if (at < 0) return problem(404, "not_found");
    this.nodes.splice(at, 1);
    return response(204, undefined);
  }

  #token(body: unknown): HttpResponse {
    this.tokenBodies.push(body);
    this.#tokens += 1;
    return response(201, {
      id: `jtk_${this.#tokens}`,
      join_token: `p2pc_join_EXAMPLE0NOT0A0REAL0TOKEN0${this.#tokens}`, // gitleaks:allow
      expires_at: minutesAgo(-15),
    });
  }
}
