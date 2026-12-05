// SPDX-License-Identifier: Apache-2.0
//
// The hub PC's side of adding a PC (H2 §5.4 step 5, §5.4 "Fallback", §5.5) over a device connection to the in-memory
// hub (testing/fake-hub.ts, add-pc/testing.ts).

import { beforeEach, describe, expect, it } from "vitest";

import { ApiError, HubAnswerError } from "../../cloud/api";
import { FakeHub, response } from "../../testing/fake-hub";
import type { DeviceConnection } from "../../transport/types";
import { Approvals } from "./approvals";
import {
  APPROVAL_PHRASE,
  FakeApprovals,
  NODE_PHRASE,
  device,
  joinRequest,
  minutesAgo,
  waitingNode,
} from "./testing";

const DEVICE_KEY = new Uint8Array(32).fill(7);

let hub: FakeHub;
let fake: FakeApprovals;
let connection: DeviceConnection;
let approvals: Approvals;

beforeEach(async () => {
  hub = new FakeHub();
  fake = new FakeApprovals(hub);
  hub.addDevice(DEVICE_KEY);
  connection = await hub.open(DEVICE_KEY, { nodeId: hub.nodeId, relays: hub.relays });
  approvals = new Approvals(connection);
});

describe("the join requests that wait for the owner (§5.4 step 5)", () => {
  it("lists those awaiting the reveal or pending, oldest first, with the approval phrase only once revealed", async () => {
    fake.requests.push(
      joinRequest({ id: "jrq_old", state: "expired", created_at: minutesAgo(90) }),
      joinRequest({ id: "jrq_a", state: "awaiting_reveal", approval_phrase: null, created_at: minutesAgo(5) }),
      joinRequest({ id: "jrq_b", state: "pending", created_at: minutesAgo(3) }),
      joinRequest({ id: "jrq_c", state: "approved", created_at: minutesAgo(2) }),
    );
    const open = await approvals.openJoinRequests();
    expect(open.map((r) => [r.id, r.state, r.approvalPhrase])).toEqual([
      ["jrq_a", "awaiting_reveal", null],
      ["jrq_b", "pending", APPROVAL_PHRASE],
    ]);
    expect(open[0]?.requestedBy).toEqual({ kind: "device", id: "dev_2" });
  });

  it("reads every page, and skips the pages of requests closed long ago on the next look", async () => {
    for (let i = 0; i < 150; i++) {
      fake.requests.push(joinRequest({ id: `jrq_${1000 + i}`, state: "delivered", created_at: minutesAgo(600 - i) }));
    }
    fake.requests.push(joinRequest({ id: "jrq_new", state: "pending" }));
    expect((await approvals.openJoinRequests()).map((r) => r.id)).toEqual(["jrq_new"]);
    expect(fake.askedFor("GET /v1/nodes/join-requests")).toEqual([
      "GET /v1/nodes/join-requests?limit=100",
      "GET /v1/nodes/join-requests?limit=100&cursor=100",
    ]);

    // The first page held only requests closed long ago: they never open again, and new ones come after them.
    fake.requests.push(joinRequest({ id: "jrq_newer", state: "awaiting_reveal", approval_phrase: null }));
    expect((await approvals.openJoinRequests()).map((r) => r.id)).toEqual(["jrq_new", "jrq_newer"]);
    expect(fake.askedFor("GET /v1/nodes/join-requests").slice(2)).toEqual([
      "GET /v1/nodes/join-requests?limit=100&cursor=100",
    ]);
  });

  it("keeps reading a page of requests that closed but were made recently", async () => {
    for (let i = 0; i < 150; i++) {
      // Made a minute ago: a request made in the same instant may still sort before the page's end.
      fake.requests.push(joinRequest({ id: `jrq_${1000 + i}`, state: "rejected", created_at: minutesAgo(1) }));
    }
    await approvals.openJoinRequests();
    await approvals.openJoinRequests();
    expect(fake.askedFor("GET /v1/nodes/join-requests")).toEqual([
      "GET /v1/nodes/join-requests?limit=100",
      "GET /v1/nodes/join-requests?limit=100&cursor=100",
      "GET /v1/nodes/join-requests?limit=100",
      "GET /v1/nodes/join-requests?limit=100&cursor=100",
    ]);
  });

  it("approves and rejects a request by the hub's routes", async () => {
    fake.requests.push(joinRequest({ id: "jrq_1" }), joinRequest({ id: "jrq_2" }));
    await approvals.approveRequest("jrq_1");
    await approvals.rejectRequest("jrq_2");
    expect(fake.asked.slice(-2)).toEqual(["POST /v1/nodes/join-requests/jrq_1/approve", "DELETE /v1/nodes/join-requests/jrq_2"]);
    expect(fake.requests.map((r) => r.state)).toEqual(["approved", "rejected"]);
  });

  it("says what the hub refused with: a closed request is join_request_closed", async () => {
    fake.requests.push(joinRequest({ id: "jrq_1", state: "awaiting_reveal", approval_phrase: null }));
    const refused = await approvals.approveRequest("jrq_1").catch((error: unknown) => error);
    expect(refused).toBeInstanceOf(ApiError);
    expect((refused as ApiError).status).toBe(409);
    expect((refused as ApiError).code).toBe("join_request_closed");
  });
});

describe("the nodes that wait for approval (§5.5)", () => {
  it("lists the pending ones with their node phrase, the principal that minted their token and their time", async () => {
    fake.nodes.push(
      waitingNode({ id: "node_ok", name: "office-pc", approval: undefined }),
      waitingNode({ id: "node_new", name: "new-pc", created_at: "2026-12-01T10:00:00Z" }),
    );
    expect(await approvals.waitingNodes()).toEqual([
      {
        id: "node_new",
        name: "new-pc",
        enrolledBy: { kind: "device", id: "dev_1" },
        createdAt: "2026-12-01T10:00:00Z",
        nodePhrase: NODE_PHRASE,
      },
    ]);
  });

  it("approves and removes a node by the hub's routes", async () => {
    fake.nodes.push(waitingNode({ id: "node_1" }), waitingNode({ id: "node_2" }));
    await approvals.approveNode("node_1");
    await approvals.removeNode("node_2");
    expect(fake.asked.slice(-2)).toEqual(["POST /v1/nodes/node_1/approve", "DELETE /v1/nodes/node_2"]);
    expect(await approvals.waitingNodes()).toEqual([]);
  });

  it("reads a node of H1, which no principal minted a token for", async () => {
    fake.nodes.push(waitingNode({ enrolled_by: null, node_phrase: undefined }));
    const [node] = await approvals.waitingNodes();
    expect([node?.enrolledBy, node?.nodePhrase]).toEqual([null, null]);
  });
});

describe("the devices that name where a request or an invite came from", () => {
  it("names each by its label and platform as the hub recorded them at pairing, and says which are revoked", async () => {
    fake.devices.push(
      device({ id: "dev_3", label: null, platform: "Android" }),
      device({ id: "dev_4", label: "Old phone", revoked_at: minutesAgo(60) }),
    );
    const devices = await approvals.devices();
    expect(devices.get("dev_2")).toEqual({ label: "Phone", platform: "iPhone", revoked: false });
    expect(devices.get("dev_3")).toEqual({ label: null, platform: "Android", revoked: false });
    expect(devices.get("dev_4")).toEqual({ label: "Old phone", platform: "iPhone", revoked: true });
  });
});

describe("Copy invite (§5.4 \"Fallback\")", () => {
  it("makes an invite text of 15 minutes whose node starts pending, unless it is pre-approved", async () => {
    const pending = await approvals.invite(false);
    const preApproved = await approvals.invite(true);
    expect(fake.tokenBodies).toEqual([{ ttl_s: 900 }, { ttl_s: 900, pre_approved: true }]);
    expect(pending.text).toBe("p2pc_join_EXAMPLE0NOT0A0REAL0TOKEN01"); // gitleaks:allow
    expect(preApproved.text).not.toBe(pending.text);
    expect(Date.parse(pending.expiresAt)).toBeGreaterThan(Date.now());
  });

  it("refuses an answer that holds no invite", async () => {
    hub.routes.unshift((request) =>
      request.path === "/v1/nodes/join-tokens" ? response(201, { id: "jtk_1", join_token: 7, expires_at: "x" }) : null,
    );
    await expect(approvals.invite(false)).rejects.toBeInstanceOf(HubAnswerError);
  });
});

describe("what goes to the hub", () => {
  it("reads every answer to its end, an empty one too, so that the app lets go of its stream", async () => {
    fake.requests.push(joinRequest({ id: "jrq_1" }));
    fake.nodes.push(waitingNode({ id: "node_1" }));
    const answers: Array<{ route: string; read: () => boolean }> = [];
    hub.routes.unshift((request) => {
      const answer = fake.serve(request);
      if (answer === null) return null;
      let read = false;
      answers.push({ route: `${request.method} ${request.path}`, read: () => read });
      return {
        ...answer,
        chunk: async () => {
          const piece = await answer.chunk();
          if (piece === null) read = true;
          return piece;
        },
        bytes: async (limit: number) => {
          const all = await answer.bytes(limit);
          read = true;
          return all;
        },
      };
    });
    await approvals.rejectRequest("jrq_1");
    await approvals.removeNode("node_1");
    await expect(approvals.approveRequest("jrq_1")).rejects.toBeInstanceOf(ApiError);
    await approvals.openJoinRequests();
    expect(answers.map((answer) => [answer.route, answer.read()])).toEqual([
      ["DELETE /v1/nodes/join-requests/jrq_1", true],
      ["DELETE /v1/nodes/node_1", true],
      ["POST /v1/nodes/join-requests/jrq_1/approve", true],
      ["GET /v1/nodes/join-requests?limit=100", true],
    ]);
  });

  it("puts into a path only an id of the hub's form", async () => {
    const before = hub.requests.length;
    for (const call of [
      () => approvals.approveRequest("../devices/dev_1"),
      () => approvals.rejectRequest("jrq_1?x=1"),
      () => approvals.approveNode(""),
      () => approvals.removeNode("node 1"),
    ]) {
      await expect(call()).rejects.toMatchObject({ status: 404 });
    }
    expect(hub.requests.length).toBe(before);
  });

  it("refuses a list whose fields are not of the types the page reads", async () => {
    fake.requests.push({ ...joinRequest(), state: 3 } as never);
    await expect(approvals.openJoinRequests()).rejects.toBeInstanceOf(HubAnswerError);
    fake.requests.length = 0;
    fake.nodes.push({ ...waitingNode(), node_phrase: ["blame"] } as never);
    await expect(approvals.waitingNodes()).rejects.toBeInstanceOf(HubAnswerError);
  });
});
