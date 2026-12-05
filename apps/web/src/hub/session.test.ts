// SPDX-License-Identifier: Apache-2.0

import { IDBFactory } from "fake-indexeddb";
import { beforeEach, describe, expect, it } from "vitest";

import { DeviceStore } from "../storage/keystore";
import { FakeHub } from "../testing/fake-hub";
import { type AssistedJoin, DeviceError, type HttpResponse, JoinError } from "../transport/types";
import { HubSession, SessionBlocked, type SessionEnv, serverOf } from "./session";

const BUILD = { webVersion: "0.2.0", minHubVersion: "0.2.0" };
const ALLOWED = ["https://relay.example.com", "https://*.relay.example.net"];

let hub: FakeHub;
let idb: IDBFactory;
let store: DeviceStore;
let env: SessionEnv;

/** Pairs a device with the fake hub and returns a session over it. */
async function session(): Promise<HubSession> {
  const key = Uint8Array.from({ length: 32 }, (_, i) => i + 1);
  await store.savePending(key, { nodeId: hub.nodeId, relays: [...hub.relays] }, { label: "Phone", platform: "Test" });
  const paired = await hub.pair({ deviceKey: key, ticket: hub.ticket(), label: "Phone", platform: "Test" });
  await store.markPaired({ ...paired });
  return HubSession.start(env);
}

function paths(): string[] {
  return hub.requests.map((r) => `${r.method} ${r.path}`);
}

beforeEach(async () => {
  hub = new FakeHub();
  idb = new IDBFactory();
  store = await DeviceStore.open({ indexedDB: idb, crypto: globalThis.crypto, now: () => 1000 });
  env = { transport: hub, store, build: BUILD, allowedRelays: ALLOWED };
});

describe("HubSession", () => {
  it("is online with the hub's answer to GET /v1/server", async () => {
    const s = await session();
    const state = await s.refresh();
    expect(state.kind).toBe("online");
    if (state.kind !== "online") return;
    expect(state.server.version).toBe("0.2.0");
    expect(state.server.hubName).toBe("Home");
    expect(paths()).toEqual(["GET /v1/server"]);
  });

  it("sends requests once online", async () => {
    const s = await session();
    const response = await s.request({ method: "GET", path: "/v1/jobs" });
    expect(response.status).toBe(404);
    expect(paths()).toEqual(["GET /v1/server", "GET /v1/jobs"]);
  });

  it("sends nothing but GET /v1/server to a hub below the build's min_hub_version (§14.3)", async () => {
    hub.version = "0.1.0";
    const s = await session();
    expect(await s.refresh()).toMatchObject({ kind: "hub_too_old", minHubVersion: "0.2.0" });
    await expect(s.request({ method: "GET", path: "/v1/jobs" })).rejects.toBeInstanceOf(SessionBlocked);
    await expect(s.request({ method: "DELETE", path: "/v1/devices/dev_1" })).rejects.toBeInstanceOf(SessionBlocked);
    expect(paths().every((p) => p === "GET /v1/server")).toBe(true);
  });

  it("blocks requests when the hub needs a newer web app (§14.3)", async () => {
    hub.minWebVersion = "0.3.0";
    const s = await session();
    expect(await s.refresh()).toMatchObject({ kind: "web_too_old", minWebVersion: "0.3.0" });
    await expect(s.request({ method: "GET", path: "/v1/jobs" })).rejects.toBeInstanceOf(SessionBlocked);
  });

  it("stores the hub's new relays when this build allows them (§10.2)", async () => {
    const s = await session();
    hub.relays = ["https://eu.relay.example.net/"];
    await s.refresh();
    const loaded = await store.load();
    if (loaded.kind !== "device") throw new Error(loaded.kind);
    expect(loaded.record.hub.relays).toEqual(["https://eu.relay.example.net/"]);
    expect(s.state).toMatchObject({ kind: "online", relaysRefused: false });
  });

  it("keeps the relays it has, and says so, when the hub moves to relays this build does not allow", async () => {
    const s = await session();
    hub.relays = ["https://relay.example.com/", "https://relay.elsewhere.example/"];
    await s.refresh();
    const loaded = await store.load();
    if (loaded.kind !== "device") throw new Error(loaded.kind);
    expect(loaded.record.hub.relays).toEqual(["https://relay.example.com/"]);
    expect(s.state).toMatchObject({ kind: "online", relaysRefused: true });
  });

  it("ends for good when the hub says the device is not paired", async () => {
    const s = await session();
    for (const device of hub.devices.values()) device.revoked = true;
    expect(await s.refresh()).toEqual({ kind: "not_paired" });
    await expect(s.request({ method: "GET", path: "/v1/jobs" })).rejects.toBeInstanceOf(SessionBlocked);
  });

  it("is offline while the hub cannot be reached, and online again once it can", async () => {
    const s = await session();
    hub.reachable = false;
    expect(await s.refresh()).toEqual({ kind: "offline", reason: "unreachable" });
    hub.reachable = true;
    expect((await s.refresh()).kind).toBe("online");
  });

  it("tells subscribers when the state changes, and only then", async () => {
    const s = await session();
    hub.reachable = false;
    const seen: string[] = [];
    s.subscribe((state) => seen.push(state.kind));
    await s.refresh();
    await s.refresh();
    hub.reachable = true;
    await s.refresh();
    await s.refresh();
    expect(seen).toEqual(["offline", "online"]);
  });

  it("stays online when the hub refuses a service port, which is the hub's answer (§7.4)", async () => {
    const s = await session();
    await s.refresh();
    hub.ports = async () => {
      throw new DeviceError("api", 409, "service_not_ready");
    };
    const seen: string[] = [];
    s.subscribe((state) => seen.push(state.kind));
    await expect(s.openPort("job_1", 11434, false)).rejects.toMatchObject({ code: "api", apiCode: "service_not_ready" });
    expect(s.state.kind).toBe("online");
    expect(seen).toEqual([]);
  });

  it("is offline when a service port fails because the hub cannot be reached", async () => {
    const s = await session();
    await s.refresh();
    hub.ports = async () => {
      throw new DeviceError("timeout");
    };
    await expect(s.openPort("job_1", 11434, false)).rejects.toMatchObject({ code: "timeout" });
    expect(s.state).toEqual({ kind: "offline", reason: "timeout" });
  });

  it("knows the device it runs for", async () => {
    const s = await session();
    expect(s.device.paired?.deviceId).toBe("dev_1");
    expect(s.device.label).toBe("Phone");
  });
});

describe("HubSession.forget ('Forget this cloud', §9.2)", () => {
  it("revokes the device on the hub, then wipes the browser's storage", async () => {
    const s = await session();
    await s.refresh();
    expect(await s.forget()).toBe("forgotten");
    expect(paths()).toContain("DELETE /v1/devices/dev_1");
    expect([...hub.devices.values()][0]?.revoked).toBe(true);
    expect((await idb.databases()).map((db) => db.name)).not.toContain("p2pc");
  });

  it("wipes nothing when the hub cannot be told, so the user can choose", async () => {
    const s = await session();
    hub.reachable = false;
    expect(await s.forget()).toBe("unreachable");
    expect((await store.load()).kind).toBe("device");
    await s.forgetLocally();
    expect((await idb.databases()).map((db) => db.name)).not.toContain("p2pc");
  });

  it("does not ask a hub that is too old, which gets nothing but GET /v1/server", async () => {
    hub.version = "0.1.0";
    const s = await session();
    await s.refresh();
    expect(await s.forget()).toBe("blocked");
    expect(paths().every((p) => p === "GET /v1/server")).toBe(true);
  });

  it("says when the hub keeps its last admin device (409 last_admin_device), and wipes nothing", async () => {
    const s = await session();
    hub.revokeProblem = { status: 409, code: "last_admin_device" };
    expect(await s.forget()).toBe("refused");
    expect((await store.load()).kind).toBe("device");
  });

  it.each([
    [500, "internal"],
    [401, "unauthorized"],
    [409, "conflict"],
    [404, "unknown_route"],
  ])("wipes nothing when the hub answers %i %s, and says it failed", async (status, code) => {
    const s = await session();
    hub.revokeProblem = { status, code };
    expect(await s.forget()).toBe("failed");
    expect((await store.load()).kind).toBe("device");
  });

  it("counts 404 not_found as forgotten: the hub no longer knows this device", async () => {
    const s = await session();
    hub.revokeProblem = { status: 404, code: "not_found" };
    expect(await s.forget()).toBe("forgotten");
    expect((await idb.databases()).map((db) => db.name)).not.toContain("p2pc");
  });

  it("only wipes a device the hub no longer knows", async () => {
    const s = await session();
    for (const device of hub.devices.values()) device.revoked = true;
    await s.refresh();
    expect(await s.forget()).toBe("forgotten");
    expect((await idb.databases()).map((db) => db.name)).not.toContain("p2pc");
  });
});

describe("serverOf", () => {
  it("is the hub's last answer in every state that has one", () => {
    const server = new FakeHub().serverInfo();
    expect(serverOf({ kind: "online", server, relaysRefused: false })).toBe(server);
    expect(serverOf({ kind: "hub_too_old", server, minHubVersion: "9.0.0" })).toBe(server);
    expect(serverOf({ kind: "web_too_old", server, minWebVersion: "9.0.0" })).toBe(server);
    expect(serverOf({ kind: "connecting" })).toBeNull();
    expect(serverOf({ kind: "offline", reason: "timeout" })).toBeNull();
    expect(serverOf({ kind: "not_paired" })).toBeNull();
    expect(serverOf(null)).toBeNull();
  });
});

describe("HubSession.join (the phone's side of an invite, §5.4)", () => {
  const INVITE = "p2pc_inv_made_up"; // gitleaks:allow

  /** A hub whose joins the test decides. */
  class JoiningHub extends FakeHub {
    readonly joins: string[] = [];
    failJoinWith: Error | null = null;

    override async join(_device: string, invite: string): Promise<AssistedJoin> {
      this.joins.push(invite);
      if (this.failJoinWith !== null) throw this.failJoinWith;
      const step = async (): Promise<void> => {};
      return {
        id: "jr_1",
        hubPhrase: ["abandon", "ability", "able", "about", "above", "absent"],
        reveal: step,
        approved: step,
        deliver: step,
        withdraw: step,
        close: () => {},
      };
    }
  }

  let joining: JoiningHub;

  beforeEach(() => {
    joining = new JoiningHub();
    hub = joining;
    env = { ...env, transport: joining };
  });

  it("starts a join on the device connection once the hub is one this build may talk to", async () => {
    const s = await session();
    const join = await s.join(INVITE);
    expect(join.id).toBe("jr_1");
    expect(joining.joins).toEqual([INVITE]);
    expect(s.state.kind).toBe("online");
  });

  it("starts no join with a hub that is too old, or that wants a newer web app (§14.3)", async () => {
    joining.version = "0.1.0";
    const old = await session();
    await expect(old.join(INVITE)).rejects.toBeInstanceOf(SessionBlocked);
    joining.version = "0.2.0";
    joining.minWebVersion = "0.3.0";
    await expect(old.join(INVITE)).rejects.toBeInstanceOf(SessionBlocked);
    expect(joining.joins).toEqual([]);
  });

  it("stays online when the hub refuses the join request: a refusal is an answer", async () => {
    const s = await session();
    joining.failJoinWith = new DeviceError("api", 429, "too_many_join_requests");
    await expect(s.join(INVITE)).rejects.toBe(joining.failJoinWith);
    expect(s.state.kind).toBe("online");
    joining.failJoinWith = new JoinError("invalid_input", { field: "invite" });
    await expect(s.join(INVITE)).rejects.toBe(joining.failJoinWith);
    expect(s.state.kind).toBe("online");
  });

  it("is offline when the join request did not reach the hub, and not paired when the hub says so", async () => {
    const s = await session();
    joining.failJoinWith = new DeviceError("timeout");
    await expect(s.join(INVITE)).rejects.toBe(joining.failJoinWith);
    expect(s.state).toEqual({ kind: "offline", reason: "timeout" });
    joining.failJoinWith = new DeviceError("not_paired");
    await expect(s.join(INVITE)).rejects.toBe(joining.failJoinWith);
    expect(s.state).toEqual({ kind: "not_paired" });
  });
});

describe("HubSession.upload (a blob's body in pieces, §7.5)", () => {
  const PIECES = [Uint8Array.of(1, 2, 3), Uint8Array.of(4, 5)];

  it("sends the body piece by piece, and the hub gets it whole with its length", async () => {
    const s = await session();
    const upload = await s.upload({ path: "/v1/blobs", headers: [["x-p2pc-sha256", "ab"]], length: 5 });
    for (const piece of PIECES) expect(await upload.write(piece)).toBe(true);
    // The body is out: the request takes no more.
    expect(await upload.write(Uint8Array.of(6))).toBe(false);
    expect((await upload.response()).status).toBe(404);
    const sent = hub.requests.at(-1);
    expect(sent).toMatchObject({ method: "POST", path: "/v1/blobs" });
    expect(sent?.headers).toEqual([
      ["x-p2pc-sha256", "ab"],
      ["content-length", "5"],
    ]);
    expect(sent?.body).toEqual(Uint8Array.of(1, 2, 3, 4, 5));
    expect(s.state.kind).toBe("online");
  });

  it("starts no upload with a hub that is too old, or that cannot be reached", async () => {
    hub.version = "0.1.0";
    const s = await session();
    await expect(s.upload({ path: "/v1/blobs", length: 1 })).rejects.toBeInstanceOf(SessionBlocked);
    hub.version = "0.2.0";
    hub.reachable = false;
    await expect(s.upload({ path: "/v1/blobs", length: 1 })).rejects.toBeInstanceOf(SessionBlocked);
    expect(s.state).toEqual({ kind: "offline", reason: "unreachable" });
    expect(paths().filter((path) => path.startsWith("POST"))).toEqual([]);
  });

  it("gives the hub's answer at once when the hub refuses before it reads the body", async () => {
    class Full extends FakeHub {
      override uploadRefusal(): HttpResponse {
        return {
          status: 507,
          headers: [],
          chunk: async () => null,
          bytes: async () => new Uint8Array(),
        };
      }
    }
    hub = new Full();
    env = { ...env, transport: hub };
    const s = await session();
    const upload = await s.upload({ path: "/v1/blobs", length: 5 });
    expect((await upload.response()).status).toBe(507);
    expect(await upload.write(PIECES[0] ?? new Uint8Array())).toBe(false);
    expect(paths().filter((path) => path.startsWith("POST"))).toEqual([]);
  });

  it("fails an upload whose connection breaks, and one that is given up, without a whole body at the hub", async () => {
    const s = await session();
    const broken = await s.upload({ path: "/v1/blobs", length: 5 });
    expect(await broken.write(PIECES[0] ?? new Uint8Array())).toBe(true);
    hub.reachable = false;
    expect(await broken.write(PIECES[1] ?? new Uint8Array())).toBe(false);
    await expect(broken.response()).rejects.toEqual(new DeviceError("unreachable"));

    hub.reachable = true;
    const givenUp = await s.upload({ path: "/v1/blobs", length: 5 });
    expect(await givenUp.write(PIECES[0] ?? new Uint8Array())).toBe(true);
    givenUp.abort();
    expect(await givenUp.write(PIECES[1] ?? new Uint8Array())).toBe(false);
    await expect(givenUp.response()).rejects.toEqual(new DeviceError("request_body"));

    const tooLong = await s.upload({ path: "/v1/blobs", length: 2 });
    expect(await tooLong.write(PIECES[0] ?? new Uint8Array())).toBe(false);
    await expect(tooLong.response()).rejects.toEqual(new DeviceError("request_body"));
    expect(paths().filter((path) => path.startsWith("POST"))).toEqual([]);
  });

  it("lets a test look at an upload while it runs", async () => {
    const seen: number[] = [];
    hub.duringUpload = async (received) => void seen.push(received);
    const s = await session();
    const upload = await s.upload({ path: "/v1/blobs", length: 5 });
    for (const piece of PIECES) await upload.write(piece);
    expect(seen).toEqual([3, 5]);
  });
});
