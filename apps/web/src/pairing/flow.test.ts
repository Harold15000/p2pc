// SPDX-License-Identifier: Apache-2.0

import { IDBFactory } from "fake-indexeddb";
import { beforeEach, describe, expect, it } from "vitest";

import { DeviceStore, type Loaded } from "../storage/keystore";
import { FakeHub, ticketFor } from "../testing/fake-hub";
import { type PairEnv, pairDevice } from "./flow";

const ALLOWED = ["https://relay.example.com"];
const DEVICE = { label: "iPhone (Safari)", platform: "iOS Safari" };

let hub: FakeHub;
let store: DeviceStore;
let events: string[];
let env: PairEnv;

beforeEach(async () => {
  hub = new FakeHub();
  store = await DeviceStore.open({ indexedDB: new IDBFactory(), crypto: globalThis.crypto, now: () => 1000 });
  events = [];
  env = {
    transport: hub,
    store,
    crypto: globalThis.crypto,
    allowedRelays: ALLOWED,
    persist: async () => {
      events.push("persist");
      return true;
    },
  };
});

async function stored(): Promise<Loaded> {
  return store.load();
}

describe("pairDevice (H2 §5.3)", () => {
  it("stores a new key before it dials, then records the hub's answer", async () => {
    let duringDial: Loaded | null = null;
    hub.duringPair = async () => {
      duringDial = await stored();
    };
    const outcome = await pairDevice(env, hub.ticket(), DEVICE);
    expect(outcome.kind).toBe("paired");

    // While the hub was being dialled, the key it received was already stored.
    const pending = duringDial as Loaded | null;
    if (pending?.kind !== "device") throw new Error("no record while dialling");
    expect(pending.record.state).toBe("pending");
    expect(await pending.deviceKey()).toEqual(hub.pairs[0]?.deviceKey);

    const done = await stored();
    if (done.kind !== "device") throw new Error(done.kind);
    expect(done.record.state).toBe("paired");
    expect(done.record.hub).toEqual({ nodeId: hub.nodeId, relays: hub.relays });
    expect(done.record.paired?.deviceId).toBe("dev_1");
    expect(done.record.paired?.hubName).toBe("Home");
    expect(done.record.paired?.scopes).toEqual(["templates:launch", "jobs:read"]);
  });

  it("sends the ticket, the label and the platform, and a 32-byte key from the CSPRNG", async () => {
    const ticket = hub.ticket();
    await pairDevice(env, ticket, DEVICE);
    const [sent] = hub.pairs;
    expect(sent?.ticket).toBe(ticket);
    expect(sent?.label).toBe("iPhone (Safari)");
    expect(sent?.platform).toBe("iOS Safari");
    expect(sent?.deviceKey).toHaveLength(32);
  });

  it("asks the browser to keep its storage before it stores the key", async () => {
    hub.duringPair = async () => {
      events.push("dial");
    };
    await pairDevice(env, hub.ticket(), DEVICE);
    expect(events).toEqual(["persist", "dial"]);
  });

  it("still pairs when the browser does not keep its storage", async () => {
    env.persist = async () => {
      throw new Error("not supported");
    };
    expect((await pairDevice(env, hub.ticket(), DEVICE)).kind).toBe("paired");
  });

  it("retries with the stored key after a failure, so a lost answer gets the same device (§5.2)", async () => {
    hub.reachable = false;
    expect(await pairDevice(env, hub.ticket(), DEVICE)).toEqual({ kind: "unreachable" });
    hub.reachable = true;
    expect((await pairDevice(env, hub.ticket(), DEVICE)).kind).toBe("paired");
    expect(hub.pairs).toHaveLength(2);
    expect(hub.pairs[1]?.deviceKey).toEqual(hub.pairs[0]?.deviceKey);
  });

  it("makes a new key for another hub", async () => {
    hub.reachable = false;
    await pairDevice(env, hub.ticket(), DEVICE);
    hub.reachable = true;
    hub.nodeId = "b".repeat(64);
    await pairDevice(env, hub.ticket(), DEVICE);
    expect(hub.pairs[1]?.deviceKey).not.toEqual(hub.pairs[0]?.deviceKey);
  });

  it("forgets the stored key when the hub refuses the ticket, so the next ticket gets a fresh one", async () => {
    hub.failPairWith = "invalid_ticket";
    expect(await pairDevice(env, hub.ticket(), DEVICE)).toEqual({ kind: "invalid_ticket" });
    expect(await stored()).toEqual({ kind: "none" });
  });

  it("keeps the stored key when the ticket expired while retrying", async () => {
    hub.failPairWith = "expired";
    expect(await pairDevice(env, hub.ticket(), DEVICE)).toEqual({ kind: "expired" });
    expect((await stored()).kind).toBe("device");
  });

  it("says what each other failure means", async () => {
    const cases = [
      ["hub_too_old", { kind: "hub_too_old" }],
      ["rate_limited", { kind: "busy" }],
      ["unreachable", { kind: "unreachable" }],
      ["protocol", { kind: "failed" }],
    ] as const;
    for (const [failure, outcome] of cases) {
      hub.failPairWith = failure;
      expect(await pairDevice(env, hub.ticket(), DEVICE), failure).toEqual(outcome);
    }
  });

  it("refuses a ticket that is not one, without storing or dialling", async () => {
    expect(await pairDevice(env, "p2pc_pair_!!", DEVICE)).toEqual({ kind: "invalid_ticket" });
    expect(hub.pairs).toHaveLength(0);
    expect(await stored()).toEqual({ kind: "none" });
  });

  it("refuses a ticket whose relays this build does not allow, without storing or dialling (§9.5)", async () => {
    const ticket = ticketFor(hub.nodeId, ["https://relay.example.com/", "https://other.example.net/"]);
    expect(await pairDevice(env, ticket, DEVICE)).toEqual({ kind: "relay_not_allowed" });
    expect(hub.pairs).toHaveLength(0);
    expect(await stored()).toEqual({ kind: "none" });
  });

  it("refuses a ticket without relays: a browser reaches the hub only through one", async () => {
    expect(await pairDevice(env, ticketFor(hub.nodeId, []), DEVICE)).toEqual({ kind: "relay_not_allowed" });
  });

  it("refuses a label the hub would refuse, without dialling", async () => {
    for (const label of ["", "   ", "a".repeat(129), `evil${String.fromCodePoint(0x202e)}`, `tab${String.fromCodePoint(9)}here`]) {
      expect(await pairDevice(env, hub.ticket(), { ...DEVICE, label }), label).toEqual({ kind: "invalid_label" });
    }
    expect(hub.pairs).toHaveLength(0);
  });

  it("does not replace a device that is already paired", async () => {
    await pairDevice(env, hub.ticket(), DEVICE);
    expect(await pairDevice(env, hub.ticket(), DEVICE)).toEqual({ kind: "already_paired", hubName: "Home" });
    expect(hub.pairs).toHaveLength(1);
  });

  it("overwrites the key bytes it held once it is done", async () => {
    const handed: Uint8Array[] = [];
    env.crypto = {
      getRandomValues<T extends ArrayBufferView | null>(array: T): T {
        globalThis.crypto.getRandomValues(array as unknown as Uint8Array<ArrayBuffer>);
        handed.push(array as unknown as Uint8Array);
        return array;
      },
    } as Crypto;
    await pairDevice(env, hub.ticket(), DEVICE);
    expect(handed).toHaveLength(1);
    expect(handed[0]?.every((b) => b === 0)).toBe(true);
  });
});
