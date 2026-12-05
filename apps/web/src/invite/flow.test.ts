// SPDX-License-Identifier: Apache-2.0

import { beforeEach, describe, expect, it } from "vitest";

import type { DeviceConnection } from "../transport/types";
import { type JoinEnv, JoinFlow, type JoinState, checkInvite } from "./flow";
import { decodeInvite } from "./invite";
import { type FakeNewPc, InviteHub } from "./testing";

const NOW = 1_900_000_000_000;
const ALLOWED = ["https://relay.example.com"];
const KEY = Uint8Array.from({ length: 32 }, (_, i) => i + 1);
const PHONE = Array.from(KEY, (b) => b.toString(16).padStart(2, "0")).join("");

let hub: InviteHub;
let pc: FakeNewPc;
let connection: DeviceConnection;
let env: JoinEnv;
let now: number;

beforeEach(async () => {
  now = NOW;
  hub = new InviteHub(() => now);
  pc = hub.newPc();
  hub.addDevice(KEY);
  connection = await hub.open(KEY, { nodeId: hub.nodeId, relays: [...hub.relays] });
  env = { join: (invite) => connection.join(invite), allowedRelays: ALLOWED };
});

interface Watcher {
  states: JoinState[];
  onState(state: JoinState): void;
  reached(kind: JoinState["kind"]): Promise<void>;
}

/** The states a flow went through, and a way to wait for one without a clock. */
function watch(): Watcher {
  const states: JoinState[] = [];
  let waiters: Array<{ kind: string; resolve(): void }> = [];
  return {
    states,
    onState(state) {
      states.push(state);
      const waiting = waiters;
      waiters = [];
      for (const waiter of waiting) {
        if (waiter.kind === state.kind) waiter.resolve();
        else waiters.push(waiter);
      }
    },
    reached(kind) {
      if (states.at(-1)?.kind === kind) return Promise.resolve();
      return new Promise((resolve) => waiters.push({ kind, resolve }));
    },
  };
}

function flowFor(text: string, watcher = watch()): { flow: JoinFlow; watcher: Watcher } {
  const checked = checkInvite(text, env);
  if (!checked.ok) throw new Error(checked.problem);
  return { flow: new JoinFlow(env, checked.invite, watcher.onState), watcher };
}

function sent(): string[] {
  return hub.requests.filter((r) => r.path !== "/v1/server").map((r) => `${r.method} ${r.path}`);
}

function bodyOf(index: number): unknown {
  const request = hub.requests.filter((r) => r.path !== "/v1/server")[index];
  return JSON.parse(new TextDecoder().decode(request?.body ?? new Uint8Array()));
}

/** Everything the phone must keep to itself: the invite, its code, the listener nonce and the join tokens. */
function secrets(): string[] {
  return [pc.invite(), pc.code, pc.nonce, "fakejoin.", ...hub.tokens];
}

describe("checkInvite", () => {
  it("accepts the invite of a QR code whose relay this build allows", () => {
    const checked = checkInvite(pc.invite(), env);
    expect(checked.ok).toBe(true);
    if (checked.ok) expect(checked.invite.listener).toBe(pc.listener);
  });

  it("refuses what is not an invite, and an invite that no relay leads to", () => {
    pc.relays = [];
    const noRelay = pc.invite();
    for (const text of ["", "hello", hub.ticket(), "p2pc_inv_broken", noRelay]) {
      expect(checkInvite(text, env), text).toEqual({ ok: false, problem: "not_an_invite" });
    }
  });

  it("refuses an invite whose listener is on a relay this build may not use (§9.5)", () => {
    pc.relays = ["https://relay.example.com/", "https://relay.example.org/"];
    expect(checkInvite(pc.invite(), env)).toEqual({ ok: false, problem: "relay_not_allowed" });
  });

  it("does not judge an invite's expiry: the hub does, with its own clock (§5.4 step 3)", () => {
    // Over on every clock there is.
    pc.expiresAt = 1;
    expect(checkInvite(pc.invite(), env).ok).toBe(true);
  });
});

describe("JoinFlow (the phone's side of §5.4)", () => {
  it("takes a join from the QR code to the hand-over, through the approval on the hub PC", async () => {
    const { flow, watcher } = flowFor(pc.invite());
    const run = flow.run();
    await watcher.reached("awaiting_approval");

    // Step 3: the join request carries the four values of the QR, and no secret.
    expect(sent().slice(0, 2)).toEqual(["POST /v1/nodes/join-requests", "POST /v1/nodes/join-requests/jr_1/reveal"]);
    const decoded = decodeInvite(pc.invite());
    expect(bodyOf(0)).toEqual({
      listener_node_id: pc.listener,
      iroh_node_id: pc.agent,
      invite_expires_at: new Date(pc.expiresAt * 1000).toISOString(),
      listener_commitment: expect.stringMatching(/^[0-9a-f]{64}$/),
    });
    expect(decoded.ok).toBe(true);
    // Step 4: the PC is bound to this phone, with this hub and the hub's nonce, and its nonce went to the hub.
    expect(pc.bound).toEqual({ phone: PHONE, hubNodeId: hub.nodeId, hubNonce: hub.lastRequest?.hubNonce });
    expect(bodyOf(1)).toEqual({ listener_nonce: pc.nonce });
    expect(hub.lastRequest?.state).toBe("pending");
    // Nothing is minted before the approval.
    expect(hub.tokens).toEqual([]);
    expect(pc.taken).toBeNull();

    expect(hub.approve()).toBe(true);
    const end = await run;

    expect(end.kind).toBe("done");
    expect(watcher.states.map((state) => state.kind)).toEqual([
      "requesting",
      "revealing",
      "awaiting_approval",
      "delivering",
      "done",
    ]);
    // Step 6: the token the hub minted once is the one the PC took, with the hub's name.
    expect(hub.tokens).toHaveLength(1);
    expect(pc.taken).toEqual({ joinToken: hub.tokens[0], hubName: "Home" });
    expect(hub.lastRequest?.state).toBe("delivered");
    expect(pc.messages).toEqual([`InviteOpen from ${PHONE}`, `Invite from ${PHONE}`]);
  });

  it("shows the hub phrase once the hub PC approved, and not before", async () => {
    const { flow, watcher } = flowFor(pc.invite());
    const run = flow.run();
    await watcher.reached("awaiting_approval");
    expect(JSON.stringify(watcher.states)).not.toContain("hubPhrase");
    hub.approve();
    const end = await run;
    if (end.kind !== "done") throw new Error(end.kind);
    expect(end.hubPhrase).toHaveLength(6);
    expect(watcher.states.find((state) => state.kind === "delivering")).toEqual({
      kind: "delivering",
      hubPhrase: end.hubPhrase,
    });
  });

  it("keeps the invite, its code, the nonce and the join token out of every state", async () => {
    const { flow, watcher } = flowFor(pc.invite());
    const run = flow.run();
    await watcher.reached("awaiting_approval");
    hub.approve();
    await run;
    const shown = JSON.stringify(watcher.states) + String(flow) + JSON.stringify(flow);
    for (const secret of secrets()) expect(shown).not.toContain(secret);
  });

  it("sends nothing to the new PC before the hub took the join request", async () => {
    hub.refusals.set("create", { status: 422, code: "invalid_join_request" });
    const { flow } = flowFor(pc.invite());
    expect(await flow.run()).toEqual({ kind: "failed", problem: "invite_refused", retry: false, hubPhrase: null });
    expect(pc.messages).toEqual([]);
    expect(pc.bound).toBeNull();
  });
});

describe("JoinFlow with a hostile hub or a hostile PC", () => {
  async function failedAt(text: string): Promise<JoinState> {
    const { flow } = flowFor(text);
    return flow.run();
  }

  it("a wrong commitment: the hub ends the request, and nothing is handed over", async () => {
    // The QR commits to another nonce than the one the PC's listener holds.
    pc.commitmentInstead = "ab".repeat(32);
    expect(await failedAt(pc.invite())).toEqual({ kind: "failed", problem: "ended_at_reveal", retry: false, hubPhrase: null });
    expect(hub.lastRequest?.state).toBe("rejected");
    expect(hub.tokens).toEqual([]);
    expect(pc.taken).toBeNull();
    // The request is over on the hub: the phone asks for no token, and withdraws nothing.
    expect(sent()).toEqual([
      "POST /v1/nodes/join-requests",
      "POST /v1/nodes/join-requests/jr_1/reveal",
      "GET /v1/nodes/join-requests/jr_1",
    ]);
  });

  it("a reveal that does not match: the PC reveals another nonce than its invite committed to", async () => {
    pc.revealInstead = "cd".repeat(32);
    expect(await failedAt(pc.invite())).toEqual({ kind: "failed", problem: "ended_at_reveal", retry: false, hubPhrase: null });
    expect(hub.lastRequest?.state).toBe("rejected");
    expect(hub.approve()).toBe(false);
    expect(hub.tokens).toEqual([]);
    expect(pc.taken).toBeNull();
    expect(pc.messages).toEqual([`InviteOpen from ${PHONE}`]);
  });

  it("a request that is rejected before the PC's nonce reaches the hub ends like a reveal that does not match", async () => {
    // An admin rejects the request (`DELETE /v1/nodes/join-requests/{id}`) while the phone talks with the new PC.
    // The hub then answers the reveal as it answers one that does not match: the phone cannot tell which it was.
    const reveal = pc.open.bind(pc);
    pc.open = (phone, message) => {
      hub.reject();
      return reveal(phone, message);
    };
    const end = await failedAt(pc.invite());
    expect(end).toEqual({ kind: "failed", problem: "ended_at_reveal", retry: false, hubPhrase: null });
    expect(hub.tokens).toEqual([]);
    expect(pc.taken).toBeNull();
    // The request is over on the hub: nothing is withdrawn.
    expect(sent().filter((line) => line.startsWith("DELETE"))).toEqual([]);
  });

  it("a hub that says the reveal does not match although it does", async () => {
    hub.refusals.set("reveal", { status: 409, code: "join_request_closed" });
    // The request is still `awaiting_reveal`: p2pc-device reads that as a request that is too old.
    const end = await failedAt(pc.invite());
    expect(end).toEqual({ kind: "failed", problem: "timed_out", retry: false, hubPhrase: null });
    expect(pc.taken).toBeNull();
  });

  it("an expired invite: it is sent, the hub's clock says so, and the new PC is never dialled", async () => {
    const text = pc.invite();
    now = pc.expiresAt * 1000 + 1;
    expect(await failedAt(text)).toEqual({ kind: "failed", problem: "invite_refused", retry: false, hubPhrase: null });
    expect(sent()).toEqual(["POST /v1/nodes/join-requests"]);
    expect(hub.joinRequests).toEqual([]);
    expect(pc.messages).toEqual([]);
  });

  it("an expired invite: an expiry further away than an invite lives is refused by the hub", async () => {
    pc.expiresAt = Math.floor(now / 1000) + 15 * 60 + 121;
    expect(await failedAt(pc.invite())).toEqual({
      kind: "failed",
      problem: "invite_refused",
      retry: false,
      hubPhrase: null,
    });
    expect(pc.messages).toEqual([]);
  });

  it("an expired invite: the new PC says so, and the request is withdrawn", async () => {
    const { flow } = flowFor(pc.invite());
    // The PC's clock is ahead: for it the invite is over, though the hub took the request.
    pc.now = () => pc.expiresAt * 1000;
    expect(await flow.run()).toEqual({ kind: "failed", problem: "expired", retry: false, hubPhrase: null });
    expect(hub.lastRequest?.state).toBe("rejected");
    expect(sent().at(-1)).toBe("DELETE /v1/nodes/join-requests/jr_1");
  });

  it("an invite that expires before its request is tried again is the hub's to refuse", async () => {
    hub.reachable = false;
    const { flow } = flowFor(pc.invite());
    expect(await flow.run()).toMatchObject({ kind: "failed", problem: "hub_unreachable", retry: true });
    hub.reachable = true;
    now = pc.expiresAt * 1000;
    expect(await flow.run()).toEqual({ kind: "failed", problem: "invite_refused", retry: false, hubPhrase: null });
    expect(hub.joinRequests).toEqual([]);
    expect(pc.messages).toEqual([]);
  });

  it("a hub nonce that is not one never reaches the new PC", async () => {
    hub.hubNonceInstead = "<script>alert(1)</script>";
    expect(await failedAt(pc.invite())).toEqual({ kind: "failed", problem: "failed", retry: false, hubPhrase: null });
    expect(pc.messages).toEqual([]);
  });

  it("a device that may not invite, and a hub with too many open requests", async () => {
    hub.mayInvite = false;
    const refused = await failedAt(pc.invite());
    expect(refused).toEqual({ kind: "failed", problem: "not_allowed", retry: false, hubPhrase: null });
    hub.mayInvite = true;
    hub.refusals.set("create", { status: 429, code: "too_many_join_requests" });
    expect(await failedAt(pc.invite())).toEqual({ kind: "failed", problem: "too_many", retry: true, hubPhrase: null });
  });

  it("the third open request of one device is refused by the hub's own limit, until one is given up", async () => {
    const first = flowFor(pc.invite());
    const second = flowFor(hub.newPc("ee".repeat(32)).invite());
    void first.flow.run();
    void second.flow.run();
    await first.watcher.reached("awaiting_approval");
    await second.watcher.reached("awaiting_approval");
    const third = flowFor(hub.newPc("dd".repeat(32)).invite());
    expect(await third.flow.run()).toEqual({ kind: "failed", problem: "too_many", retry: true, hubPhrase: null });
    // Cancelling withdraws the request, so the device has a free one again.
    await first.flow.cancel();
    const run = third.flow.run();
    await third.watcher.reached("awaiting_approval");
    await second.flow.cancel();
    await third.flow.cancel();
    expect((await run).kind).toBe("cancelled");
  });

  it("a PC that is already talking to another phone refuses, and the request is withdrawn", async () => {
    pc.open("another phone", { code: pc.code, hubNodeId: "ff".repeat(32), hubNonce: "00".repeat(32) });
    expect(await failedAt(pc.invite())).toEqual({
      kind: "failed",
      problem: "already_open",
      retry: false,
      hubPhrase: null,
    });
    expect(hub.lastRequest?.state).toBe("rejected");
    expect(pc.bound?.phone).toBe("another phone");
    expect(pc.taken).toBeNull();
  });

  it("a PC that cannot be reached can be tried again, on the same join request", async () => {
    pc.reachable = false;
    const { flow, watcher } = flowFor(pc.invite());
    expect(await flow.run()).toEqual({ kind: "failed", problem: "pc_unreachable", retry: true, hubPhrase: null });
    // The request stays open for the retry.
    expect(hub.lastRequest?.state).toBe("awaiting_reveal");
    pc.reachable = true;
    const run = flow.run();
    await watcher.reached("awaiting_approval");
    hub.approve();
    expect((await run).kind).toBe("done");
    expect(hub.joinRequests).toHaveLength(1);
  });

  it("a rejection on the hub PC ends the join, with nothing minted", async () => {
    const { flow, watcher } = flowFor(pc.invite());
    const run = flow.run();
    await watcher.reached("awaiting_approval");
    hub.reject();
    expect(await run).toEqual({ kind: "failed", problem: "rejected", retry: false, hubPhrase: null });
    expect(hub.tokens).toEqual([]);
    expect(sent().some((line) => line.startsWith("DELETE"))).toBe(false);
  });

  it("a request that nobody approves in time ends", async () => {
    const { flow, watcher } = flowFor(pc.invite());
    const run = flow.run();
    await watcher.reached("awaiting_approval");
    hub.expire();
    expect(await run).toEqual({ kind: "failed", problem: "timed_out", retry: false, hubPhrase: null });
  });

  it("a hub that hands over a token for another cloud: the PC refuses it, and the phone says so", async () => {
    hub.tokenHubInstead = "ff".repeat(32);
    const { flow, watcher } = flowFor(pc.invite());
    const run = flow.run();
    await watcher.reached("awaiting_approval");
    hub.approve();
    const end = await run;
    // The PC took nothing: there are no words to compare.
    expect(end).toEqual({ kind: "failed", problem: "other_cloud", retry: false, hubPhrase: null });
    expect(pc.taken).toBeNull();
    expect(pc.refusedOtherCloud).toBe(true);
  });

  it("a hub that no longer hands out the token after the approval", async () => {
    hub.refusals.set("token", { status: 409, code: "join_request_closed" });
    const { flow, watcher } = flowFor(pc.invite());
    const run = flow.run();
    await watcher.reached("awaiting_approval");
    hub.approve();
    expect(await run).toEqual({ kind: "failed", problem: "too_late", retry: false, hubPhrase: null });
    expect(pc.taken).toBeNull();
  });

  it("a hand-over that the PC did not confirm is tried again with the same token", async () => {
    const { flow, watcher } = flowFor(pc.invite());
    const run = flow.run();
    await watcher.reached("awaiting_approval");
    pc.reachable = false;
    hub.approve();
    const failed = await run;
    expect(failed).toMatchObject({ kind: "failed", problem: "unconfirmed", retry: true });
    // The hub phrase is on the phone: the PC may have the token although its answer was lost.
    if (failed.kind === "failed") expect(failed.hubPhrase).toHaveLength(6);
    pc.reachable = true;
    expect((await flow.run()).kind).toBe("done");
    expect(hub.tokens).toHaveLength(1);
    expect(pc.taken?.joinToken).toBe(hub.tokens[0]);
    expect(sent().filter((line) => line.endsWith("/token"))).toHaveLength(1);
  });

  it("a hub that cannot be reached when the request is made can be tried again", async () => {
    hub.reachable = false;
    const { flow, watcher } = flowFor(pc.invite());
    expect(await flow.run()).toEqual({ kind: "failed", problem: "hub_unreachable", retry: true, hubPhrase: null });
    hub.reachable = true;
    const run = flow.run();
    await watcher.reached("awaiting_approval");
    hub.approve();
    expect((await run).kind).toBe("done");
  });

  it("a device that the hub no longer knows ends the join, and the shell's banner says why", async () => {
    const { flow, watcher } = flowFor(pc.invite());
    const run = flow.run();
    await watcher.reached("awaiting_approval");
    for (const device of hub.devices.values()) device.revoked = true;
    hub.approve();
    expect(await run).toEqual({ kind: "failed", problem: "blocked", retry: false, hubPhrase: null });
    expect(hub.tokens).toEqual([]);
  });
});

describe("JoinFlow.cancel", () => {
  it("ends the wait for the approval and withdraws the request", async () => {
    const { flow, watcher } = flowFor(pc.invite());
    const run = flow.run();
    await watcher.reached("awaiting_approval");
    await flow.cancel();
    expect((await run).kind).toBe("cancelled");
    expect(hub.lastRequest?.state).toBe("rejected");
    expect(sent().at(-1)).toBe("DELETE /v1/nodes/join-requests/jr_1");
    // An approval that comes after it mints nothing.
    expect(hub.approve()).toBe(false);
    expect(hub.tokens).toEqual([]);
  });

  it("withdraws a request that was still on its way when the user gave up", async () => {
    let release = (): void => {};
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    env = {
      ...env,
      join: async (invite) => {
        await gate;
        return connection.join(invite);
      },
    };
    const { flow, watcher } = flowFor(pc.invite());
    const run = flow.run();
    await watcher.reached("requesting");
    const cancelled = flow.cancel();
    release();
    await cancelled;
    expect((await run).kind).toBe("cancelled");
    expect(hub.lastRequest?.state).toBe("rejected");
    expect(pc.messages).toEqual([]);
  });

  it("withdraws the request of a step that could be tried again", async () => {
    pc.reachable = false;
    const { flow } = flowFor(pc.invite());
    await flow.run();
    await flow.cancel();
    expect(flow.state.kind).toBe("cancelled");
    expect(hub.lastRequest?.state).toBe("rejected");
  });

  it.each(["reveal", "approved", "deliver"] as const)(
    "says nothing more, and takes no further step, when it is given up in the turn in which %s ends",
    async (last) => {
      const steps = ["reveal", "approved", "deliver"] as const;
      const calls: string[] = [];
      let cancelling: Promise<void> | undefined;
      env = {
        ...env,
        join: async (invite) => {
          const join = await connection.join(invite);
          for (const step of steps) {
            const take = join[step].bind(join);
            join[step] = async () => {
              calls.push(step);
              await take();
              // The step is over, and the flow has not gone on yet: its `await` resumes a turn later.
              if (step === last) cancelling = flow.cancel();
            };
          }
          return join;
        },
      };
      const { flow, watcher } = flowFor(pc.invite());
      const run = flow.run();
      if (last !== "reveal") {
        await watcher.reached("awaiting_approval");
        hub.approve();
      }
      expect(await run).toEqual({ kind: "cancelled" });
      await cancelling;
      expect(flow.state).toEqual({ kind: "cancelled" });
      expect(watcher.states.at(-1)).toEqual({ kind: "cancelled" });
      // No step is asked for on a join that was given up.
      expect(calls).toEqual(steps.slice(0, steps.indexOf(last) + 1));
      // What the step did stands: only a hand-over that had ended gave the new PC a token.
      expect(hub.tokens).toHaveLength(last === "deliver" ? 1 : 0);
      expect(pc.taken === null).toBe(last !== "deliver");
    },
  );

  it("changes nothing once the join is done, and runs nothing after it", async () => {
    const { flow, watcher } = flowFor(pc.invite());
    const run = flow.run();
    await watcher.reached("awaiting_approval");
    hub.approve();
    await run;
    const before = sent().length;
    await flow.cancel();
    expect(flow.state.kind).toBe("done");
    expect(sent()).toHaveLength(before);
    expect((await flow.run()).kind).toBe("done");
    expect(sent()).toHaveLength(before);
  });
});
