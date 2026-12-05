// SPDX-License-Identifier: Apache-2.0
// @vitest-environment happy-dom

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { page as invitePage } from "../pages/invite.page";
import { page as pairPage } from "../pages/pair.page";
import { HOSTILE, IPHONE, type MountOptions, type Mounted, mountApp } from "./harness";
import { holdPendingInvite, takePendingInvite } from "./pending";
import { type FakeNewPc, InviteHub, hubPhraseOf } from "./testing";

const NOW = 1_900_000_000_000;
/** §5.4 step 4, word for word. */
const APPROVE = "Approve the new PC in the P2PC app on your hub PC";
/** §5.4 step 7, word for word. */
const ALREADY_OPEN = "This PC is already talking to another phone: cancel on the PC and start again";

let now: number;
let hub: InviteHub;
let pc: FakeNewPc;
let app: Mounted;
let logged: string[];

async function open(options: Partial<MountOptions> = {}): Promise<Mounted> {
  app = await mountApp({
    hub,
    pages: { pair: { page: pairPage }, invite: { page: invitePage } },
    route: "/invite",
    ...options,
  });
  await app.until(() => app.root.querySelector("h1") !== null, "the invite page");
  return app;
}

/** The join requests and the calls about them that reached the hub. */
function sent(): string[] {
  return hub.requests.filter((r) => r.path.startsWith("/v1/nodes/")).map((r) => `${r.method} ${r.path}`);
}

function phrase(): string[] {
  return [...app.root.querySelectorAll(".phrase li")].map((word) => word.textContent ?? "");
}

/** Pastes the invite link and starts the join. */
function paste(text: string): void {
  app.type("Or paste the invite link", text);
  app.button("Add").click();
}

async function awaitingApproval(): Promise<void> {
  await app.until(() => app.text().includes(APPROVE), "the wait for the approval");
}

/** Everything the page must never show or log: the invite, its code, the listener nonce and the join token. */
function secrets(): string[] {
  return [pc.invite(), pc.code, pc.nonce, "fakejoin.", ...hub.tokens];
}

function expectNoSecret(): void {
  const shown = [app.held(), document.title, window.location.href, ...logged].join("\n");
  for (const secret of secrets()) expect(shown).not.toContain(secret);
}

beforeEach(() => {
  now = NOW;
  hub = new InviteHub(() => now);
  pc = hub.newPc();
  logged = [];
  for (const level of ["log", "info", "warn", "error", "debug"] as const) {
    vi.spyOn(console, level).mockImplementation((...parts: unknown[]) => void logged.push(parts.map(String).join(" ")));
  }
  delete (globalThis as { pwned?: unknown }).pwned;
});

afterEach(() => {
  app.unmount();
  holdPendingInvite(null);
  vi.restoreAllMocks();
});

describe("/invite on a paired phone", () => {
  it("takes the join from a pasted link to the hub phrase, through the approval on the hub PC", async () => {
    await open();
    paste(pc.link());
    await awaitingApproval();
    // Until the hub PC approves, the phone has nothing to check and nothing to hand over.
    expect(phrase()).toEqual([]);
    expect(pc.taken).toBeNull();
    expect(pc.bound).toEqual({ phone: app.phone, hubNodeId: hub.nodeId, hubNonce: hub.lastRequest?.hubNonce });

    expect(hub.approve()).toBe(true);
    await app.until(() => app.text().includes("Tap Join on the new PC only if"), "the hub phrase");

    expect(phrase()).toEqual(hubPhraseOf(hub.nodeId, pc));
    expect(app.text()).toContain("only if you approved this PC on your hub PC");
    expect(pc.taken).toEqual({ joinToken: hub.tokens[0], hubName: hub.name });
    expect(hub.lastRequest?.state).toBe("delivered");
    expectNoSecret();
  });

  it("asks before it sends an invite that a link carried", async () => {
    holdPendingInvite(pc.invite());
    await open();
    await app.until(() => app.has("Add this PC"), "the question");
    // A link can come from anywhere: nothing is sent, to the hub or to the PC, before the owner says so.
    expect(sent()).toEqual([]);
    expect(pc.messages).toEqual([]);
    expect(takePendingInvite()).toBeNull();

    app.button("Add this PC").click();
    await awaitingApproval();
    expect(sent().slice(0, 2)).toEqual(["POST /v1/nodes/join-requests", "POST /v1/nodes/join-requests/jr_1/reveal"]);
    expectNoSecret();
  });

  it("asks to add the PC to \"your cloud\" when nobody named the hub (§5.3 step 3)", async () => {
    hub.name = "";
    holdPendingInvite(pc.invite());
    await open();
    await app.until(() => app.has("Add this PC"), "the question");
    expect(app.root.querySelector("h1")?.textContent).toBe("Add a PC to your cloud?");
  });

  it("does not use an invite of a link that the owner turns down", async () => {
    holdPendingInvite(pc.invite());
    await open();
    await app.until(() => app.has("Add this PC"), "the question");
    app.button("Cancel").click();
    await app.until(() => app.has("Scan invite code"), "the start of the page");
    expect(sent()).toEqual([]);
    expect(pc.messages).toEqual([]);
  });

  it("scans the QR code on the new PC, and tells another QR code apart", async () => {
    await open();
    app.button("Scan invite code").click();
    await app.until(() => app.root.querySelector("video") !== null, "the camera");
    app.camera.codes.push("https://example.invalid/not-p2pc", hub.ticket());
    await app.until(() => app.text().includes("This QR code is not a P2PC invite."), "the other code");
    expect(sent()).toEqual([]);

    app.camera.codes.push(pc.link());
    await awaitingApproval();
    expect(app.camera.stopped).toEqual([true]);
    expect(app.root.querySelector("video")).toBeNull();
    expectNoSecret();
  });

  it("says what to do when the camera cannot be used, and stops it on cancel", async () => {
    await open();
    app.camera.deny = true;
    app.button("Scan invite code").click();
    await app.until(() => app.text().includes("Camera access was denied"), "the camera's refusal");
    expect(app.text()).toContain("paste the invite link instead");
    app.button("Cancel").click();
    await app.until(() => app.has("Scan invite code"), "the start of the page");

    app.camera.deny = false;
    app.button("Scan invite code").click();
    await app.until(() => app.camera.stopped.length === 1, "the camera");
    app.button("Cancel").click();
    await app.until(() => app.camera.stopped[0] === true, "the camera to stop");
  });

  it("refuses a pasted text that is not an invite, without sending anything", async () => {
    await open();
    for (const text of ["", "hello", hub.ticket(), "p2pc_inv_broken", "https://app.example.com/invite"]) {
      paste(text);
      await app.until(() => app.text().includes("This is not a P2PC invite link."), `the refusal of "${text}"`);
    }
    expect(sent()).toEqual([]);
    expect(pc.messages).toEqual([]);
  });

  it("gives the join up on Cancel: the request is withdrawn, and an approval after it mints nothing", async () => {
    await open();
    paste(pc.link());
    await awaitingApproval();
    app.button("Cancel").click();
    await app.until(() => hub.lastRequest?.state === "rejected", "the withdrawal");
    await app.until(() => app.has("Scan invite code"), "the start of the page");
    expect(sent().at(-1)).toBe("DELETE /v1/nodes/join-requests/jr_1");
    expect(hub.approve()).toBe(false);
    expect(hub.tokens).toEqual([]);
  });

  it("gives the join up when the page is left", async () => {
    await open();
    paste(pc.link());
    await awaitingApproval();
    app.router.navigate("/pair");
    await app.until(() => hub.lastRequest?.state === "rejected", "the withdrawal");
    expect(hub.tokens).toEqual([]);
  });

  it("tries a PC that could not be reached again on the same join request", async () => {
    pc.reachable = false;
    await open();
    paste(pc.link());
    await app.until(() => app.text().includes("The new PC could not be reached"), "the failure");
    expect(hub.lastRequest?.state).toBe("awaiting_reveal");
    pc.reachable = true;
    app.button("Try again").click();
    await awaitingApproval();
    expect(hub.joinRequests).toHaveLength(1);
  });

  it("shows the hub phrase when the PC did not confirm the hand-over, and tries it again", async () => {
    await open();
    paste(pc.link());
    await awaitingApproval();
    pc.reachable = false;
    hub.approve();
    await app.until(() => app.text().includes("did not confirm"), "the lost hand-over");
    expect(phrase()).toEqual(hubPhraseOf(hub.nodeId, pc));
    pc.reachable = true;
    app.button("Try again").click();
    await app.until(() => app.text().includes("Tap Join on the new PC only if"), "the hub phrase");
    expect(hub.tokens).toHaveLength(1);
    expectNoSecret();
  });

  it("starts again from a failure that cannot be tried again", async () => {
    await open();
    paste(pc.link());
    await awaitingApproval();
    hub.reject();
    await app.until(() => app.text().includes("rejected on your hub PC"), "the rejection");
    expect(app.has("Try again")).toBe(false);
    app.button("Start again").click();
    await app.until(() => app.has("Scan invite code"), "the start of the page");
  });

  it("says that the hub cannot be reached, and tries again", async () => {
    await open();
    hub.reachable = false;
    paste(pc.link());
    await app.until(() => app.text().includes("Your hub could not be reached"), "the failure");
    expect(pc.messages).toEqual([]);
    hub.reachable = true;
    app.button("Try again").click();
    await awaitingApproval();
  });

  it("keeps the markup of a hub's name as text", async () => {
    hub.name = HOSTILE;
    holdPendingInvite(pc.invite());
    await open();
    await app.until(() => app.has("Add this PC"), "the question");
    expect(app.text()).toContain(HOSTILE);
    app.button("Add this PC").click();
    await awaitingApproval();
    hub.approve();
    await app.until(() => app.text().includes("Tap Join on the new PC only if"), "the hub phrase");
    expect(app.root.querySelector("img, script, a[href^='javascript']")).toBeNull();
    expect((globalThis as { pwned?: unknown }).pwned).toBeUndefined();
  });
});

describe("/invite with a hostile hub or a hostile PC", () => {
  async function failure(text: string): Promise<void> {
    await app.until(() => app.text().includes(text), `the failure "${text}"`);
    // Nothing was handed over, and there are no words to compare.
    expect(pc.taken).toBeNull();
    expect(phrase()).toEqual([]);
    expectNoSecret();
  }

  it("a wrong commitment: the QR commits to another nonce than the PC reveals", async () => {
    pc.commitmentInstead = "ab".repeat(32);
    await open();
    paste(pc.link());
    await failure("does not match its QR code");
    expect(hub.lastRequest?.state).toBe("rejected");
    expect(hub.tokens).toEqual([]);
    expect(app.has("Try again")).toBe(false);
  });

  it("a reveal that does not match: the PC reveals another nonce than its QR committed to", async () => {
    pc.revealInstead = "cd".repeat(32);
    await open();
    paste(pc.link());
    await failure("does not match its QR code");
    expect(hub.lastRequest?.state).toBe("rejected");
    expect(hub.approve()).toBe(false);
    expect(hub.tokens).toEqual([]);
  });

  it("a request that is rejected on the hub before the PC's answer reaches it: the page claims no mismatch", async () => {
    // An admin rejects the request while the phone talks with the new PC.
    const reveal = pc.open.bind(pc);
    pc.open = (phone, message) => {
      hub.reject();
      return reveal(phone, message);
    };
    await open();
    paste(pc.link());
    // The hub answers the phone as for a reveal that does not match: the page names both.
    await failure("does not match its QR code, or the request was rejected on your hub");
    expect(hub.tokens).toEqual([]);
  });

  it("an invite that is over on the phone's clock alone is used: the hub's clock decides (§5.4 step 3)", async () => {
    // The clocks of the hub and of the new PC are years behind this phone's.
    now = Date.UTC(2020, 0, 1);
    pc = hub.newPc();
    expect(pc.expiresAt * 1000).toBeLessThan(Date.now());
    await open();
    paste(pc.link());
    await awaitingApproval();
    expect(hub.approve()).toBe(true);
    await app.until(() => app.text().includes("Tap Join on the new PC only if"), "the hub phrase");
    expect(phrase()).toEqual(hubPhraseOf(hub.nodeId, pc));
    expectNoSecret();
  });

  it("an expired invite that a link carried: the page asks, and the hub refuses it", async () => {
    holdPendingInvite(pc.invite());
    now = pc.expiresAt * 1000;
    await open();
    await app.until(() => app.has("Add this PC"), "the question");
    expect(sent()).toEqual([]);
    app.button("Add this PC").click();
    await failure("Your hub did not accept this invite");
    expect(sent()).toEqual(["POST /v1/nodes/join-requests"]);
    expect(hub.joinRequests).toEqual([]);
    expect(pc.messages).toEqual([]);
  });

  it("an expired invite on the hub's clock: the hub refuses, and the PC is never dialled", async () => {
    await open();
    hub.now = () => pc.expiresAt * 1000 + 1;
    paste(pc.link());
    await failure("Your hub did not accept this invite");
    expect(hub.joinRequests).toEqual([]);
    expect(pc.messages).toEqual([]);
  });

  it("an expired invite on the PC's clock: the PC refuses, and the request is withdrawn", async () => {
    await open();
    pc.now = () => pc.expiresAt * 1000;
    paste(pc.link());
    await failure("This invite expired");
    expect(hub.lastRequest?.state).toBe("rejected");
  });

  it("a PC that another phone reached first", async () => {
    pc.open("another phone", { code: pc.code, hubNodeId: "ff".repeat(32), hubNonce: "00".repeat(32) });
    await open();
    paste(pc.link());
    await failure(ALREADY_OPEN);
    expect(hub.lastRequest?.state).toBe("rejected");
  });

  it("a hub nonce that is not one", async () => {
    hub.hubNonceInstead = HOSTILE;
    await open();
    paste(pc.link());
    await failure("Adding the PC failed");
    expect(pc.messages).toEqual([]);
    expect((globalThis as { pwned?: unknown }).pwned).toBeUndefined();
  });

  it("a hub that hands over a join token for another cloud", async () => {
    hub.tokenHubInstead = "ff".repeat(32);
    await open();
    paste(pc.link());
    await awaitingApproval();
    hub.approve();
    await app.until(() => app.text().includes("for another cloud"), "the refusal of the PC");
    expect(pc.taken).toBeNull();
    expect(pc.refusedOtherCloud).toBe(true);
    expect(phrase()).toEqual([]);
    expect(app.has("Try again")).toBe(false);
    expectNoSecret();
  });

  it("a device that may not add a PC, and a hub with too many requests", async () => {
    hub.mayInvite = false;
    await open();
    paste(pc.link());
    await failure("This device is not allowed to add a PC");
    app.button("Start again").click();
    await app.until(() => app.has("Scan invite code"), "the start of the page");
    hub.mayInvite = true;
    hub.refusals.set("create", { status: 429, code: "too_many_join_requests" });
    paste(pc.link());
    await failure("Too many PCs are waiting");
    expect(app.has("Try again")).toBe(true);
  });

  it("an invite whose relay this copy of the web app may not use", async () => {
    pc.relays = ["https://relay.example.org/"];
    await open();
    paste(pc.link());
    await failure("uses a relay that this copy of the web app does not allow");
    expect(app.text()).toContain("P2PC_WEB_RELAYS");
    expect(sent()).toEqual([]);
    expect(pc.messages).toEqual([]);
  });

  it("a device that the hub revoked while it waited", async () => {
    await open();
    paste(pc.link());
    await awaitingApproval();
    for (const device of hub.devices.values()) device.revoked = true;
    hub.approve();
    await app.until(() => app.text().includes("no longer paired"), "the shell's banner");
    // The page points at the banner: starting again on the new PC would not help.
    expect(app.text()).toContain("A PC cannot be added right now");
    expect(app.text()).not.toContain("Adding the PC failed");
    expect(hub.tokens).toEqual([]);
    expect(pc.taken).toBeNull();
  });
});

describe("/invite in a browser that is not paired", () => {
  it("says to pair first, and drops the invite of the link", async () => {
    holdPendingInvite(pc.invite());
    await open({ paired: false });
    await app.until(() => app.text().includes("Pair this device first"), "the explanation");
    expect(app.has("Scan invite code")).toBe(false);
    expect(app.has("Add this PC")).toBe(false);
    expect(app.root.querySelector('a[href="#/pair"]')).not.toBeNull();
    expect(takePendingInvite()).toBeNull();
    expect(hub.requests).toEqual([]);
    expect(pc.messages).toEqual([]);
    expectNoSecret();
  });

  it("points an iPhone in a Safari tab to the app on its Home Screen", async () => {
    await open({ paired: false, userAgent: IPHONE });
    await app.until(() => app.text().includes("open it from there"), "the pointer to the Home Screen");
  });
});
