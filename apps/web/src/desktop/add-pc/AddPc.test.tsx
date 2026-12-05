// SPDX-License-Identifier: Apache-2.0
// @vitest-environment happy-dom
//
// "Add a PC" in the desktop app's window (H2 §5.4 step 5, §5.4 "Fallback: invite text", §5.5): on the hub PC, the
// join requests and the PCs that wait for the owner's approval, and "Copy invite" with its "Pre-approve" option; on
// any other PC, only where PCs are approved. Over the app's commands (testing/fake-app.ts) and the app's own device
// connection to the in-memory hub (testing/fake-hub.ts, add-pc/testing.ts).

import { h, render } from "preact";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { HashRouter } from "../../shell/router";
import { buttonIn, buttonsIn, settle, until } from "../../testing/dom-wait";
import { FakeApp, HOSTILE, ManualTicks, statusView } from "../../testing/fake-app";
import { FakeHub } from "../../testing/fake-hub";
import type { DeviceConnection } from "../../transport/types";
import type { DesktopServices } from "../context";
import { DesktopApp } from "../DesktopApp";
import {
  ADD_PC_HOW,
  ADD_PC_ON_HUB,
  APPROVE_ONLY_IF_SAME,
  INVITE_COPIED,
  INVITE_NOT_COPIED,
  INVITE_PRE_APPROVED,
  INVITE_TITLE,
  INVITE_WAITS,
  JOIN_REQUEST_TITLE,
  NODE_APPROVED,
  NODE_REMOVED,
  NOTHING_WAITING,
  NO_NODE_PHRASE,
  PRE_APPROVE,
  REQUEST_APPROVED,
  REQUEST_REJECTED,
  WAITING_FOR_WORDS,
  askedAgo,
  inviteMadeBy,
  joinedAgo,
  nodeWaiting,
  requestFrom,
} from "../messages";
import { NativeApp } from "../native";
import { DESKTOP_PAGES } from "../page-modules";
import { ADD_PC_POLL_MS } from "./add-pc.page";
import {
  APPROVAL_PHRASE,
  FakeApprovals,
  type JoinRequestJson,
  NODE_PHRASE,
  device,
  joinRequest,
  minutesAgo,
  waitingNode,
} from "./testing";

const DEVICE_KEY = new Uint8Array(32).fill(9);
/** The fake hub's first invite text. */
const FIRST_INVITE = "p2pc_join_EXAMPLE0NOT0A0REAL0TOKEN01"; // gitleaks:allow
const UNREACHABLE = "Your hub cannot be reached right now.";

let app: FakeApp;
let ticks: ManualTicks;
let hub: FakeHub;
let fake: FakeApprovals;
let router: HashRouter;
let root: HTMLElement;
/** The device connections the page opened. */
let opened: DeviceConnection[];
/** What went to the clipboard. */
let copied: string[];
let clipboardRefuses: boolean;

beforeEach(() => {
  app = new FakeApp();
  app.status = statusView({ role: "hub" });
  ticks = new ManualTicks();
  hub = new FakeHub();
  fake = new FakeApprovals(hub);
  hub.addDevice(DEVICE_KEY);
  opened = [];
  copied = [];
  clipboardRefuses = false;
  Object.defineProperty(navigator, "clipboard", {
    configurable: true,
    value: {
      writeText: async (text: string): Promise<void> => {
        if (clipboardRefuses) throw new DOMException("refused", "NotAllowedError");
        copied.push(text);
      },
    },
  });
  location.hash = "#/add-pc";
  router = new HashRouter(window);
  root = document.createElement("div");
  document.body.append(root);
});

afterEach(() => {
  render(null, root);
  root.remove();
  delete (navigator as { clipboard?: unknown }).clipboard;
  delete (globalThis as { pwned?: unknown }).pwned;
});

function mount(): void {
  const services: DesktopServices = {
    native: new NativeApp(app.invoke),
    device: async () => {
      const connection = await hub.open(DEVICE_KEY, { nodeId: hub.nodeId, relays: hub.relays });
      opened.push(connection);
      return connection;
    },
    router,
    pages: DESKTOP_PAGES,
    every: ticks.every,
    onFocus: () => () => {},
  };
  render(h(DesktopApp, { services }), root);
}

function text(): string {
  return root.textContent ?? "";
}

async function shows(words: string): Promise<void> {
  await until(() => text().includes(words), words, root);
}

async function gone(words: string): Promise<void> {
  await until(() => !text().includes(words), `no more: ${words}`, root);
}

/** The one card of the page that holds `words`. */
function card(words: string): HTMLElement {
  const found = [...root.querySelectorAll(".cards > li")].filter((li) => li.textContent?.includes(words));
  if (found.length !== 1) throw new Error(`${found.length} cards with "${words}" in: ${text()}`);
  return found[0] as HTMLElement;
}

/** The check phrase shown in `scope`, word by word as on screen; `null`: none. */
function phraseIn(scope: ParentNode): string | null {
  const list = scope.querySelector("ol.phrase");
  return list === null ? null : [...list.querySelectorAll("li")].map((li) => li.textContent).join(" ");
}

function checkbox(label: string): HTMLInputElement {
  const found = [...root.querySelectorAll("label")].find((l) => l.textContent?.trim() === label);
  const input = found?.querySelector("input");
  if (input === null || input === undefined) throw new Error(`no checkbox "${label}" in: ${text()}`);
  return input;
}

function inviteField(): HTMLTextAreaElement {
  const field = root.querySelector("textarea");
  if (field === null) throw new Error(`no invite in: ${text()}`);
  return field;
}

/** The page asks the hub again (Preact runs effects after the paint: the poll is set a turn after the page). */
async function nextLook(): Promise<void> {
  await until(() => ticks.count(ADD_PC_POLL_MS) === 1, "the page's poll", root);
  ticks.fire(ADD_PC_POLL_MS);
}

describe("join requests on the hub PC (§5.4 step 5)", () => {
  it("shows a pending request with its device as recorded at pairing, its time and the approval phrase, and approves it", async () => {
    fake.requests.push(joinRequest({ id: "jrq_1" }));
    mount();
    await shows(JOIN_REQUEST_TITLE);
    const request = card(JOIN_REQUEST_TITLE);
    expect(request.textContent).toContain(requestFrom("Phone (iPhone)"));
    expect(request.textContent).toContain(askedAgo("3 minutes ago"));
    expect(phraseIn(request)).toBe(APPROVAL_PHRASE);
    expect(request.textContent).toContain(APPROVE_ONLY_IF_SAME);

    buttonIn(request, "Approve").click();
    await shows(REQUEST_APPROVED);
    expect(fake.requests[0]?.state).toBe("approved");
    expect(fake.askedFor("POST /v1/nodes/join-requests/jrq_1/approve")).toHaveLength(1);
    await gone(JOIN_REQUEST_TITLE);
    expect(text()).toContain(NOTHING_WAITING);
  });

  it("shows a request still awaiting the reveal with no phrase and no Approve, and Reject refuses it", async () => {
    fake.requests.push(joinRequest({ id: "jrq_1", state: "awaiting_reveal", approval_phrase: null }));
    mount();
    await shows(WAITING_FOR_WORDS);
    const request = card(JOIN_REQUEST_TITLE);
    expect(phraseIn(request)).toBeNull();
    expect(buttonsIn(request, "Approve")).toHaveLength(0);

    buttonIn(request, "Reject").click();
    await shows(REQUEST_REJECTED);
    expect(fake.requests[0]?.state).toBe("rejected");
    expect(fake.askedFor("DELETE /v1/nodes/join-requests/jrq_1")).toHaveLength(1);
    await gone(JOIN_REQUEST_TITLE);
  });

  it("offers no Approve for a pending request that came without its phrase", async () => {
    fake.requests.push(joinRequest({ approval_phrase: null }));
    mount();
    await shows(WAITING_FOR_WORDS);
    expect(buttonsIn(card(JOIN_REQUEST_TITLE), "Approve")).toHaveLength(0);
  });

  it("says why the hub refused a request that closed meanwhile, and reads the list again", async () => {
    fake.requests.push(joinRequest({ id: "jrq_1" }));
    mount();
    await shows(JOIN_REQUEST_TITLE);
    // Its 15 minutes end on the hub while the page shows it.
    (fake.requests[0] as JoinRequestJson).state = "expired";
    buttonIn(card(JOIN_REQUEST_TITLE), "Approve").click();
    await shows("This request is closed: start again on the new PC.");
    await gone(JOIN_REQUEST_TITLE);
    expect(text()).not.toContain(REQUEST_APPROVED);
  });
});

describe("PCs waiting for approval on the hub PC (§5.5)", () => {
  it("shows each with the principal that made its invite, its time and the node phrase; Approve and Remove", async () => {
    fake.nodes.push(
      waitingNode({ id: "node_ok", name: "office-pc", approval: undefined }),
      waitingNode({ id: "node_a", name: "study-pc" }),
      waitingNode({
        id: "node_b",
        name: "attic-pc",
        enrolled_by: { kind: "device", id: "dev_3" },
        created_at: minutesAgo(125),
      }),
    );
    fake.devices.push(device({ id: "dev_3", label: "Laptop", platform: "Linux" }));
    mount();
    await shows(nodeWaiting("study-pc"));
    // An approved PC does not wait.
    expect(text()).not.toContain("office-pc");
    const study = card(nodeWaiting("study-pc"));
    expect(study.textContent).toContain(inviteMadeBy("Hub PC (Windows)"));
    expect(study.textContent).toContain(joinedAgo("2 minutes ago"));
    expect(phraseIn(study)).toBe(NODE_PHRASE);
    expect(study.textContent).toContain(APPROVE_ONLY_IF_SAME);
    const attic = card(nodeWaiting("attic-pc"));
    expect(attic.textContent).toContain(inviteMadeBy("Laptop (Linux)"));
    expect(attic.textContent).toContain(joinedAgo("2 hours ago"));

    buttonIn(study, "Approve").click();
    await shows(NODE_APPROVED);
    expect(fake.askedFor("POST /v1/nodes/node_a/approve")).toHaveLength(1);
    await gone(nodeWaiting("study-pc"));

    buttonIn(card(nodeWaiting("attic-pc")), "Remove").click();
    await shows(NODE_REMOVED);
    expect(fake.askedFor("DELETE /v1/nodes/node_b")).toHaveLength(1);
    await shows(NOTHING_WAITING);
  });

  it("offers no Approve for a PC that came without its node phrase, only Remove", async () => {
    fake.nodes.push(waitingNode({ name: "study-pc", node_phrase: undefined }));
    mount();
    await shows(NO_NODE_PHRASE);
    const node = card(nodeWaiting("study-pc"));
    expect(phraseIn(node)).toBeNull();
    expect(buttonsIn(node, "Approve")).toHaveLength(0);
    expect(buttonsIn(node, "Remove")).toHaveLength(1);
  });

  it("names a revoked device, an API key and a device the hub does not list as such", async () => {
    fake.devices.push(device({ id: "dev_3", label: "Old phone", revoked_at: minutesAgo(30) }));
    fake.requests.push(joinRequest({ requested_by: { kind: "device", id: "dev_3" } }));
    fake.nodes.push(
      waitingNode({ name: "pc-a", enrolled_by: { kind: "key", id: "key_ops" } }),
      waitingNode({ name: "pc-b", enrolled_by: { kind: "device", id: "dev_9" } }),
    );
    mount();
    await shows(requestFrom("Old phone (iPhone, revoked)"));
    expect(card(nodeWaiting("pc-a")).textContent).toContain(inviteMadeBy("an API key (key_ops)"));
    expect(card(nodeWaiting("pc-b")).textContent).toContain(inviteMadeBy("a device your hub does not list"));
  });
});

describe("Copy invite (§5.4 \"Fallback: invite text\")", () => {
  it("is on the hub PC with Pre-approve unchecked: its PC waits for approval unless the owner checks it", async () => {
    mount();
    await shows(INVITE_TITLE);
    expect(checkbox(PRE_APPROVE).checked).toBe(false);

    buttonIn(root, "Copy invite").click();
    await shows(INVITE_COPIED);
    expect(fake.tokenBodies).toEqual([{ ttl_s: 900 }]);
    expect(copied).toEqual([FIRST_INVITE]);
    expect(inviteField().value).toBe(FIRST_INVITE);
    expect(inviteField().readOnly).toBe(true);
    expect(text()).toContain(INVITE_WAITS);

    checkbox(PRE_APPROVE).click();
    await until(() => checkbox(PRE_APPROVE).checked, "Pre-approve checked", root);
    buttonIn(root, "Copy invite").click();
    await shows(INVITE_PRE_APPROVED);
    expect(fake.tokenBodies).toEqual([{ ttl_s: 900 }, { ttl_s: 900, pre_approved: true }]);
    // Each invite asks again.
    expect(checkbox(PRE_APPROVE).checked).toBe(false);

    buttonIn(root, "Done").click();
    await until(() => root.querySelector("textarea") === null, "the invite put away", root);
    expect(text()).not.toContain(INVITE_PRE_APPROVED);
  });

  it("shows the invite to copy by hand when the clipboard refuses it", async () => {
    clipboardRefuses = true;
    mount();
    await shows(INVITE_TITLE);
    buttonIn(root, "Copy invite").click();
    await shows(INVITE_NOT_COPIED);
    expect(inviteField().value).toBe(FIRST_INVITE);
  });

  it("is not on a PC that is not the hub, which shows no requests and asks the hub for nothing", async () => {
    app.status = statusView({ role: "joined" });
    fake.requests.push(joinRequest());
    fake.nodes.push(waitingNode());
    mount();
    await shows(ADD_PC_ON_HUB);
    await settle();
    expect(text()).toContain(ADD_PC_HOW);
    expect(text()).not.toContain(PRE_APPROVE);
    expect(root.querySelector('input[type="checkbox"]')).toBeNull();
    expect(buttonsIn(root, "Copy invite")).toHaveLength(0);
    expect(text()).not.toContain(JOIN_REQUEST_TITLE);
    expect(opened).toHaveLength(0);
    expect(hub.requests).toHaveLength(0);
  });
});

describe("the page and the hub", () => {
  it("sits between This PC and Settings in the navigation bar", async () => {
    mount();
    await shows(INVITE_TITLE);
    const tabs = [...root.querySelectorAll("nav.tabs a")].map((a) => a.textContent);
    expect(tabs).toEqual(["This PC", "Add a PC", "Settings"]);
  });

  it("asks the hub again while open, and closes its connection when the page is left", async () => {
    mount();
    await shows(NOTHING_WAITING);
    fake.requests.push(joinRequest());
    await nextLook();
    await shows(JOIN_REQUEST_TITLE);
    expect(opened).toHaveLength(1);

    router.navigate("/");
    await until(() => opened[0]?.status() === "closed", "the connection closed", root);
    expect(ticks.count(ADD_PC_POLL_MS)).toBe(0);
  });

  it("says when the hub cannot be reached, and shows what waits once it can", async () => {
    hub.reachable = false;
    fake.requests.push(joinRequest());
    mount();
    await shows(UNREACHABLE);
    hub.reachable = true;
    await nextLook();
    await shows(JOIN_REQUEST_TITLE);
    expect(text()).not.toContain(UNREACHABLE);
  });

  it("shows what the hub holds as text: the names that devices and PCs gave themselves", async () => {
    fake.devices[0] = device({ label: HOSTILE, platform: HOSTILE });
    fake.requests.push(joinRequest());
    fake.nodes.push(waitingNode({ name: HOSTILE }));
    mount();
    await shows(requestFrom(`${HOSTILE} (${HOSTILE})`));
    await shows(nodeWaiting(HOSTILE));
    expect(root.querySelector("img, script")).toBeNull();
    await settle();
    expect((globalThis as { pwned?: unknown }).pwned).toBeUndefined();
  });
});
