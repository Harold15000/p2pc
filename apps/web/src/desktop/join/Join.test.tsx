// SPDX-License-Identifier: Apache-2.0
// @vitest-environment happy-dom
//
// "Join my cloud" (H2 §5.4 PC side, §8.2 step 4, §8.8) in the desktop app's window, over the app's join commands
// (testing/fake-app.ts): the screen shows what the app answers and sends the owner's choices. The invite, its
// listener and the join token stay in the app.

import { h, render } from "preact";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { HashRouter } from "../../shell/router";
import { buttonIn, buttonsIn, settle, until } from "../../testing/dom-wait";
import { FakeApp, HOSTILE, ManualTicks, joinView, setupView, statusView } from "../../testing/fake-app";
import type { DeviceConnection } from "../../transport/types";
import type { DesktopServices } from "../context";
import { DesktopApp } from "../DesktopApp";
import {
  JOINED,
  JOINED_FINISH,
  JOIN_ACTIONS,
  JOIN_APPROVAL_WORDS,
  JOIN_DONE,
  JOIN_EXPIRED,
  JOIN_HUB_MISMATCH,
  JOIN_ONLY_IF_APPROVED,
  JOIN_QR_LABEL,
  JOIN_SCAN,
  JOIN_STOPPED,
  NODE_PHRASE_WORDS,
  PASTE_INVITE_LABEL,
  START_SHARING_ASKS,
  commandMessage,
} from "../messages";
import { NativeApp } from "../native";
import { DESKTOP_PAGES } from "../page-modules";
import type { JoinView } from "../views";
import { JOIN_POLL_MS } from "./join.page";

const QR = { size: 2, rows: ["10", "01"] };
/** SI-H2-16's vectors: what the app sends is what the screen shows, word for word. */
const APPROVAL_PHRASE = "proof cheese clay parrot treat dove";
const HUB_PHRASE = "boring seek carry absurd promote credit";
const NODE_PHRASE = "blame swim enroll fire wagon custom";
/** An invite text as the hub PC copies it. Not a real token. */
const INVITE_TEXT = "p2pc_join_EXAMPLE0NOT0A0REAL0TOKEN0FOR0TESTS"; // gitleaks:allow

let app: FakeApp;
let ticks: ManualTicks;
let root: HTMLElement;

beforeEach(() => {
  app = new FakeApp();
  ticks = new ManualTicks();
  // First run's step 4, with the join screen open.
  app.status = statusView({ state: "setup", label: "Setting up", tray: "grey", role: null, controls: [] });
  app.setup = setupView({ step: "create_or_join" });
  location.hash = "#/join";
  root = document.createElement("div");
  document.body.append(root);
});

afterEach(() => {
  render(null, root);
  root.remove();
  delete (globalThis as { pwned?: unknown }).pwned;
});

function mount(): void {
  const services: DesktopServices = {
    native: new NativeApp(app.invoke),
    device: async () => ({}) as DeviceConnection,
    router: new HashRouter(window),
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

/** The words of the check phrase on the screen. */
function phrase(): string[] {
  return [...root.querySelectorAll(".phrase li")].map((li) => li.textContent ?? "");
}

function qr(): Element | null {
  return root.querySelector(`svg[aria-label="${JOIN_QR_LABEL}"]`);
}

function pasteField(): HTMLTextAreaElement {
  const label = [...root.querySelectorAll("label")].find((l) => l.textContent?.trim().startsWith(PASTE_INVITE_LABEL));
  const field = label?.querySelector("textarea");
  if (field === null || field === undefined) throw new Error(`no "${PASTE_INVITE_LABEL}" field in: ${text()}`);
  return field;
}

function type(field: HTMLTextAreaElement, value: string): void {
  field.value = value;
  field.dispatchEvent(new Event("input", { bubbles: true }));
}

/** The screen asks the app again (Preact runs effects after the paint: the poll is set a turn after the view). */
async function polling(): Promise<void> {
  await until(() => ticks.count(JOIN_POLL_MS) === 1, "the screen's poll", root);
}

/** `command` moves the screen to `next`. */
function moves(command: string, next: JoinView): void {
  app.answers.set(command, () => {
    app.join = next;
    return next;
  });
}

describe("Join my cloud (§5.4)", () => {
  it("makes an invite as it opens, shows its QR code, then the approval phrase once the phone opened it", async () => {
    moves("join_start", joinView({ phase: "waiting", qr: QR }));
    mount();
    await until(() => qr() !== null, "the QR code", root);
    expect(app.argsOf("join_start")).toHaveLength(1);
    expect(text()).toContain(JOIN_SCAN);

    // The phone sent InviteOpen: the next look shows the approval phrase, and the QR code is gone.
    app.join = joinView({ phase: "opened", approval_phrase: APPROVAL_PHRASE });
    await polling();
    ticks.fire(JOIN_POLL_MS);
    await shows(JOIN_APPROVAL_WORDS);
    expect(phrase()).toEqual(APPROVAL_PHRASE.split(" "));
    expect(qr()).toBeNull();
    // One invite: the screen never asked for another.
    expect(app.argsOf("join_start")).toHaveLength(1);
  });

  it("shows the hub phrase and the cloud's name, and joins only when the owner taps Join", async () => {
    app.join = joinView({ phase: "handed", hub_phrase: HUB_PHRASE, hub_name: "Home" });
    moves("join_confirm", joinView({ phase: "done" }));
    mount();
    await shows(JOIN_ONLY_IF_APPROVED);
    expect(phrase()).toEqual(HUB_PHRASE.split(" "));
    expect(text()).toContain("Cloud: Home");
    // An invite is shown: the screen makes no other, and offers no pasted one beside it.
    expect(app.argsOf("join_start")).toEqual([]);
    expect(text()).not.toContain(PASTE_INVITE_LABEL);
    await settle();
    expect(app.argsOf("join_confirm")).toEqual([]);

    buttonIn(root, "Join").click();
    await shows(JOIN_DONE);
    expect(app.argsOf("join_confirm")).toHaveLength(1);
  });

  it("warns of an invite for another cloud, offers no Join, and makes a new invite on request", async () => {
    app.join = joinView({ phase: "hub_mismatch" });
    moves("join_start", joinView({ phase: "waiting", qr: QR }));
    mount();
    await shows(JOIN_HUB_MISMATCH);
    expect(root.querySelector('[role="alert"]')?.textContent).toBe(JOIN_HUB_MISMATCH);
    expect(buttonsIn(root, "Join")).toEqual([]);
    expect(app.argsOf("join_start")).toEqual([]);

    buttonIn(root, "Start again").click();
    await until(() => qr() !== null, "a new QR code", root);
  });

  it("says when the invite expired or was closed, and offers a new one", async () => {
    app.join = joinView({ phase: "expired" });
    mount();
    await shows(JOIN_EXPIRED);
    expect(buttonsIn(root, "Start again")).toHaveLength(1);

    app.join = joinView({ phase: "stopped" });
    location.hash = "#/";
    await shows("Create my cloud");
    location.hash = "#/join";
    await shows(JOIN_STOPPED);
    expect(buttonsIn(root, "Start again")).toHaveLength(1);
  });

  it("Cancel closes the invite and goes back to first run", async () => {
    app.join = joinView({ phase: "waiting", qr: QR });
    moves("join_cancel", joinView());
    mount();
    await until(() => qr() !== null, "the QR code", root);
    buttonIn(root, "Cancel").click();
    await shows("Create my cloud");
    expect(location.hash).toBe("#/");
    expect(app.argsOf("join_cancel").length).toBeGreaterThan(0);
  });

  it("closes the invite it shows when the owner leaves the screen", async () => {
    app.join = joinView({ phase: "opened", approval_phrase: APPROVAL_PHRASE });
    mount();
    await shows(JOIN_APPROVAL_WORDS);
    expect(app.argsOf("join_cancel")).toEqual([]);
    location.hash = "#/";
    await shows("Create my cloud");
    // Preact runs an effect's cleanup after the paint, on unmount too.
    await until(() => app.argsOf("join_cancel").length === 1, "join_cancel", root);
  });

  it("joins with a pasted invite: the text goes to the app once and is not kept, and sharing waits for the owner", async () => {
    app.join = joinView({ phase: "waiting", qr: QR });
    moves("join_paste", joinView({ phase: "confirm", node_phrase: NODE_PHRASE }));
    moves("join_start_sharing", joinView({ phase: "done" }));
    mount();
    await until(() => qr() !== null, "the QR code", root);
    expect(buttonIn(root, "Join with this invite").disabled).toBe(true);
    type(pasteField(), `  ${INVITE_TEXT}\n`);
    await until(() => !buttonIn(root, "Join with this invite").disabled, "the paste button", root);
    buttonIn(root, "Join with this invite").click();

    await shows(NODE_PHRASE_WORDS);
    // The app trims what a copy brings around the text.
    expect(app.argsOf("join_paste")).toEqual([{ invite: `  ${INVITE_TEXT}\n` }]);
    expect(phrase()).toEqual(NODE_PHRASE.split(" "));
    expect(text()).toContain(JOINED);
    expect(text()).toContain(START_SHARING_ASKS);
    // The text is single use: nothing on the screen holds it any more.
    expect(text()).not.toContain(INVITE_TEXT);
    for (const field of root.querySelectorAll("textarea, input")) {
      expect((field as HTMLTextAreaElement).value).not.toContain(INVITE_TEXT);
    }
    await settle();
    expect(app.argsOf("join_start_sharing")).toEqual([]);

    buttonIn(root, "Start sharing").click();
    await shows(JOIN_DONE);
    expect(app.argsOf("join_start_sharing")).toHaveLength(1);
  });

  it("keeps Start sharing after the node did not start, with the app's words, and nothing to cancel", async () => {
    app.join = joinView({
      phase: "confirm",
      node_phrase: NODE_PHRASE,
      error: { code: "not_started", message: "P2PC could not start on this PC" },
    });
    mount();
    await shows("P2PC could not start on this PC");
    expect(buttonsIn(root, "Start sharing")).toHaveLength(1);
    expect(buttonsIn(root, "Cancel")).toEqual([]);
    expect(text()).not.toContain(PASTE_INVITE_LABEL);
  });

  it("says why a join did not happen in the app's words, and offers a new invite or a pasted one", async () => {
    app.join = joinView({
      phase: "failed",
      error: { code: "rejected", message: "The invite was refused: ask for a new invite" },
    });
    mount();
    await shows("The invite was refused: ask for a new invite");
    expect(buttonsIn(root, "Start again")).toHaveLength(1);
    expect(pasteField().value).toBe("");
  });

  it("says why the app refused to make an invite", async () => {
    app.refuse.set("join_start", "not_allowed");
    mount();
    await shows(commandMessage("not_allowed"));
    expect(app.argsOf("join_start")).toHaveLength(1);
  });

  it("asks the app again only while an invite is shown or a join runs", async () => {
    app.join = joinView({ phase: "waiting", qr: QR });
    mount();
    await until(() => qr() !== null, "the QR code", root);
    await polling();
    app.join = joinView({ phase: "expired" });
    ticks.fire(JOIN_POLL_MS);
    await shows(JOIN_EXPIRED);
    await until(() => ticks.count(JOIN_POLL_MS) === 0, "the polls stopped", root);
  });

  it("shows a join that runs, until it ends, then shows this PC on Continue", async () => {
    app.join = joinView({ phase: "joining" });
    mount();
    await shows(JOIN_ACTIONS.joining);
    await polling();
    app.join = joinView({ phase: "done" });
    // The join ended first run: the app left `setup`.
    app.status = statusView();
    ticks.fire(JOIN_POLL_MS);
    await shows(JOIN_DONE);
    buttonIn(root, "Continue").click();
    await shows("Sharing");
    expect(location.hash).toBe("#/");
  });

  it("writes what the phone and the app say as text, never as HTML", async () => {
    app.join = joinView({ phase: "handed", hub_phrase: HUB_PHRASE, hub_name: HOSTILE });
    mount();
    await shows(HOSTILE);
    expect(root.querySelector("img, script")).toBeNull();
    expect((globalThis as { pwned?: unknown }).pwned).toBeUndefined();
  });

  it("brings first run's end on a PC that joined back to Start sharing", async () => {
    app.setup = setupView({ step: "ready", role: "joined" });
    app.join = joinView({ phase: "confirm", node_phrase: NODE_PHRASE });
    location.hash = "#/";
    mount();
    await shows(JOINED_FINISH);
    buttonIn(root, "Continue").click();
    await shows(NODE_PHRASE_WORDS);
    expect(location.hash).toBe("#/join");
    expect(buttonsIn(root, "Start sharing")).toHaveLength(1);
  });
});
