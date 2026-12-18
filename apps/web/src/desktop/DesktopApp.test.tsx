// SPDX-License-Identifier: Apache-2.0
// @vitest-environment happy-dom
//
// The desktop app's window after first run (H2 §8.4, §8.8): the shell, "This PC" and Settings, over the app's own
// commands (testing/fake-app.ts).

import { h, render } from "preact";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { HashRouter } from "../shell/router";
import { buttonIn, buttonsIn, settle, until } from "../testing/dom-wait";
import {
  FakeApp,
  HOSTILE,
  ManualTicks,
  control,
  joinView,
  liveView,
  setupView,
  shareView,
  statusView,
  updateView,
} from "../testing/fake-app";
import type { DeviceConnection } from "../transport/types";
import type { DesktopContext, DesktopPageDef, DesktopServices } from "./context";
import { DesktopApp, STATUS_POLL_MS } from "./DesktopApp";
import {
  ATTENTION,
  CLOUD_READY,
  CONFIRMATIONS,
  JOIN_SCAN,
  MEMORY_AVAILABLE_LABEL,
  MEMORY_CAP_LABEL,
  ON_BATTERY_LABEL,
  ON_BATTERY_NOTE,
  REMOVE_FAILED,
  SHARE_APPLIED,
  WEB_ACCESS_ORIGIN_LABEL,
  WEB_ACCESS_RELAYS_LABEL,
  WEB_ACCESS_SELF_BUILT,
  WEB_ACCESS_UNSET,
} from "./messages";
import { NativeApp } from "./native";
import { DESKTOP_PAGES } from "./page-modules";

/** What the window's pages get as the app's device connection. */
const CONNECTION = { marker: "the app's own connection" } as unknown as DeviceConnection;

let app: FakeApp;
let ticks: ManualTicks;
let focus: Set<() => void>;
let root: HTMLElement;

beforeEach(() => {
  app = new FakeApp();
  ticks = new ManualTicks();
  focus = new Set();
  location.hash = "";
  root = document.createElement("div");
  document.body.append(root);
});

afterEach(() => {
  render(null, root);
  root.remove();
  delete (globalThis as { pwned?: unknown }).pwned;
});

function mount(pages: readonly DesktopPageDef[] = DESKTOP_PAGES): void {
  const services: DesktopServices = {
    native: new NativeApp(app.invoke),
    device: async () => CONNECTION,
    router: new HashRouter(window),
    pages,
    every: ticks.every,
    onFocus: (listener) => {
      focus.add(listener);
      return () => focus.delete(listener);
    },
  };
  render(h(DesktopApp, { services }), root);
}

function text(): string {
  return root.textContent ?? "";
}

async function shows(words: string): Promise<void> {
  await until(() => text().includes(words), words, root);
}

function checkbox(label: string): HTMLInputElement {
  const found = [...root.querySelectorAll("label")].find((l) => l.textContent?.trim() === label);
  const input = found?.querySelector("input");
  if (input === null || input === undefined) throw new Error(`no checkbox "${label}" in: ${text()}`);
  return input;
}

function field(label: string): HTMLInputElement | HTMLTextAreaElement {
  const found = [...root.querySelectorAll("label")].find((l) => l.textContent?.trim().startsWith(label));
  const input = found?.querySelector("input, textarea");
  if (input === null || input === undefined) throw new Error(`no field "${label}" in: ${text()}`);
  return input as HTMLInputElement | HTMLTextAreaElement;
}

function type(input: HTMLInputElement | HTMLTextAreaElement, value: string): void {
  input.value = value;
  input.dispatchEvent(new Event("input", { bubbles: true }));
}

describe("the desktop app's shell", () => {
  it("shows first run while the app is in setup, then this PC, and says once that the cloud is ready", async () => {
    app.status = statusView({ state: "setup", label: "Setting up", tray: "grey", controls: [] });
    app.setup = setupView({ step: "ready" });
    mount();
    await shows("Your PCs and your phones show in this window.");
    expect(text()).not.toContain(CLOUD_READY);

    app.status = statusView();
    ticks.fire(STATUS_POLL_MS);
    await shows("Sharing");
    expect(text()).toContain(CLOUD_READY);
  });

  it("does not say the cloud is ready when the app starts after first run", async () => {
    mount();
    await shows("Sharing");
    expect(text()).not.toContain(CLOUD_READY);
  });

  it("asks the app again every five seconds and when the window gets the focus back", async () => {
    mount();
    await shows("Sharing");
    expect(app.argsOf("status")).toHaveLength(1);
    app.status = statusView({ state: "paused", label: "Paused", tray: "yellow" });
    ticks.fire(STATUS_POLL_MS);
    await shows("Paused");
    for (const listener of focus) listener();
    await until(() => app.argsOf("status").length === 3, "a third status", root);
  });

  it("stops asking once it is closed", async () => {
    mount();
    await shows("Sharing");
    render(null, root);
    // Preact runs an effect's cleanup after the paint, on unmount too.
    await until(() => ticks.count(STATUS_POLL_MS) === 0 && focus.size === 0, "the polls stopped", root);
  });

  it("says why when the app refuses its state", async () => {
    app.refuse.set("status", "internal");
    mount();
    await shows("Something went wrong. Restart P2PC.");
  });

  it("opens the join screen from first run's step 4, which makes an invite at once, and Cancel goes back", async () => {
    app.status = statusView({ state: "setup", label: "Setting up", controls: [] });
    app.setup = setupView({ step: "create_or_join" });
    app.answers.set("join_start", () => {
      app.join = joinView({ phase: "waiting", qr: { size: 1, rows: ["1"] } });
      return app.join;
    });
    mount();
    await shows("Create my cloud");
    buttonIn(root, "Join my cloud").click();
    await shows(JOIN_SCAN);
    expect(location.hash).toBe("#/join");
    expect(app.argsOf("join_start")).toHaveLength(1);
    buttonIn(root, "Cancel").click();
    await shows("Create my cloud");
    expect(app.argsOf("join_cancel").length).toBeGreaterThan(0);
  });

  it("names every page of the desktop app by its route", () => {
    expect(DESKTOP_PAGES.map((page) => page.path)).toEqual(["/", "/add-pc", "/join", "/settings"]);
  });

  it("does not replace a control's answer with a state the window asked for before it", async () => {
    mount();
    await shows("Sharing");
    const release = app.hold("status");
    ticks.fire(STATUS_POLL_MS);
    app.answers.set("control", () => statusView({ state: "paused", label: "Paused", tray: "yellow" }));
    buttonIn(root, "Pause").click();
    await shows("Paused");
    release();
    await settle();
    expect(text()).toContain("Paused");
    expect(text()).not.toContain("Sharing");
  });

  it("gives its pages the app's own device connection, which holds no key", async () => {
    let seen: DesktopContext | null = null;
    const probe: DesktopPageDef = {
      path: "/probe",
      title: "Probe",
      component: ({ desktop }) => {
        seen = desktop;
        return null;
      },
    };
    location.hash = "#/probe";
    mount([...DESKTOP_PAGES, probe]);
    await until(() => seen !== null, "the probe page", root);
    expect(await (seen as unknown as DesktopContext).device()).toBe(CONNECTION);
  });
});

describe("This PC (§8.4)", () => {
  it("shows the state with the tray's colour, and the hub PC's notices", async () => {
    app.status = statusView({
      state: "paused",
      label: "Paused",
      tray: "yellow",
      role: "hub",
      hub_notice: "Your cloud is on while this PC is on.",
      node_notice: "This PC was removed from your cloud. Your cloud keeps running; this PC no longer takes work.",
      node_removed: true,
    });
    mount();
    await shows("Paused");
    expect(root.querySelector(".pc-dot.pc-dot-yellow")).not.toBeNull();
    expect(text()).toContain("Your cloud is on while this PC is on.");
    expect(text()).toContain("this PC no longer takes work.");
  });

  it("says what needs the user in the words of §8.8, and offers another cloud or Remove when the hub is gone", async () => {
    app.status = statusView({ state: "attention", label: "Needs attention", tray: "red", attention: "hub_unreachable" });
    mount();
    await shows(ATTENTION.hub_unreachable);
    expect(root.querySelector('a[href="#/join"]')).toBeNull();
    expect(buttonsIn(root, "Remove")).toEqual([]);

    app.status = statusView({ state: "attention", label: "Needs attention", tray: "red", attention: "hub_gone" });
    ticks.fire(STATUS_POLL_MS);
    await shows(ATTENTION.hub_gone);
    expect(root.querySelector('a[href="#/join"]')?.textContent).toBe("Join another cloud");
    expect(buttonsIn(root, "Remove")).toHaveLength(1);

    // A joined PC that was removed joins again through the join flow (§5.4); the hub PC's own node has a button.
    app.status = statusView({ state: "attention", label: "Needs attention", tray: "red", attention: "node_removed" });
    ticks.fire(STATUS_POLL_MS);
    await shows(ATTENTION.node_removed);
    expect(root.querySelector('a[href="#/join"]')?.textContent).toBe("Join again");
    expect(buttonsIn(root, "Join again")).toEqual([]);
    expect(buttonsIn(root, "Remove")).toEqual([]);
  });

  it("starts the app's uninstaller with Remove when the cloud is gone, while no other action runs (§8.8)", async () => {
    app.status = statusView({
      state: "attention",
      label: "Needs attention",
      tray: "red",
      attention: "hub_gone",
      controls: [],
      busy: true,
    });
    mount();
    await shows(ATTENTION.hub_gone);
    expect(buttonIn(root, "Remove").disabled).toBe(true);
    app.status = statusView({ state: "attention", label: "Needs attention", tray: "red", attention: "hub_gone", controls: [] });
    ticks.fire(STATUS_POLL_MS);
    await until(() => !buttonIn(root, "Remove").disabled, "Remove enabled", root);

    const release = app.hold("start_uninstaller");
    buttonIn(root, "Remove").click();
    await until(() => app.argsOf("start_uninstaller").length === 1, "start_uninstaller", root);
    // The app quits once its uninstaller started, which asks first (§8.7); until it answers, nothing else starts.
    expect(buttonIn(root, "Remove").disabled).toBe(true);
    release();
    await until(() => !buttonIn(root, "Remove").disabled, "Remove after the answer", root);
    expect(text()).not.toContain(REMOVE_FAILED);
  });

  it("says how to remove P2PC by hand when its uninstaller does not start", async () => {
    app.status = statusView({ state: "attention", label: "Needs attention", tray: "red", attention: "hub_gone", controls: [] });
    mount();
    await shows(ATTENTION.hub_gone);
    app.refuse.set("start_uninstaller", "not_available");
    buttonIn(root, "Remove").click();
    await shows(REMOVE_FAILED);
    await until(() => app.argsOf("status").length === 2, "the state again", root);

    // A refusal for another reason says that reason.
    await until(() => !buttonIn(root, "Remove").disabled, "Remove again", root);
    app.refuse.set("start_uninstaller", "busy");
    buttonIn(root, "Remove").click();
    await shows("Another action is still running.");
    expect(text()).not.toContain(REMOVE_FAILED);
  });

  it("shows join_pending with this PC's phrase, to compare on the hub PC (§8.8)", async () => {
    app.status = statusView({
      join_pending: { message: "Approve this PC in the P2PC app on your hub PC", node_phrase: "able acid aged also area army" },
    });
    mount();
    await shows("Approve this PC in the P2PC app on your hub PC. This PC's phrase: able acid aged also area army");
  });

  it("runs a control at once, and one that loses work only once it is confirmed", async () => {
    mount();
    await shows("Sharing");
    buttonIn(root, "Pause").click();
    await until(() => app.argsOf("control").length === 1, "the control", root);
    expect(app.argsOf("control")).toEqual([{ name: "pause" }]);
    // No second control while one runs.
    expect(buttonIn(root, "Stop sharing…").disabled).toBe(true);
    await until(() => !buttonIn(root, "Stop sharing…").disabled, "the controls again", root);

    buttonIn(root, "Stop sharing…").click();
    await shows(CONFIRMATIONS.stop_sharing ?? "");
    buttonIn(root, "Cancel").click();
    await settle();
    expect(text()).not.toContain(CONFIRMATIONS.stop_sharing);
    expect(app.argsOf("control")).toHaveLength(1);

    buttonIn(root, "Stop sharing…").click();
    await shows(CONFIRMATIONS.stop_sharing ?? "");
    buttonIn(root, "Stop sharing").click();
    await until(() => app.argsOf("control").length === 2, "the confirmed control", root);
    expect(app.argsOf("control")[1]).toEqual({ name: "stop_sharing" });
  });

  it("opens the confirmation of a control picked in the tray at once", async () => {
    app.status = statusView({
      role: "hub",
      controls: [control("turn_off_cloud", "Turn off my cloud", true)],
      ask_confirm: "turn_off_cloud",
    });
    mount();
    await shows(CONFIRMATIONS.turn_off_cloud ?? "");
  });

  it("says why a control was refused, and asks for the state again", async () => {
    mount();
    await shows("Sharing");
    app.refuse.set("control", "busy");
    buttonIn(root, "Pause").click();
    await shows("Another action is still running.");
    await until(() => app.argsOf("status").length === 2, "the state again", root);
  });

  it("offers Join again on the hub PC whose node was removed, while no control runs (§8.8)", async () => {
    app.status = statusView({ role: "hub", node_removed: true, busy: true, controls: [] });
    mount();
    await shows("Join again");
    expect(buttonIn(root, "Join again").disabled).toBe(true);
    app.status = statusView({ role: "hub", node_removed: true, controls: [] });
    ticks.fire(STATUS_POLL_MS);
    await until(() => !buttonIn(root, "Join again").disabled, "Join again enabled", root);
    buttonIn(root, "Join again").click();
    await until(() => app.argsOf("join_again").length === 1, "join_again", root);
  });

  it("changes the share: the disk can be kept or lowered, and what runs keeps what it has", async () => {
    app.setup = setupView({
      step: "ready",
      share: shareView({ chosen: { cpu: 4, memory_mb: 8192, gpu: true, share_gib: 80 } }),
    });
    mount();
    await shows("What this PC shares");
    const disk = field("Disk space for P2PC in GiB") as HTMLInputElement;
    expect(disk.max).toBe("80");
    expect(disk.value).toBe("80");
    type(field("CPU cores"), "2");
    type(disk, "60");
    await settle();
    app.answers.set("share_change", (args) => ({ ...(args.request as object) }));
    buttonIn(root, "Apply").click();
    await shows(SHARE_APPLIED);
    expect(app.argsOf("share_change")).toEqual([{ request: { cpu: 2, memory_mb: 8192, gpu: true, share_gib: 60 } }]);
  });

  it("on battery: shows paused with On battery, in yellow, says when sharing starts again, and offers no Resume", async () => {
    const notice =
      "Sharing starts again about a minute after you plug in. To share on battery, turn on Share on battery in Settings.";
    app.status = statusView({
      state: "paused",
      label: "On battery",
      tray: "yellow",
      controls: [control("stop_sharing", "Stop sharing", true)],
      battery_notice: notice,
      live: liveView({ on_battery: "pause" }),
    });
    mount();
    await shows("On battery");
    expect(root.querySelector(".pc-dot.pc-dot-yellow")).not.toBeNull();
    expect(text()).toContain(notice);
    expect(buttonsIn(root, "Resume")).toEqual([]);
  });

  it("shows what the node offers now and why, and asks to keep the app running when its report is stale", async () => {
    const offer = "Offering 6.5 GiB of memory now (of at most 12 GiB): the rest is in use on this PC.";
    const follow = "Keep the P2PC app running so P2PC follows this PC's free memory.";
    app.status = statusView({ live: liveView({ offer, follow_note: follow }) });
    mount();
    await shows(offer);
    expect(text()).toContain(follow);
    // An agent without live capacity: neither line.
    app.status = statusView({ live: null });
    ticks.fire(STATUS_POLL_MS);
    await until(() => !text().includes(offer), "the offer line gone", root);
    expect(text()).not.toContain(follow);
  });

  it("drops the offer line and the follow note once sharing stops", async () => {
    const offer = "Offering 6.5 GiB of memory now (of at most 12 GiB): the rest is in use on this PC.";
    const follow = "Keep the P2PC app running so P2PC follows this PC's free memory.";
    app.status = statusView({ live: liveView({ offer, follow_note: follow }) });
    mount();
    await shows(offer);
    // "Stop sharing": the app no longer reads the agent, and says nothing from its last reading.
    app.status = statusView({
      state: "stopped",
      label: "Stopped",
      tray: "grey",
      controls: [control("start", "Start sharing")],
      live: null,
    });
    ticks.fire(STATUS_POLL_MS);
    await shows("Stopped");
    expect(text()).not.toContain(offer);
    expect(text()).not.toContain(follow);
  });

  it("changes the memory switch with the share: the RAM figure is the cap while it is on", async () => {
    app.status = statusView({ live: liveView({ memory_mode: "available" }) });
    app.setup = setupView({
      step: "ready",
      share: shareView({ chosen: { cpu: 4, memory_mb: 8192, gpu: true, share_gib: 80, memory_mode: "available" } }),
    });
    mount();
    await shows("What this PC shares");
    const memorySwitch = checkbox(MEMORY_AVAILABLE_LABEL);
    expect(memorySwitch.checked).toBe(true);
    expect((field(`${MEMORY_CAP_LABEL} in GiB`) as HTMLInputElement).value).toBe("8");
    memorySwitch.click();
    await shows("RAM in GiB");
    app.answers.set("share_change", (args) => ({ ...(args.request as object) }));
    const looks = app.argsOf("status").length;
    buttonIn(root, "Apply").click();
    await shows(SHARE_APPLIED);
    // Only the memory mode: "Share on battery" is Settings'.
    expect(app.argsOf("share_change")).toEqual([
      { request: { cpu: 4, memory_mb: 8192, gpu: true, share_gib: 80, memory_mode: "fixed" } },
    ]);
    // The status is asked again, so that the new form starts from what is in force.
    expect(app.argsOf("status").length).toBeGreaterThan(looks);
  });

  for (const mode of ["available", "fixed"] as const) {
    it(`follows the agent's memory mode (${mode}) once its status is read, and a figure changed alone sends no mode`, async () => {
      // The window opens before the app's first look at the node: no live capacity known yet.
      app.status = statusView({ live: null });
      app.setup = setupView({
        step: "ready",
        share: shareView({ chosen: { cpu: 4, memory_mb: 8192, gpu: true, share_gib: 80, memory_mode: "available" } }),
      });
      mount();
      await shows("What this PC shares");
      expect(text()).not.toContain(MEMORY_AVAILABLE_LABEL);

      app.status = statusView({ live: liveView({ memory_mode: mode }) });
      ticks.fire(STATUS_POLL_MS);
      await shows(MEMORY_AVAILABLE_LABEL);
      expect(checkbox(MEMORY_AVAILABLE_LABEL).checked).toBe(mode === "available");
      expect(text()).toContain(mode === "available" ? `${MEMORY_CAP_LABEL} in GiB` : "RAM in GiB");

      type(field("CPU cores"), "2");
      await settle();
      app.answers.set("share_change", (args) => ({ ...(args.request as object) }));
      buttonIn(root, "Apply").click();
      await shows(SHARE_APPLIED);
      expect(app.argsOf("share_change")).toEqual([{ request: { cpu: 2, memory_mb: 8192, gpu: true, share_gib: 80 } }]);
    });
  }

  it("has no memory switch on an agent without live capacity", async () => {
    app.setup = setupView({
      step: "ready",
      share: shareView({ chosen: { cpu: 4, memory_mb: 8192, gpu: true, share_gib: 80 } }),
    });
    mount();
    await shows("What this PC shares");
    expect(text()).not.toContain(MEMORY_AVAILABLE_LABEL);
    expect(text()).toContain("RAM in GiB");
  });

  it("has no share form before a share was chosen", async () => {
    app.setup = setupView({ step: "ready", share: shareView() });
    mount();
    await shows("Sharing");
    await settle();
    expect(text()).not.toContain("What this PC shares");
  });

  it("writes what the app says as text, never as HTML", async () => {
    app.status = statusView({ label: HOSTILE, hub_notice: HOSTILE, controls: [control("pause", HOSTILE)] });
    mount();
    await shows(HOSTILE);
    expect(root.querySelector("img, script")).toBeNull();
    expect((globalThis as { pwned?: unknown }).pwned).toBeUndefined();
  });
});

describe("Settings", () => {
  async function openSettings(): Promise<void> {
    mount();
    await shows("Sharing");
    location.hash = "#/settings";
    await shows("Start P2PC when I sign in");
  }

  it("turns start at sign-in on and off, and puts the box back when the app refuses", async () => {
    await openSettings();
    const box = checkbox("Start P2PC when I sign in");
    await until(() => box.checked, "autostart checked", root);
    box.click();
    await until(() => app.argsOf("set_autostart").length === 1, "set_autostart", root);
    expect(app.argsOf("set_autostart")).toEqual([{ enabled: false }]);
    await until(() => !box.checked, "autostart unchecked", root);

    app.refuse.set("set_autostart", "failed");
    box.click();
    await shows("That did not work. Try again.");
    expect(box.checked).toBe(false);
  });

  it("turns Share on battery on with the share in force, and shows what the agent has", async () => {
    app.status = statusView({ live: liveView({ on_battery: "pause" }) });
    app.setup = setupView({
      step: "ready",
      share: shareView({ chosen: { cpu: 4, memory_mb: 8192, gpu: true, share_gib: 80, memory_mode: "available" } }),
    });
    await openSettings();
    await shows(ON_BATTERY_LABEL);
    expect(text()).toContain(ON_BATTERY_NOTE);
    const box = checkbox(ON_BATTERY_LABEL);
    expect(box.checked).toBe(false);
    app.answers.set("share_change", (args) => {
      app.status = statusView({ live: liveView({ on_battery: "run" }) });
      return { ...(args.request as object) };
    });
    box.click();
    await until(() => app.argsOf("share_change").length === 1, "share_change", root);
    expect(app.argsOf("share_change")).toEqual([
      { request: { cpu: 4, memory_mb: 8192, gpu: true, share_gib: 80, on_battery: "run" } },
    ]);
    await until(() => checkbox(ON_BATTERY_LABEL).checked, "on as the agent has it", root);
  });

  it("puts Share on battery back when the app refuses, and hides it on an agent without live capacity", async () => {
    app.status = statusView({ live: liveView({ on_battery: "pause" }) });
    app.setup = setupView({
      step: "ready",
      share: shareView({ chosen: { cpu: 4, memory_mb: 8192, gpu: true, share_gib: 80 } }),
    });
    await openSettings();
    await shows(ON_BATTERY_LABEL);
    app.refuse.set("share_change", "failed");
    checkbox(ON_BATTERY_LABEL).click();
    await shows("That did not work. Try again.");
    await until(() => !checkbox(ON_BATTERY_LABEL).checked, "off again", root);

    app.status = statusView({ live: null });
    ticks.fire(STATUS_POLL_MS);
    await until(() => !text().includes(ON_BATTERY_LABEL), "hidden", root);
  });

  it("has no Share on battery once sharing stops", async () => {
    app.status = statusView({ live: liveView({ on_battery: "pause" }) });
    app.setup = setupView({
      step: "ready",
      share: shareView({ chosen: { cpu: 4, memory_mb: 8192, gpu: true, share_gib: 80, memory_mode: "available" } }),
    });
    await openSettings();
    await shows(ON_BATTERY_LABEL);
    app.status = statusView({
      state: "stopped",
      label: "Stopped",
      tray: "grey",
      controls: [control("start", "Start sharing")],
      live: null,
    });
    ticks.fire(STATUS_POLL_MS);
    await until(() => !text().includes(ON_BATTERY_LABEL), "hidden", root);
    expect(text()).not.toContain(ON_BATTERY_NOTE);
  });

  it("sets the web app's address and the relays on the hub PC only (§9.6 item 3)", async () => {
    await openSettings();
    await settle();
    expect(text()).not.toContain("Save and restart my cloud");

    // The app says this PC hosts the hub: the page asks for the web app's address.
    app.status = statusView({ role: "hub" });
    app.webAccess = { web_app_origin: null, relays: [], official: false, error: null };
    ticks.fire(STATUS_POLL_MS);
    await shows(WEB_ACCESS_UNSET);
    type(field(WEB_ACCESS_ORIGIN_LABEL), "https://p2pc.example.invalid");
    type(field(WEB_ACCESS_RELAYS_LABEL), "https://relay.example.invalid\n\nhttps://relay2.example.invalid\n");
    await settle();
    app.answers.set("set_web_access", (args) => ({
      web_app_origin: args.origin,
      relays: args.relays,
      official: false,
      error: null,
    }));
    buttonIn(root, "Save and restart my cloud").click();
    await shows(WEB_ACCESS_SELF_BUILT);
    expect(app.argsOf("set_web_access")).toEqual([
      {
        origin: "https://p2pc.example.invalid",
        relays: ["https://relay.example.invalid", "https://relay2.example.invalid"],
      },
    ]);

    // Refused: the reason shows, and the fields keep what was typed.
    app.answers.set("set_web_access", () => ({ web_app_origin: null, relays: [], official: false, error: "Not an address" }));
    type(field(WEB_ACCESS_ORIGIN_LABEL), "nope");
    await settle();
    buttonIn(root, "Save and restart my cloud").click();
    await shows("Not an address");
    expect(field(WEB_ACCESS_ORIGIN_LABEL).value).toBe("nope");
    expect(text()).not.toContain(WEB_ACCESS_SELF_BUILT);
  });

  it("checks for updates, installs one, verifies the web app, and asks about the distro's update (§14)", async () => {
    app.updates = updateView({ configured: false });
    await openSettings();
    await shows("No check for updates yet.");
    expect(buttonIn(root, "Check for updates").disabled).toBe(true);

    app.updates = updateView({
      last_check: "2026-12-01 10:00",
      ready_to_install: "0.3.0",
      web: { origin: "https://app.example.invalid", messages: ["Verified."], warning: false },
      distro: { plan: "ask" },
    });
    buttonIn(root, "Verify web app").click();
    await shows("Install P2PC 0.3.0");
    expect(app.argsOf("web_verify")).toHaveLength(1);
    expect(text()).toContain("Last check: 2026-12-01 10:00");
    expect(text()).toContain("Verified.");
    expect(text()).toContain("The P2PC distro needs an update.");

    buttonIn(root, "Tonight at 03:00").click();
    await until(() => app.argsOf("distro_upgrade").length === 1, "distro_upgrade", root);
    expect(app.argsOf("distro_upgrade")).toEqual([{ choice: "tonight" }]);
    await until(() => !buttonIn(root, "Install P2PC 0.3.0").disabled, "the buttons again", root);

    buttonIn(root, "Install P2PC 0.3.0").click();
    await until(() => app.argsOf("update_install").length === 1, "update_install", root);
    await until(() => !buttonIn(root, "Check for updates").disabled, "the buttons again", root);

    app.updates = updateView({ distro: { plan: "ask" }, distro_deferred: true });
    buttonIn(root, "Check for updates").click();
    await until(() => buttonsIn(root, "Update now").length === 0, "no distro buttons once deferred", root);
  });

  it("turns the automatic checks on and off", async () => {
    await openSettings();
    const box = checkbox("Check for updates and verify the web app automatically");
    await until(() => box.checked, "update checks checked", root);
    box.click();
    await until(() => app.argsOf("set_update_checks").length === 1, "set_update_checks", root);
    expect(app.argsOf("set_update_checks")).toEqual([{ enabled: false }]);
  });
});
