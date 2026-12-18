// SPDX-License-Identifier: Apache-2.0
// @vitest-environment happy-dom
//
// First run in the desktop app's window (H2 §8.2): every decision is the app's (setup/flow.rs); the window shows the
// view, runs what runs without a click, and sends the user's choices.

import { h, render } from "preact";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { HashRouter } from "../../shell/router";
import { buttonIn, buttonsIn, settle, until } from "../../testing/dom-wait";
import { FakeApp, ManualTicks, setupView, shareView, statusView } from "../../testing/fake-app";
import type { DeviceConnection } from "../../transport/types";
import type { DesktopServices } from "../context";
import { DesktopApp } from "../DesktopApp";
import {
  CHANGE_LATER,
  MEMORY_AVAILABLE_LABEL,
  MEMORY_CAP_LABEL,
  ON_BATTERY_LABEL,
  ON_BATTERY_NOTE,
  VIRTUALIZATION_GUIDE,
  WAITING_FOR_PHONE,
  WELCOME_LINES,
  templatesWarning,
} from "../messages";
import { NativeApp } from "../native";
import { DESKTOP_PAGES } from "../page-modules";
import type { PhoneView, SetupError, SetupView } from "../views";
import { PHONE_POLL_MS } from "./FirstRun";

let app: FakeApp;
let ticks: ManualTicks;
let root: HTMLElement;

beforeEach(() => {
  app = new FakeApp();
  app.status = statusView({ state: "setup", label: "Setting up", tray: "grey", controls: [] });
  ticks = new ManualTicks();
  location.hash = "";
  root = document.createElement("div");
  document.body.append(root);
});

afterEach(() => {
  render(null, root);
  root.remove();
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

function input(label: string): HTMLInputElement {
  const found = [...root.querySelectorAll("label")].find((l) => l.textContent?.trim().startsWith(label));
  const field = found?.querySelector("input");
  if (field === null || field === undefined) throw new Error(`no input "${label}" in: ${text()}`);
  return field;
}

function set(field: HTMLInputElement, value: string): void {
  field.value = value;
  field.dispatchEvent(new Event("input", { bubbles: true }));
}

/** `command` moves first run to `next`, as the app does: every later `setup_*` call answers it. */
function moves(command: string, next: SetupView): void {
  app.answers.set(command, () => {
    app.setup = next;
    return next;
  });
}

function setupError(overrides: Partial<SetupError> = {}): SetupError {
  return { code: "checks_failed", message: "A check failed.", detail: null, try_again: true, guide_url: null, ...overrides };
}

function phone(overrides: Partial<PhoneView> = {}): PhoneView {
  return {
    qr: { size: 3, rows: ["101", "010", "111"] },
    web_app_url: "https://app.example.invalid",
    expires_at: null,
    paired: [],
    watching: true,
    ...overrides,
  };
}

describe("first run (§8.2)", () => {
  it("step 1: says what P2PC does, and starts once the update choice is made, with nothing chosen for the user", async () => {
    mount();
    await shows("Welcome");
    for (const line of WELCOME_LINES) expect(text()).toContain(line);
    expect(text()).toContain(CHANGE_LATER);
    const radios = [...root.querySelectorAll<HTMLInputElement>('input[type="radio"]')];
    expect(radios.map((radio) => radio.checked)).toEqual([false, false]);
    expect(buttonIn(root, "Start").disabled).toBe(true);
    input("No").click();
    await until(() => !buttonIn(root, "Start").disabled, "Start enabled", root);
    buttonIn(root, "Start").click();
    await until(() => app.argsOf("setup_welcome").length === 1, "setup_welcome", root);
    expect(app.argsOf("setup_welcome")).toEqual([{ update_checks: false }]);
  });

  it("step 2: runs the checks and the download when the step opens, once", async () => {
    app.setup = setupView({ step: "checks" });
    moves("setup_checks", setupView({ step: "checks", checks: { passed: true, failures: [], warnings: [], install_wsl: false } }));
    mount();
    await shows("This PC is ready for P2PC.");
    expect(app.argsOf("setup_checks")).toHaveLength(1);
    expect(app.argsOf("setup_download")).toEqual([{ retry: false }]);
    ticks.fire(5000);
    await settle();
    expect(app.argsOf("setup_checks")).toHaveLength(1);
    expect(app.argsOf("setup_download")).toHaveLength(1);
  });

  it("runs nothing by itself after a failure; Try again downloads again only when the user asks (§8.8)", async () => {
    app.setup = setupView({ step: "checks", error: setupError({ code: "image_hash_mismatch", message: "The file is not ours." }) });
    mount();
    await shows("The file is not ours.");
    await settle();
    expect(app.argsOf("setup_checks")).toEqual([]);
    expect(app.argsOf("setup_download")).toEqual([]);
    buttonIn(root, "Try again").click();
    await until(() => app.argsOf("setup_download").length === 1, "the download again", root);
    expect(app.argsOf("setup_download")).toEqual([{ retry: true }]);
  });

  it("shows how to turn on virtualization, with the guide opened outside the app", async () => {
    app.setup = setupView({
      step: "checks",
      error: setupError({
        code: "virtualization_off",
        message: "Turn on virtualization in your PC's firmware settings",
        guide_url: "https://guide.example.invalid/virtualization",
        try_again: false,
      }),
    });
    mount();
    await shows(VIRTUALIZATION_GUIDE);
    const link = root.querySelector<HTMLAnchorElement>('a[href="https://guide.example.invalid/virtualization"]');
    expect(link?.textContent).toBe("How to turn on virtualization");
    expect(link?.target).toBe("_blank");
    expect(link?.rel).toBe("noopener noreferrer");
    expect(buttonsIn(root, "Try again")).toEqual([]);
  });

  it("links the guide only at an https address", async () => {
    app.setup = setupView({
      step: "checks",
      error: setupError({ code: "virtualization_off", guide_url: "javascript:globalThis.pwned=1", try_again: false }),
    });
    mount();
    await shows(VIRTUALIZATION_GUIDE);
    expect(root.querySelector('[role="alert"] a')).toBeNull();
    expect(root.querySelector('a[href^="javascript:"]')).toBeNull();
  });

  it("asks the app again every five seconds, without resetting a form being filled", async () => {
    app.setup = setupView({ step: "share", share: shareView() });
    mount();
    await shows("Disk space for P2PC");
    set(input("CPU cores"), "3");
    app.setup = setupView({
      step: "share",
      share: shareView(),
      download: { state: "running", done: 3 * 1048576, total: 10 * 1048576, error: null },
    });
    ticks.fire(5000);
    await shows("Downloading P2PC: 3 MB of 10 MB");
    expect(input("CPU cores").value).toBe("3");
  });

  it("step 2a: installs WSL on request, and asks for the restart", async () => {
    app.setup = setupView({
      step: "checks",
      checks: { passed: false, failures: [{ message: "WSL is missing." }], warnings: ["A warning."], install_wsl: true },
    });
    moves("setup_install_wsl", setupView({ step: "checks", reboot_pending: true, checks: app.setup.checks }));
    mount();
    await shows("WSL is missing.");
    expect(text()).toContain("A warning.");
    buttonIn(root, "Install WSL").click();
    await shows("Restart your PC to finish installing WSL.");
    expect(app.argsOf("setup_install_wsl")).toHaveLength(1);
  });

  it("step 3: prepares the node when the step opens, then sends the share and keep-awake", async () => {
    app.setup = setupView({ step: "share" });
    moves("setup_prepare_node", setupView({ step: "share", share: shareView() }));
    mount();
    await shows("Disk space for P2PC");
    expect(app.argsOf("setup_prepare_node")).toEqual([{ retry: false }]);
    expect(input("CPU cores").value).toBe("4");
    expect(input("RAM (GiB)").value).toBe("8");
    const disk = input("Disk space for P2PC");
    expect([disk.min, disk.max, disk.value]).toEqual(["20", "200", "80"]);
    expect(text()).not.toContain(templatesWarning(50));
    set(disk, "40");
    await shows(templatesWarning(50));
    input("Keep this PC awake while sharing").click();
    await settle();
    buttonIn(root, "Continue").click();
    await until(() => app.argsOf("setup_share").length === 1, "setup_share", root);
    expect(app.argsOf("setup_share")).toEqual([
      { request: { cpu: 4, memory_mb: 8192, gpu: true, share_gib: 40 }, keep_awake: true },
    ]);
  });

  it("step 3: with live capacity, follows the free memory by default, pauses on battery, and sends both", async () => {
    app.setup = setupView({ step: "share", share: shareView({ live_capacity: true }) });
    mount();
    await shows("Disk space for P2PC");
    const memorySwitch = input(MEMORY_AVAILABLE_LABEL);
    const batterySwitch = input(ON_BATTERY_LABEL);
    expect([memorySwitch.checked, batterySwitch.checked]).toEqual([true, false]);
    // While the memory switch is on, the RAM figure is the cap.
    expect(input(`${MEMORY_CAP_LABEL} (GiB)`).value).toBe("8");
    expect(text()).toContain(ON_BATTERY_NOTE);
    buttonIn(root, "Continue").click();
    await until(() => app.argsOf("setup_share").length === 1, "setup_share", root);
    expect(app.argsOf("setup_share")).toEqual([
      {
        request: { cpu: 4, memory_mb: 8192, gpu: true, share_gib: 80, memory_mode: "available", on_battery: "pause" },
        keep_awake: false,
      },
    ]);
  });

  it("step 3: sends the switches as turned, and the RAM figure is the share again with memory off", async () => {
    app.setup = setupView({ step: "share", share: shareView({ live_capacity: true }) });
    mount();
    await shows("Disk space for P2PC");
    input(MEMORY_AVAILABLE_LABEL).click();
    await shows("RAM (GiB)");
    input(ON_BATTERY_LABEL).click();
    await settle();
    buttonIn(root, "Continue").click();
    await until(() => app.argsOf("setup_share").length === 1, "setup_share", root);
    const [args] = app.argsOf("setup_share") as Array<{ request: Record<string, unknown> }>;
    expect([args?.request.memory_mode, args?.request.on_battery]).toEqual(["fixed", "run"]);
  });

  it("step 3: an agent without live capacity gets neither switch nor flag", async () => {
    app.setup = setupView({ step: "share", share: shareView({ live_capacity: false }) });
    mount();
    await shows("Disk space for P2PC");
    expect(text()).not.toContain(MEMORY_AVAILABLE_LABEL);
    expect(text()).not.toContain(ON_BATTERY_LABEL);
    buttonIn(root, "Continue").click();
    await until(() => app.argsOf("setup_share").length === 1, "setup_share", root);
    expect(app.argsOf("setup_share")).toEqual([
      { request: { cpu: 4, memory_mb: 8192, gpu: true, share_gib: 80 }, keep_awake: false },
    ]);
  });

  it("step 4: creates the cloud", async () => {
    app.setup = setupView({ step: "create_or_join" });
    mount();
    await shows("Create your cloud on the PC that is on most often.");
    buttonIn(root, "Create my cloud").click();
    await until(() => app.argsOf("setup_create_cloud").length === 1, "setup_create_cloud", root);
  });

  it("step 5: shows the pairing code, and asks every 3 seconds while a phone may pair", async () => {
    app.setup = setupView({ step: "add_phone", phone: phone({ qr: null, watching: false }) });
    moves("setup_pair_phone", setupView({ step: "add_phone", phone: phone() }));
    mount();
    await shows("Show the pairing code");
    expect(ticks.count(PHONE_POLL_MS)).toBe(0);
    buttonIn(root, "Show the pairing code").click();
    await shows(WAITING_FOR_PHONE);
    expect(text()).toContain("Or open https://app.example.invalid on your phone.");
    const qr = root.querySelector('svg[role="img"]');
    expect(qr?.getAttribute("aria-label")).toBe("QR code to pair your phone");
    // Three modules of each row's `1`s, as one path: 2 + 1 + 3 squares, with the quiet zone around them.
    expect(qr?.getAttribute("viewBox")).toBe("0 0 11 11");
    expect(qr?.querySelector("path")?.getAttribute("d")?.match(/M/g)).toHaveLength(6);
    expect(ticks.count(PHONE_POLL_MS)).toBe(1);

    app.setup = setupView({
      step: "add_phone",
      phone: phone({ paired: [{ id: "dev_1", platform: "iOS Safari", revoked: false }], watching: false }),
    });
    ticks.fire(PHONE_POLL_MS);
    await shows("Paired: iOS Safari");
    expect(app.argsOf("setup_phone_status")).toHaveLength(1);
    // Preact runs an effect's cleanup after the paint.
    await until(() => ticks.count(PHONE_POLL_MS) === 0, "the phone poll stopped", root);
    expect(buttonsIn(root, "Skip for now")).toEqual([]);
  });

  it("step 5: revokes a phone that is not the user's, and finishes with Continue or Skip for now", async () => {
    app.setup = setupView({
      step: "add_phone",
      phone: phone({ paired: [{ id: "dev_1", platform: "Android Chrome", revoked: false }], watching: false }),
    });
    moves(
      "setup_revoke_phone",
      setupView({
        step: "add_phone",
        phone: phone({ paired: [{ id: "dev_1", platform: "Android Chrome", revoked: true }], watching: false }),
      }),
    );
    mount();
    await shows("Paired: Android Chrome — not you?");
    expect(buttonsIn(root, "Continue")).toHaveLength(1);
    buttonIn(root, "Revoke").click();
    await shows("Paired: Android Chrome — revoked");
    expect(app.argsOf("setup_revoke_phone")).toEqual([{ device_id: "dev_1" }]);
    expect(buttonsIn(root, "Continue")).toEqual([]);
    buttonIn(root, "Skip for now").click();
    await until(() => app.argsOf("setup_finish_phone").length === 1, "setup_finish_phone", root);
  });

  it("ready: shows the hub PC's notice, and asks the app for its state", async () => {
    app.setup = setupView({ step: "add_phone", phone: phone({ qr: null, watching: false }) });
    moves("setup_finish_phone", setupView({ step: "ready", hub_notice: "Keep this PC on." }));
    mount();
    await shows("Skip for now");
    const before = app.argsOf("status").length;
    buttonIn(root, "Skip for now").click();
    await shows("Keep this PC on.");
    expect(text()).toContain("Your PCs and your phones show in this window.");
    await until(() => app.argsOf("status").length > before, "the state again", root);
  });

  it("shows the words of an action while it runs, and says why the app refused one", async () => {
    app.setup = setupView({ step: "create_or_join", warnings: ["Mirrored networking is on."] });
    const release = app.hold("setup_create_cloud");
    mount();
    await shows("Mirrored networking is on.");
    buttonIn(root, "Create my cloud").click();
    await shows("Creating your cloud…");
    expect(buttonIn(root, "Create my cloud").disabled).toBe(true);
    app.refuse.set("setup_create_cloud", "busy");
    release();
    await shows("Another action is still running.");
    expect(text()).not.toContain("Creating your cloud…");
  });
});
