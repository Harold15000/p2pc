// SPDX-License-Identifier: Apache-2.0
// @vitest-environment happy-dom
//
// The uninstaller's cleanup window (H2 §8.7): `P2PC.exe --uninstall-cleanup` opens `uninstall.html` of the same build,
// whose app has only `uninstall_view`, `uninstall_run` and `uninstall_finish`.

import { h, render } from "preact";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { buttonIn, buttonsIn, settle, until } from "../../testing/dom-wait";
import { FakeApp, HOSTILE } from "../../testing/fake-app";
import { UNINSTALL_HUB_OK, UNINSTALL_WHAT, UNINSTALL_WORKING } from "../messages";
import { NativeApp } from "../native";
import { Uninstall, isUninstallWindow } from "./Uninstall";

let app: FakeApp;
let root: HTMLElement;

beforeEach(() => {
  app = new FakeApp();
  root = document.createElement("div");
  document.body.append(root);
});

afterEach(() => {
  render(null, root);
  root.remove();
  delete (globalThis as { pwned?: unknown }).pwned;
});

function mount(): void {
  render(h(Uninstall, { native: new NativeApp(app.invoke) }), root);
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

describe("the uninstaller's cleanup (§8.7)", () => {
  it("is the window of uninstall.html", () => {
    expect(isUninstallWindow("/uninstall.html")).toBe(true);
    expect(isUninstallWindow("/")).toBe(false);
    expect(isUninstallWindow("/index.html")).toBe(false);
    expect(isUninstallWindow("/not-uninstall.html")).toBe(false);
  });

  it("says what it removes, and cancels without removing anything", async () => {
    mount();
    await shows(UNINSTALL_WHAT);
    expect(buttonIn(root, "Uninstall").disabled).toBe(false);
    buttonIn(root, "Cancel").click();
    await until(() => app.argsOf("uninstall_finish").length === 1, "uninstall_finish", root);
    expect(app.argsOf("uninstall_run")).toEqual([]);
  });

  it("deletes the cloud on the hub PC only once the user says they understand", async () => {
    app.uninstall = { ...app.uninstall, role: "hub", hub_consequence: "Your cloud is deleted with this PC's hub." };
    mount();
    await shows("Your cloud is deleted with this PC's hub.");
    expect(buttonIn(root, "Uninstall").disabled).toBe(true);
    checkbox(UNINSTALL_HUB_OK).click();
    await until(() => !buttonIn(root, "Uninstall").disabled, "Uninstall enabled", root);
    buttonIn(root, "Uninstall").click();
    await until(() => app.argsOf("uninstall_run").length === 1, "uninstall_run", root);
    expect(app.argsOf("uninstall_run")).toEqual([{ confirm: { hub_confirmed: true, delete_failed_backups: false } }]);
  });

  it("shows the backups it keeps, and deletes them only when asked", async () => {
    app.uninstall = {
      ...app.uninstall,
      kept_backups: ["backup-1.tar", "backup-2.tar"],
      kept_backup_reason: "These backups did not finish.",
      delete_backups_label: "Delete these backups too",
    };
    mount();
    await shows("These backups did not finish.");
    expect([...root.querySelectorAll("li")].map((li) => li.textContent)).toEqual(["backup-1.tar", "backup-2.tar"]);
    checkbox("Delete these backups too").click();
    await settle();
    buttonIn(root, "Uninstall").click();
    await until(() => app.argsOf("uninstall_run").length === 1, "uninstall_run", root);
    expect(app.argsOf("uninstall_run")).toEqual([{ confirm: { hub_confirmed: false, delete_failed_backups: true } }]);
  });

  it("says that it is working, then what was done and where it is logged, and closes", async () => {
    const release = app.hold("uninstall_run");
    mount();
    await shows(UNINSTALL_WHAT);
    buttonIn(root, "Uninstall").click();
    await shows(UNINSTALL_WORKING);
    expect(buttonsIn(root, "Uninstall")).toEqual([]);
    expect(buttonsIn(root, "Cancel")).toEqual([]);
    release();
    await shows("Removed.");
    expect(text()).toContain("What was done is logged in C:\\P2PC\\uninstall.log.");
    expect(text()).not.toContain(UNINSTALL_WORKING);
    buttonIn(root, "Close").click();
    await until(() => app.argsOf("uninstall_finish").length === 1, "uninstall_finish", root);
  });

  it("says that P2PC was not removed when the cleanup stopped", async () => {
    app.answers.set("uninstall_run", () => ({ outcome: "stopped", message: "The distro is busy.", log: "cleanup.log" }));
    mount();
    await shows(UNINSTALL_WHAT);
    buttonIn(root, "Uninstall").click();
    await shows("P2PC was not removed: The distro is busy.");
    expect(text()).toContain("What was done is logged in cleanup.log.");
  });

  it("asks again when the cleanup was cancelled", async () => {
    app.answers.set("uninstall_run", () => ({ outcome: "cancelled" }));
    mount();
    await shows(UNINSTALL_WHAT);
    buttonIn(root, "Uninstall").click();
    await until(() => app.argsOf("uninstall_run").length === 1, "uninstall_run", root);
    await shows(UNINSTALL_WHAT);
    expect(buttonIn(root, "Uninstall").disabled).toBe(false);
  });

  it("says why the app refused, and lets the user close the window", async () => {
    app.refuse.set("uninstall_view", "internal");
    mount();
    await shows("Something went wrong. Restart P2PC.");
    expect(buttonsIn(root, "Uninstall")).toEqual([]);
    buttonIn(root, "Close").click();
    await until(() => app.argsOf("uninstall_finish").length === 1, "uninstall_finish", root);
  });

  it("says why a run was refused, without running it again", async () => {
    app.refuse.set("uninstall_run", "busy");
    mount();
    await shows(UNINSTALL_WHAT);
    buttonIn(root, "Uninstall").click();
    await shows("Another action is still running.");
    expect(buttonsIn(root, "Uninstall")).toEqual([]);
    expect(buttonsIn(root, "Close")).toHaveLength(1);
  });

  it("writes what the app says as text, never as HTML", async () => {
    app.uninstall = {
      role: "hub",
      hub_consequence: HOSTILE,
      kept_backups: [HOSTILE],
      kept_backup_reason: HOSTILE,
      delete_backups_label: HOSTILE,
    };
    mount();
    await shows(HOSTILE);
    expect(root.querySelector("img, script")).toBeNull();
    expect((globalThis as { pwned?: unknown }).pwned).toBeUndefined();
  });
});
