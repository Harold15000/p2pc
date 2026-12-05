// SPDX-License-Identifier: Apache-2.0
//
// The whole app on the in-memory hub, for the tests of a page (happy-dom): a device paired before the test, the fake
// cloud, a manual clock, and the pages under test. Waits are bounded turns of the event loop (dom-wait.ts).

import { IDBFactory } from "fake-indexeddb";
import { webcrypto } from "node:crypto";
import { h, render } from "preact";

import type { BuildInfo } from "../build-info";
import type { CameraEnv } from "../pairing/camera";
import { detectPlatform } from "../pairing/platform";
import { App } from "../shell/App";
import type { Services } from "../shell/context";
import { type PageDef, collectPages } from "../shell/pages";
import { HashRouter } from "../shell/router";
import { DeviceStore } from "../storage/keystore";
import { Vault } from "../storage/vault";
import { buttonIn, until } from "./dom-wait";
import { FakeCloud } from "./fake-cloud";
import { FakeHub } from "./fake-hub";
import { ManualClock } from "./manual-clock";

export const crypto = webcrypto as unknown as Crypto;

const BUILD: BuildInfo = { webVersion: "0.2.0", minHubVersion: "0.2.0", relays: ["https://relay.example.invalid"], target: "web" };
/** The relay the fake hub names, one the build allows. */
const RELAY = "https://relay.example.invalid/";
const ANDROID =
  "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36";

/** A camera that is never there: these tests do not pair. */
const NO_CAMERA: CameraEnv = {
  getUserMedia: () => Promise.reject(new DOMException("no camera", "NotFoundError")),
  decodeFrame: () => null,
  nextFrame: () => () => {},
};

export interface Harness {
  hub: FakeHub;
  cloud: FakeCloud;
  clock: ManualClock;
  idb: IDBFactory;
  root: HTMLElement;
  /** The page's text. */
  text(): string;
  until(check: () => boolean, what: string): Promise<void>;
  /** Waits until the page's text contains `part`. */
  shows(part: string): Promise<void>;
  button(label: string): HTMLButtonElement;
  /** The link whose text is `label`. */
  link(label: string): HTMLAnchorElement;
  /** The field (input, textarea or select) of the label whose text is `label`. */
  field(label: string): HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement;
  /** Types `value` into the field of `label`, as a user would. */
  type(label: string, value: string): void;
  /** Chooses `value` in the select of `label`. */
  choose(label: string, value: string): void;
  /** Goes to `path`, as a click on a link would. */
  go(path: string): void;
  /** A vault on the test's storage, to read what a page stored. */
  vault(): Promise<Vault>;
  stop(): void;
}

/** Pairs a device with the fake hub directly, as an earlier visit would have. */
async function pairedBefore(hub: FakeHub, idb: IDBFactory): Promise<void> {
  const store = await DeviceStore.open({ indexedDB: idb, crypto, now: () => 1 });
  const key = crypto.getRandomValues(new Uint8Array(32));
  await store.savePending(key, { nodeId: hub.nodeId, relays: [...hub.relays] }, { label: "Phone", platform: "Test" });
  const paired = await hub.pair({ deviceKey: key, ticket: hub.ticket(), label: "Phone", platform: "Test" });
  await store.markPaired(paired);
  store.close();
}

/**
 * Starts the app at `path` with `pages`, once `prepare` has set the hub up, and waits until the hub is online.
 * Call `stop` at the end of the test.
 */
export async function startApp(options: {
  path: string;
  pages: Record<string, { page: PageDef }>;
  prepare?: (cloud: FakeCloud, hub: FakeHub) => void;
  /** Wraps each vault the pages open (`AppContext.openVault`), to watch or hold what they do with it. */
  wrapVault?: (vault: Vault) => Vault;
}): Promise<Harness> {
  const hub = new FakeHub();
  hub.relays = [RELAY];
  const cloud = new FakeCloud(hub);
  const clock = new ManualClock();
  const idb = new IDBFactory();
  options.prepare?.(cloud, hub);
  await pairedBefore(hub, idb);
  window.history.replaceState(null, "", `/#${options.path}`);
  const root = document.createElement("div");
  document.body.append(root);
  const items = new Map<string, string>();
  const services: Services = {
    build: BUILD,
    platform: detectPlatform({ userAgent: ANDROID, maxTouchPoints: 5 }, false),
    router: new HashRouter(window),
    pages: collectPages(options.pages),
    ticket: null,
    openStore: () => DeviceStore.open({ indexedDB: idb, crypto, now: () => clock.now() }),
    openVault: async () => {
      const vault = await Vault.open({ indexedDB: idb, crypto });
      return options.wrapVault === undefined ? vault : options.wrapVault(vault);
    },
    clock,
    transport: async () => hub,
    camera: NO_CAMERA,
    crypto,
    persist: async () => true,
    reload: () => {},
    tabStorage: { getItem: (key) => items.get(key) ?? null, setItem: (key, value) => void items.set(key, value) },
    onInstallOffer: () => () => {},
  };
  render(h(App, { services }), root);
  const text = (): string => root.textContent ?? "";
  const harness: Harness = {
    hub,
    cloud,
    clock,
    idb,
    root,
    text,
    until: (check, what) => until(check, what, root),
    shows: (part) => until(() => text().includes(part), `"${part}"`, root),
    button: (label) => buttonIn(root, label),
    link(label) {
      const found = [...root.querySelectorAll("a")].find((a) => a.textContent?.trim() === label);
      if (found === undefined) throw new Error(`no link "${label}" in: ${text()}`);
      return found;
    },
    field(label) {
      const found = [...root.querySelectorAll("label")].find((l) => l.textContent?.trim() === label);
      const field = found?.htmlFor ? root.querySelector(`#${found.htmlFor}`) : null;
      const ok =
        field instanceof HTMLInputElement || field instanceof HTMLTextAreaElement || field instanceof HTMLSelectElement;
      if (!ok) throw new Error(`no field "${label}" in: ${text()}`);
      return field;
    },
    type(label, value) {
      const field = harness.field(label);
      field.value = value;
      field.dispatchEvent(new Event("input", { bubbles: true }));
    },
    choose(label, value) {
      const field = harness.field(label);
      field.value = value;
      field.dispatchEvent(new Event("change", { bubbles: true }));
    },
    go: (path) => services.router.navigate(path),
    vault: () => Vault.open({ indexedDB: idb, crypto }),
    stop() {
      render(null, root);
      root.remove();
    },
  };
  await harness.until(() => root.querySelector(".status-online") !== null, "the hub to be online");
  return harness;
}
