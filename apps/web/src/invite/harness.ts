// SPDX-License-Identifier: Apache-2.0
//
// For the tests of the invite and transcribe pages: the whole app in a page of happy-dom, with a hub of the tests
// behind it and a device that paired on an earlier visit, and what a test reads and clicks the page with. Nothing
// here waits on a clock: `until` yields to the event loop a bounded number of times.

import { IDBFactory } from "fake-indexeddb";
import { webcrypto } from "node:crypto";
import { h, render } from "preact";

import type { BuildInfo } from "../build-info";
import type { CameraEnv } from "../pairing/camera";
import { detectPlatform } from "../pairing/platform";
import { App } from "../shell/App";
import type { Services } from "../shell/context";
import { collectPages } from "../shell/pages";
import { HashRouter } from "../shell/router";
import { DeviceStore } from "../storage/keystore";
import { Vault } from "../storage/vault";
import type { FakeHub } from "../testing/fake-hub";
import { ManualClock } from "../testing/manual-clock";

const crypto = webcrypto as unknown as Crypto;

export const BUILD: BuildInfo = {
  webVersion: "0.2.0",
  minHubVersion: "0.2.0",
  relays: ["https://relay.example.com"],
  target: "web",
};

export const IPHONE =
  "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1";
export const ANDROID =
  "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36";

/** Markup that would run if a page ever put text into the document as HTML: it sets `globalThis.pwned`. */
export const HOSTILE = `<img src=x onerror="globalThis.pwned=1"><script>globalThis.pwned=1</script><a href="javascript:globalThis.pwned=1">x</a>`;

/** A camera whose frames hold the QR codes a test pushes, one per frame. */
export class FakeCamera implements CameraEnv {
  readonly codes: string[] = [];
  readonly stopped: boolean[] = [];
  deny = false;

  async getUserMedia(): Promise<MediaStream> {
    if (this.deny) throw new DOMException("denied", "NotAllowedError");
    const index = this.stopped.push(false) - 1;
    const track = { kind: "video", stop: () => void (this.stopped[index] = true) } as unknown as MediaStreamTrack;
    // A real (happy-dom) stream, which a <video> accepts; happy-dom's has no getTracks().
    return Object.assign(new MediaStream([track]), { getTracks: () => [track] });
  }

  decodeFrame(): string | null {
    return this.codes.shift() ?? null;
  }

  nextFrame(callback: () => void): () => void {
    const id = setTimeout(callback, 0);
    return () => clearTimeout(id);
  }
}

/** A browser that paired with the hub on an earlier visit: its storage, and its device's name on that hub. */
export interface PairedBrowser {
  idb: IDBFactory;
  /** The hex of the device's key. */
  phone: string;
}

export interface MountOptions {
  hub: FakeHub;
  /** The page modules, as `import.meta.glob` gives them. */
  pages: Record<string, unknown>;
  /** The route the app opens on, such as `/invite`. */
  route: string;
  /** False: this browser never paired. */
  paired?: boolean;
  /** The browser that comes back (`pairedBrowser`). Absent: one that paired just before. */
  browser?: PairedBrowser;
  userAgent?: string;
  /** Whether the app runs from the Home Screen. */
  standalone?: boolean;
  build?: BuildInfo;
}

export interface Mounted {
  root: HTMLElement;
  camera: FakeCamera;
  router: HashRouter;
  /** The paired device as the hub of the tests names it: the hex of its key. Empty when not paired. */
  phone: string;
  text(): string;
  /** Everything the page holds: its text, every attribute, and what its fields hold. */
  held(): string;
  button(label: string): HTMLButtonElement;
  /** Whether a button with this label is on the page. */
  has(label: string): boolean;
  /** Puts `value` into the field with this label, as typing or pasting does. */
  type(label: string, value: string): void;
  /** Picks `file` in the page's file field, as the browser's file picker does. */
  pick(file: unknown): void;
  /** Chooses `value` in the list with this label. */
  choose(label: string, value: string): void;
  /** Yields to the event loop until `check` holds; fails after a bounded number of turns, never on a clock. */
  until(check: () => boolean, what: string): Promise<void>;
  unmount(): void;
}

function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

/** Pairs a device with the hub directly, as an earlier visit would have. */
export async function pairedBrowser(hub: FakeHub): Promise<PairedBrowser> {
  const idb = new IDBFactory();
  const store = await DeviceStore.open({ indexedDB: idb, crypto, now: () => 1 });
  const key = crypto.getRandomValues(new Uint8Array(32));
  const phone = hex(key);
  await store.savePending(key, { nodeId: hub.nodeId, relays: [...hub.relays] }, { label: "Phone", platform: "Test" });
  const paired = await hub.pair({ deviceKey: key, ticket: hub.ticket(), label: "Phone", platform: "Test" });
  await store.markPaired(paired);
  store.close();
  return { idb, phone };
}

/** Renders the app on `route`. The caller unmounts it. */
export async function mountApp(options: MountOptions): Promise<Mounted> {
  const browser = options.paired === false ? null : (options.browser ?? (await pairedBrowser(options.hub)));
  const idb = browser?.idb ?? new IDBFactory();
  const phone = browser?.phone ?? "";
  window.history.replaceState(null, "", `/#${options.route}`);
  const root = document.createElement("div");
  document.body.append(root);
  const camera = new FakeCamera();
  const router = new HashRouter(window);
  const items = new Map<string, string>();
  const services: Services = {
    build: options.build ?? BUILD,
    platform: detectPlatform(
      { userAgent: options.userAgent ?? ANDROID, maxTouchPoints: 5 },
      options.standalone ?? false,
    ),
    router,
    pages: collectPages(options.pages),
    ticket: null,
    openStore: () => DeviceStore.open({ indexedDB: idb, crypto, now: () => 1_700_000_000_000 }),
    openVault: () => Vault.open({ indexedDB: idb, crypto }),
    clock: new ManualClock(),
    transport: async () => options.hub,
    camera,
    crypto,
    persist: async () => true,
    reload: () => {},
    tabStorage: { getItem: (key) => items.get(key) ?? null, setItem: (key, value) => void items.set(key, value) },
    onInstallOffer: () => () => {},
  };
  render(h(App, { services }), root);

  const text = (): string => root.textContent ?? "";
  // The page's own buttons first: the shell's banner has a "Try again" of its own.
  const find = (label: string): HTMLButtonElement | undefined =>
    [...root.querySelectorAll<HTMLButtonElement>("main button"), ...root.querySelectorAll("button")].find(
      (b) => b.textContent?.trim() === label,
    );
  return {
    root,
    camera,
    router,
    phone,
    text,
    held() {
      const parts = [text()];
      for (const element of root.querySelectorAll("*")) {
        for (const attribute of element.attributes) parts.push(`${attribute.name}=${attribute.value}`);
        if (element instanceof HTMLInputElement || element instanceof HTMLTextAreaElement) parts.push(element.value);
      }
      return parts.join("\n");
    },
    button(label) {
      const found = find(label);
      if (found === undefined) throw new Error(`no button "${label}" in: ${text()}`);
      return found;
    },
    has: (label) => find(label) !== undefined,
    type(label, value) {
      const found = [...root.querySelectorAll("label")].find((l) => l.textContent?.includes(label));
      const field = found?.htmlFor ? root.querySelector(`#${found.htmlFor}`) : null;
      if (!(field instanceof HTMLInputElement)) throw new Error(`no field "${label}" in: ${text()}`);
      field.value = value;
      field.dispatchEvent(new Event("input", { bubbles: true }));
    },
    pick(file) {
      const field = root.querySelector<HTMLInputElement>('input[type="file"]');
      if (field === null) throw new Error(`no file field in: ${text()}`);
      // The browser sets `files`, and the page reads the first of them.
      Object.defineProperty(field, "files", { configurable: true, value: [file] });
      field.dispatchEvent(new Event("change", { bubbles: true }));
    },
    choose(label, value) {
      const found = [...root.querySelectorAll("label")].find((l) => l.textContent?.includes(label));
      const field = found?.htmlFor ? root.querySelector(`#${found.htmlFor}`) : null;
      if (!(field instanceof HTMLSelectElement)) throw new Error(`no list "${label}" in: ${text()}`);
      field.value = value;
      field.dispatchEvent(new Event("change", { bubbles: true }));
    },
    async until(check, what) {
      for (let turn = 0; turn < 500; turn++) {
        if (check()) return;
        await new Promise((resolve) => setTimeout(resolve, 0));
      }
      throw new Error(`never happened: ${what}\n${text()}`);
    },
    unmount() {
      render(null, root);
      root.remove();
    },
  };
}
