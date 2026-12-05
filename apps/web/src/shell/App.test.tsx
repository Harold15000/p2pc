// SPDX-License-Identifier: Apache-2.0
// @vitest-environment happy-dom

import { IDBFactory } from "fake-indexeddb";
import { webcrypto } from "node:crypto";
import { h, render } from "preact";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import type { BuildInfo } from "../build-info";
import { page as homePage } from "../pages/home.page";
import { page as pairPage } from "../pages/pair.page";
import { page as settingsPage } from "../pages/settings.page";
import type { CameraEnv } from "../pairing/camera";
import { detectPlatform } from "../pairing/platform";
import { DeviceStore } from "../storage/keystore";
import { Vault } from "../storage/vault";
import { FakeHub } from "../testing/fake-hub";
import { ManualClock } from "../testing/manual-clock";
import type { DeviceTransport } from "../transport/types";
import { FORGET_LOCALLY_WARNING } from "../ui/messages";
import { App } from "./App";
import type { Services } from "./context";
import { collectPages } from "./pages";
import { HashRouter } from "./router";

const crypto = webcrypto as unknown as Crypto;
const BUILD: BuildInfo = {
  webVersion: "0.2.0",
  minHubVersion: "0.2.0",
  relays: ["https://relay.example.com"],
  target: "web",
};
const IPHONE =
  "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1";
const ANDROID =
  "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36";
const HOSTILE = `<img src=x onerror="globalThis.pwned=1"><script>globalThis.pwned=1</script><a href="javascript:globalThis.pwned=1">x</a>`;

let hub: FakeHub;
let idb: IDBFactory;
let root: HTMLElement;
let reloads: number;

/** A camera whose frames hold the QR codes a test pushes, one per frame. */
class FakeCamera implements CameraEnv {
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

function tabStorage(): Pick<Storage, "getItem" | "setItem"> {
  const items = new Map<string, string>();
  return {
    getItem: (key) => items.get(key) ?? null,
    setItem: (key, value) => void items.set(key, value),
  };
}

function services(overrides: Partial<Services> = {}): Services {
  return {
    build: BUILD,
    platform: detectPlatform({ userAgent: ANDROID, maxTouchPoints: 5 }, false),
    router: new HashRouter(window),
    pages: collectPages({ home: { page: homePage }, pair: { page: pairPage }, settings: { page: settingsPage } }),
    ticket: null,
    openStore: () => DeviceStore.open({ indexedDB: idb, crypto, now: () => 1_700_000_000_000 }),
    openVault: () => Vault.open({ indexedDB: idb, crypto }),
    clock: new ManualClock(),
    transport: async () => hub,
    camera: new FakeCamera(),
    crypto,
    persist: async () => true,
    reload: () => {
      reloads++;
    },
    tabStorage: tabStorage(),
    onInstallOffer: () => () => {},
    ...overrides,
  };
}

/** Yields to the event loop until `check` holds; fails after a bounded number of turns, never on a clock. */
async function until(check: () => boolean, what: string): Promise<void> {
  for (let turn = 0; turn < 500; turn++) {
    if (check()) return;
    await new Promise((resolve) => setTimeout(resolve, 0));
  }
  throw new Error(`never happened: ${what}\n${text()}`);
}

function text(): string {
  return root.textContent ?? "";
}

function button(label: string): HTMLButtonElement {
  const found = [...root.querySelectorAll("button")].find((b) => b.textContent?.trim() === label);
  if (found === undefined) throw new Error(`no button "${label}" in: ${text()}`);
  return found as HTMLButtonElement;
}

function type(label: string, value: string): void {
  const found = [...root.querySelectorAll("label")].find((l) => l.textContent?.includes(label));
  const field = found?.htmlFor ? root.querySelector(`#${found.htmlFor}`) : null;
  if (!(field instanceof HTMLInputElement)) throw new Error(`no field "${label}" in: ${text()}`);
  field.value = value;
  field.dispatchEvent(new Event("input", { bubbles: true }));
}

/** Pairs a device with the fake hub directly, as an earlier visit would have. */
async function pairedBefore(label = "Phone"): Promise<void> {
  const store = await DeviceStore.open({ indexedDB: idb, crypto, now: () => 1 });
  const key = crypto.getRandomValues(new Uint8Array(32));
  await store.savePending(key, { nodeId: hub.nodeId, relays: [...hub.relays] }, { label, platform: "Test" });
  const paired = await hub.pair({ deviceKey: key, ticket: hub.ticket(), label, platform: "Test" });
  await store.markPaired(paired);
  store.close();
}

/** Corrupts the stored device key's ciphertext, through IndexedDB itself. */
async function corruptStoredKey(): Promise<void> {
  const db = await new Promise<IDBDatabase>((resolve, reject) => {
    const open = idb.open("p2pc");
    open.onsuccess = () => resolve(open.result);
    open.onerror = () => reject(open.error);
  });
  const tx = db.transaction("device", "readwrite");
  const store = tx.objectStore("device");
  const read = store.get("current");
  read.onsuccess = () => {
    const record = read.result as { sealedKey: { data: ArrayBuffer } };
    const data = new Uint8Array(record.sealedKey.data.slice(0));
    data[0] = (data[0] ?? 0) ^ 1;
    record.sealedKey.data = data.buffer;
    store.put(record, "current");
  };
  await new Promise<void>((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
  db.close();
}

beforeEach(() => {
  hub = new FakeHub();
  idb = new IDBFactory();
  reloads = 0;
  window.history.replaceState(null, "", "/#/");
  root = document.createElement("div");
  document.body.append(root);
  delete (globalThis as { pwned?: unknown }).pwned;
});

afterEach(() => {
  render(null, root);
  root.remove();
});

describe("the shell", () => {
  it("shows the pairing page to a browser that is not paired", async () => {
    render(h(App, { services: services() }), root);
    await until(() => text().includes("Scan pairing code"), "the pairing page");
    expect(window.location.hash).toBe("#/pair");
  });

  it("shows a page that does not exist as such", async () => {
    window.history.replaceState(null, "", "/#/nowhere");
    render(h(App, { services: services() }), root);
    await until(() => text().includes("This page does not exist"), "not found");
  });

  it("explains a browser that cannot store the pairing", async () => {
    const openStore = () => Promise.reject(new Error("IndexedDB is not available"));
    render(h(App, { services: services({ openStore }) }), root);
    await until(() => text().includes("cannot keep"), "the explanation");
    expect(text()).not.toContain("IndexedDB is not available");
  });

  it("asks to update the hub, and sends it nothing but GET /v1/server (§14.3)", async () => {
    await pairedBefore();
    hub.version = "0.1.0";
    window.history.replaceState(null, "", "/#/settings");
    render(h(App, { services: services() }), root);
    await until(() => text().includes("Update the P2PC app on your hub PC"), "the update message");
    expect(hub.requests.length).toBeGreaterThan(0);
    expect(hub.requests.every((r) => r.method === "GET" && r.path === "/v1/server")).toBe(true);
  });

  it("reloads once when the hub wants a newer web app (§14.3)", async () => {
    await pairedBefore();
    hub.minWebVersion = "0.3.0";
    render(h(App, { services: services() }), root);
    await until(() => text().includes("Reload"), "the reload button");
    expect(reloads).toBe(1);
  });

  it("when the hub revoked this device, says so and pairs again from scratch", async () => {
    await pairedBefore();
    for (const device of hub.devices.values()) device.revoked = true;
    render(h(App, { services: services() }), root);
    await until(() => text().includes("no longer paired"), "the revocation banner");
    button("Pair again").click();
    await until(() => text().includes("Scan pairing code"), "the pairing page");
    expect(window.location.hash).toBe("#/pair");
  });

  it("removes a stored key that no longer decrypts, and says why", async () => {
    await pairedBefore();
    await corruptStoredKey();
    render(h(App, { services: services() }), root);
    await until(() => text().includes("could not be read") && text().includes("Scan pairing code"), "the notice");
    expect(window.location.hash).toBe("#/pair");
  });
});

describe("/pair (§9.2, §9.3)", () => {
  it("pairs at once with the ticket from the address, then shows the hub's name", async () => {
    render(h(App, { services: services({ ticket: hub.ticket() }) }), root);
    await until(() => text().includes("Paired with Home"), "pairing");
    expect(hub.pairs).toHaveLength(1);
    expect(hub.pairs[0]?.label).toBe("Android phone (Chrome)");
    expect(hub.pairs[0]?.platform).toBe("Android Chrome");
  });

  it("shows a hub that nobody named as \"your cloud\" once paired (§5.3 step 3)", async () => {
    hub.name = "";
    render(h(App, { services: services({ ticket: hub.ticket() }) }), root);
    await until(() => text().includes("Paired with your cloud"), "pairing");
    expect(root.querySelector("main h1")?.textContent).toBe("Paired with your cloud");
    expect(root.querySelector(".topbar .hub-name")?.textContent).toBe("Your cloud");
  });

  it("tells a browser that is already paired with a hub that nobody named which cloud it is paired with", async () => {
    hub.name = "";
    await pairedBefore();
    window.history.replaceState(null, "", "/#/pair");
    render(h(App, { services: services() }), root);
    await until(() => text().includes("This browser is paired"), "the page");
    expect(text()).toContain("It is paired with your cloud.");
  });

  it("offers Install after pairing in an Android tab", async () => {
    let installs = 0;
    const offer = { prompt: async () => void installs++ };
    const onInstallOffer = (listener: (o: typeof offer) => void) => {
      listener(offer);
      return () => {};
    };
    render(h(App, { services: services({ ticket: hub.ticket(), onInstallOffer }) }), root);
    await until(() => text().includes("Paired with Home"), "pairing");
    button("Install").click();
    await until(() => installs === 1, "the install prompt");
  });

  it("on iOS in a browser tab, shows the three steps and keeps the ticket unused", async () => {
    const platform = detectPlatform({ userAgent: IPHONE, maxTouchPoints: 5 }, false);
    render(h(App, { services: services({ ticket: hub.ticket(), platform }) }), root);
    await until(() => text().includes("Add to Home Screen"), "the iOS steps");
    expect(text()).toContain("Open P2PC from your Home Screen");
    expect(text()).toContain("Tap Scan and scan the same QR code again");
    expect(hub.pairs).toHaveLength(0);

    button("Use in Safari anyway").click();
    await until(() => text().includes("Paired with Home"), "pairing in the tab");
    expect(text()).toContain("7 days");
  });

  it("from the Home Screen on iOS, pairs at once", async () => {
    const platform = detectPlatform({ userAgent: IPHONE, maxTouchPoints: 5 }, true);
    render(h(App, { services: services({ ticket: hub.ticket(), platform }) }), root);
    await until(() => text().includes("Paired with Home"), "pairing");
  });

  it("says why a ticket is refused", async () => {
    hub.failPairWith = "invalid_ticket";
    render(h(App, { services: services({ ticket: hub.ticket() }) }), root);
    await until(() => text().includes("This pairing code is not valid"), "the refusal");
  });

  it("refuses a ticket whose relays this build does not allow, with the §9.5 message", async () => {
    hub.relays = ["https://relay.example.net/"];
    render(h(App, { services: services({ ticket: hub.ticket() }) }), root);
    await until(() => text().includes("does not allow"), "the refusal");
    expect(hub.pairs).toHaveLength(0);
  });

  it("scans a pairing code with the camera, then turns the camera off", async () => {
    const camera = new FakeCamera();
    render(h(App, { services: services({ camera }) }), root);
    await until(() => text().includes("Scan pairing code"), "the pairing page");
    button("Scan pairing code").click();
    await until(() => camera.stopped.length === 1, "the camera");

    camera.codes.push("https://example.com/menu");
    await until(() => text().includes("not a P2PC pairing code"), "the wrong code");
    camera.codes.push(`https://p2pc.example.com/pair#${hub.ticket()}`);
    await until(() => text().includes("Paired with Home"), "pairing");
    expect(camera.stopped).toEqual([true]);
  });

  it("turns the camera off when the scan is cancelled", async () => {
    const camera = new FakeCamera();
    render(h(App, { services: services({ camera }) }), root);
    await until(() => text().includes("Scan pairing code"), "the pairing page");
    button("Scan pairing code").click();
    await until(() => camera.stopped.length === 1, "the camera");
    button("Cancel").click();
    await until(() => camera.stopped[0] === true, "the camera off");
  });

  it("explains a camera that the browser refused", async () => {
    const camera = new FakeCamera();
    camera.deny = true;
    render(h(App, { services: services({ camera }) }), root);
    await until(() => text().includes("Scan pairing code"), "the pairing page");
    button("Scan pairing code").click();
    await until(() => text().includes("Camera access was denied"), "the explanation");
  });

  it("pairs with a pasted pairing link", async () => {
    render(h(App, { services: services() }), root);
    await until(() => text().includes("Scan pairing code"), "the pairing page");
    type("pairing link", `https://p2pc.example.com/pair#${hub.ticket()}`);
    button("Pair").click();
    await until(() => text().includes("Paired with Home"), "pairing");
  });
});

describe("/settings (§9.2)", () => {
  it("shows the device, its scopes, the versions and the relay in use", async () => {
    await pairedBefore();
    window.history.replaceState(null, "", "/#/settings");
    render(h(App, { services: services() }), root);
    await until(() => text().includes("Hub version"), "the versions");
    await until(() => text().includes("https://relay.example.com/"), "the hub's answer");
    expect(text()).toContain("Phone");
    // templates:launch, in plain words.
    expect(text()).toContain("Start apps");
    expect(text()).toContain("How to verify this app");
  });

  it("shows a hub that nobody named as \"your cloud\", and says it is the cloud it forgets (§5.3 step 3)", async () => {
    hub.name = "";
    await pairedBefore();
    window.history.replaceState(null, "", "/#/settings");
    render(h(App, { services: services() }), root);
    await until(() => text().includes("https://relay.example.com/"), "the hub's answer");
    const terms = [...root.querySelectorAll("main dt")];
    const pairedWith = terms.find((dt) => dt.textContent === "Paired with")?.nextElementSibling;
    expect(pairedWith?.textContent).toBe("your cloud");
    expect(root.querySelector(".topbar .hub-name")?.textContent).toBe("Your cloud");
    button("Forget this cloud").click();
    await until(() => text().includes("Yes, forget this cloud"), "the confirmation");
    expect(text()).toContain("this browser will forget your cloud.");
  });

  it("forgets this cloud: the hub revokes the device and the browser forgets it", async () => {
    await pairedBefore();
    window.history.replaceState(null, "", "/#/settings");
    render(h(App, { services: services() }), root);
    await until(() => text().includes("Forget this cloud"), "the button");
    button("Forget this cloud").click();
    await until(() => text().includes("Yes, forget this cloud"), "the confirmation");
    button("Yes, forget this cloud").click();
    await until(() => text().includes("Scan pairing code"), "the pairing page");
    expect([...hub.devices.values()][0]?.revoked).toBe(true);
  });

  it("when the hub cannot be reached, forgets on this device only if asked", async () => {
    await pairedBefore();
    window.history.replaceState(null, "", "/#/settings");
    render(h(App, { services: services() }), root);
    await until(() => text().includes("Forget this cloud"), "the button");
    hub.reachable = false;
    button("Forget this cloud").click();
    await until(() => text().includes("Yes, forget this cloud"), "the confirmation");
    button("Yes, forget this cloud").click();
    await until(() => text().includes("could not be reached"), "the explanation");
    button("Forget on this device only").click();
    await until(() => text().includes("Scan pairing code"), "the pairing page");
    expect([...hub.devices.values()][0]?.revoked).toBe(false);
  });

  it("when the hub session could not start, wipes nothing and forgets on this device only if asked", async () => {
    await pairedBefore();
    window.history.replaceState(null, "", "/#/settings");
    const transport: DeviceTransport = {
      pair: (request) => hub.pair(request),
      open: () => Promise.reject(new Error("no connection")),
    };
    render(h(App, { services: services({ transport: async () => transport }) }), root);
    await until(() => text().includes("Forget this cloud"), "the button");
    button("Forget this cloud").click();
    await until(() => text().includes("Yes, forget this cloud"), "the confirmation");
    button("Yes, forget this cloud").click();
    await until(() => text().includes("could not be reached"), "the explanation");
    expect(text()).toContain(FORGET_LOCALLY_WARNING);
    expect((await idb.databases()).map((db) => db.name)).toContain("p2pc");
    button("Forget on this device only").click();
    await until(() => text().includes("Scan pairing code"), "the pairing page");
    expect([...hub.devices.values()][0]?.revoked).toBe(false);
  });
});

describe("untrusted text (SI-H2-12)", () => {
  it("renders hub and device names as text, never as markup", async () => {
    hub.name = HOSTILE;
    await pairedBefore(HOSTILE);
    window.history.replaceState(null, "", "/#/settings");
    render(h(App, { services: services() }), root);
    await until(() => text().includes("Hub version") && text().includes("onerror"), "the settings page");
    await until(() => text().includes("https://relay.example.com/"), "the hub's answer");

    expect(root.querySelectorAll("script, img, iframe, object, embed").length).toBe(0);
    expect([...root.querySelectorAll("a")].some((a) => a.getAttribute("href")?.startsWith("javascript:"))).toBe(false);
    expect(root.querySelector("[onerror]")).toBeNull();
    expect(text()).toContain(HOSTILE);
    expect((globalThis as { pwned?: unknown }).pwned).toBeUndefined();
  });
});
