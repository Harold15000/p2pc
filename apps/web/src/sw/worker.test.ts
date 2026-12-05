// SPDX-License-Identifier: Apache-2.0
//
// The service worker of H2 §9.6 item 5, against fake caches, a fake network and fake events: it caches the app shell
// only, and answers nothing else.

import { describe, expect, it } from "vitest";

import {
  CACHE_PREFIX,
  type ExtendableEventLike,
  type FetchEventLike,
  type ShellConfig,
  type WorkerScope,
  startServiceWorker,
} from "./worker";

const ORIGIN = "https://web.example.invalid";

const CONFIG: ShellConfig = {
  cache: `${CACHE_PREFIX}0.3.0-0123456789abcdef`,
  page: { url: "/", integrity: "sha384-page" },
  navigations: ["/", "/index.html", "/pair", "/pair/", "/pair/index.html"],
  files: [
    { url: "/assets/index-1a2b.js", integrity: "sha384-js" },
    { url: "/assets/index-3c4d.css", integrity: "sha384-css" },
    { url: "/assets/p2pc_device_wasm_bg-5e6f.wasm", integrity: "sha384-wasm" },
    { url: "/manifest.webmanifest", integrity: "sha384-manifest" },
  ],
};

const BODIES: Record<string, string> = {
  "/": "<!doctype html><title>shell</title>",
  "/assets/index-1a2b.js": "console.log(1)",
  "/assets/index-3c4d.css": "p{}",
  "/assets/p2pc_device_wasm_bg-5e6f.wasm": "\0asm",
  "/manifest.webmanifest": "{}",
};

class FakeCache {
  readonly entries = new Map<string, Response>();

  async put(request: string, response: Response): Promise<void> {
    this.entries.set(new URL(request).pathname, response);
  }

  async match(request: string): Promise<Response | undefined> {
    return this.entries.get(new URL(request).pathname)?.clone();
  }
}

class FakeCaches {
  readonly stores = new Map<string, FakeCache>();

  async open(name: string): Promise<FakeCache> {
    const cache = this.stores.get(name) ?? new FakeCache();
    this.stores.set(name, cache);
    return cache;
  }

  async keys(): Promise<string[]> {
    return [...this.stores.keys()];
  }

  async delete(name: string): Promise<boolean> {
    return this.stores.delete(name);
  }
}

type Network = (request: Request) => Promise<Response>;

/** The network of a host that serves the shell's files. */
const host: Network = async (request) => {
  const body = BODIES[new URL(request.url).pathname];
  return body === undefined ? new Response("not found", { status: 404 }) : new Response(body, { status: 200 });
};

const offline: Network = async () => {
  throw new TypeError("Failed to fetch");
};

function worker(network: Network = host) {
  const listeners = new Map<string, (event: never) => void>();
  const caches = new FakeCaches();
  const requests: Request[] = [];
  const state = { claimed: 0, network };
  const scope: WorkerScope = {
    location: { origin: ORIGIN },
    caches: caches as unknown as CacheStorage,
    clients: {
      claim: async () => {
        state.claimed += 1;
      },
    },
    fetch: (request) => {
      requests.push(request);
      return state.network(request);
    },
    addEventListener: (type: string, listener: (event: never) => void) => {
      listeners.set(type, listener);
    },
  };
  startServiceWorker(scope, CONFIG);

  async function lifecycle(type: "install" | "activate"): Promise<void> {
    const waits: Array<Promise<unknown>> = [];
    const event: ExtendableEventLike = { waitUntil: (promise) => waits.push(promise) };
    (listeners.get(type) as (event: ExtendableEventLike) => void)(event);
    await Promise.all(waits);
  }

  /** Dispatches a fetch event; the response the worker gave, or `null` when it left the request alone. */
  async function fetch(url: string, init: { method?: string; navigate?: boolean } = {}): Promise<Response | null> {
    const request = new Request(new URL(url, ORIGIN), { method: init.method ?? "GET" });
    // `new Request` cannot make a navigation request; the browser does.
    if (init.navigate === true) Object.defineProperty(request, "mode", { value: "navigate" });
    let response: Promise<Response> | null = null;
    const event: FetchEventLike = {
      request,
      waitUntil: () => undefined,
      respondWith: (r) => {
        response = r;
      },
    };
    (listeners.get("fetch") as (event: FetchEventLike) => void)(event);
    return response === null ? null : await response;
  }

  return { lifecycle, fetch, caches, requests, state };
}

async function text(response: Response | null): Promise<string> {
  expect(response).not.toBeNull();
  return await (response as Response).text();
}

describe("install", () => {
  it("fetches the page and every file of the shell with its SRI digest, past the HTTP cache, into this build's cache", async () => {
    const w = worker();
    await w.lifecycle("install");
    const fetched = w.requests.map((r) => [new URL(r.url).pathname, r.integrity, r.cache, r.credentials]);
    expect(fetched).toEqual(
      [CONFIG.page, ...CONFIG.files].map((f) => [f.url, f.integrity, "no-cache", "same-origin"]),
    );
    expect([...w.caches.stores.keys()]).toEqual([CONFIG.cache]);
    const cached = w.caches.stores.get(CONFIG.cache)?.entries;
    expect([...(cached?.keys() ?? [])].sort()).toEqual(Object.keys(BODIES).sort());
  });

  it("fails, and keeps no half-filled cache, when a file is missing or does not match its digest", async () => {
    const missing = worker(async (request) =>
      new URL(request.url).pathname.endsWith(".wasm") ? new Response("", { status: 404 }) : host(request),
    );
    await expect(missing.lifecycle("install")).rejects.toThrow(/wasm/);
    expect(missing.caches.stores.size).toBe(0);
    // The browser rejects a response whose bytes do not match the request's integrity.
    const tampered = worker(async (request) =>
      new URL(request.url).pathname.endsWith(".js") ? Promise.reject(new TypeError("integrity")) : host(request),
    );
    await expect(tampered.lifecycle("install")).rejects.toThrow(TypeError);
    expect(tampered.caches.stores.size).toBe(0);
  });

  it("stores a page that came through a redirect as a plain response, which a navigation can take", async () => {
    const w = worker(async (request) => {
      const response = await host(request);
      if (new URL(request.url).pathname === "/") Object.defineProperty(response, "redirected", { value: true });
      return response;
    });
    await w.lifecycle("install");
    const page = await w.caches.stores.get(CONFIG.cache)?.match(`${ORIGIN}/`);
    expect(page?.redirected).toBe(false);
    expect(await page?.text()).toBe(BODIES["/"]);
  });
});

describe("activate", () => {
  it("deletes the shell caches of other builds, keeps any other cache, and takes the open pages", async () => {
    const w = worker();
    await w.caches.open(`${CACHE_PREFIX}0.2.0-fedcba9876543210`);
    await w.caches.open("someone-else");
    await w.lifecycle("install");
    await w.lifecycle("activate");
    expect([...w.caches.stores.keys()].sort()).toEqual([CONFIG.cache, "someone-else"].sort());
    expect(w.state.claimed).toBe(1);
  });
});

describe("fetch", () => {
  it("opens a page from the network, so a new release reaches the browser at once", async () => {
    const w = worker();
    await w.lifecycle("install");
    w.state.network = async () => new Response("<!doctype html><title>newer</title>");
    expect(await text(await w.fetch("/", { navigate: true }))).toBe("<!doctype html><title>newer</title>");
    expect(await text(await w.fetch("/pair?x=1", { navigate: true }))).toBe("<!doctype html><title>newer</title>");
  });

  it("opens every page from the cache when the network fails", async () => {
    const w = worker();
    await w.lifecycle("install");
    w.state.network = offline;
    for (const path of CONFIG.navigations) {
      expect(await text(await w.fetch(path, { navigate: true })), path).toBe(BODIES["/"]);
    }
  });

  it("gives the shell's files from the cache, and from the network only if the cache lost one", async () => {
    const w = worker();
    await w.lifecycle("install");
    w.state.network = offline;
    for (const file of CONFIG.files) {
      expect(await text(await w.fetch(file.url)), file.url).toBe(BODIES[file.url]);
    }
    w.caches.stores.get(CONFIG.cache)?.entries.delete("/assets/index-1a2b.js");
    w.state.network = host;
    expect(await text(await w.fetch("/assets/index-1a2b.js"))).toBe(BODIES["/assets/index-1a2b.js"]);
  });

  it("leaves every other request alone: other origins, other files, other methods, other navigations", async () => {
    const w = worker();
    await w.lifecycle("install");
    for (const url of [
      "https://relay.example.invalid/ping",
      "https://web.example.invalid.attacker.example/assets/index-1a2b.js",
      "/web-manifest.json",
      "/web-manifest.json.minisig",
      "/sw.js",
      "/THIRD-PARTY-NOTICES.txt",
      "/assets/other-9z9z.js",
      "/assets/index-1a2b.js?x=1",
    ]) {
      expect(await w.fetch(url), url).toBeNull();
    }
    expect(await w.fetch("/assets/index-1a2b.js", { method: "POST" })).toBeNull();
    expect(await w.fetch("/web-manifest.json", { navigate: true })).toBeNull();
    expect(await w.fetch("https://relay.example.invalid/", { navigate: true })).toBeNull();
  });
});
