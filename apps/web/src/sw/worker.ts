// SPDX-License-Identifier: Apache-2.0
//
// The service worker of H2 §9.6 item 5. It caches the app shell only: the page, the files of assets/ (the script, the
// stylesheet and the WebAssembly module), the web app manifest and its icons, as one build made them. It answers
// nothing else: no request to another origin (the relays, which carry all of the app's traffic over iroh: there is no
// HTTP API traffic in the browser), no other file of the origin (web-manifest.json, the notices, this script), and
// nothing but GET.
// - install: fetches every file of the shell with its SRI digest, past the HTTP cache, into the cache of this build.
//   A file the host does not serve as the build made it fails the install, and the browser keeps the worker it had.
// - activate: deletes the caches of other builds, and takes the open pages.
// - a page (/, /pair and /invite): from the network, so that a new release reaches the browser at once; from the cache only
//   when the network fails, so that the app opens offline.
// - a file of the shell: from the cache, as its name changes with its content; from the network if the cache lost it.
// Its updates come from the same host as the app, with the same risk (§9.6): the browser fetches this script again on
// visits, and Settings shows the version the app runs.
//
// This file is the worker's whole code: build/service-worker.ts compiles it, alone, into dist/sw.js, which calls
// startServiceWorker(self, <the shell of that build>). It imports nothing.

/** Every cache this worker makes starts with this, and only those are deleted. */
export const CACHE_PREFIX = "p2pc-shell-";

/** A file of the shell: its path from the origin's root, and its SRI digest. */
export interface ShellFile {
  readonly url: string;
  readonly integrity: string;
}

/** The shell of one build (build/service-worker.ts). */
export interface ShellConfig {
  /** The cache of this build: CACHE_PREFIX, the web version, and a digest of the shell and of this code. */
  readonly cache: string;
  /** The page, cached by the path every app page shares: `/` (pair/index.html and invite/index.html are the same file). */
  readonly page: ShellFile;
  /** The paths a navigation asks for the page by. */
  readonly navigations: readonly string[];
  /** The other files of the shell. */
  readonly files: readonly ShellFile[];
}

export interface ExtendableEventLike {
  waitUntil(promise: Promise<unknown>): void;
}

export interface FetchEventLike extends ExtendableEventLike {
  readonly request: Request;
  respondWith(response: Promise<Response>): void;
}

/** What the worker uses of its global scope (`self`). */
export interface WorkerScope {
  readonly location: { readonly origin: string };
  readonly caches: CacheStorage;
  readonly clients: { claim(): Promise<void> };
  fetch(request: Request): Promise<Response>;
  addEventListener(type: "install" | "activate", listener: (event: ExtendableEventLike) => void): void;
  addEventListener(type: "fetch", listener: (event: FetchEventLike) => void): void;
}

/** A response a navigation can take: the browser refuses one that came through a redirect (`/index.html` → `/`). */
function withoutRedirect(response: Response): Response {
  if (!response.redirected) return response;
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers: response.headers,
  });
}

export function startServiceWorker(scope: WorkerScope, config: ShellConfig): void {
  const origin = scope.location.origin;
  const absolute = (path: string): string => new URL(path, origin).href;
  const shell = new Set(config.files.map((file) => file.url));
  const navigations = new Set(config.navigations);

  async function precache(): Promise<void> {
    const cache = await scope.caches.open(config.cache);
    try {
      await Promise.all(
        [config.page, ...config.files].map(async (file) => {
          const request = new Request(absolute(file.url), {
            integrity: file.integrity,
            cache: "no-cache",
            credentials: "same-origin",
          });
          const response = await scope.fetch(request);
          if (!response.ok) throw new Error(`${file.url}: HTTP ${response.status}`);
          await cache.put(absolute(file.url), withoutRedirect(response));
        }),
      );
    } catch (error) {
      // No half-filled cache: the next install starts over.
      await scope.caches.delete(config.cache);
      throw error;
    }
  }

  async function dropOtherBuilds(): Promise<void> {
    const names = await scope.caches.keys();
    const others = names.filter((name) => name.startsWith(CACHE_PREFIX) && name !== config.cache);
    await Promise.all(others.map((name) => scope.caches.delete(name)));
    await scope.clients.claim();
  }

  async function cached(path: string): Promise<Response | undefined> {
    return await (await scope.caches.open(config.cache)).match(absolute(path));
  }

  async function page(request: Request): Promise<Response> {
    try {
      return await scope.fetch(request);
    } catch (error) {
      const response = await cached(config.page.url);
      if (response === undefined) throw error;
      return response;
    }
  }

  async function shellFile(request: Request, path: string): Promise<Response> {
    return (await cached(path)) ?? (await scope.fetch(request));
  }

  scope.addEventListener("install", (event) => event.waitUntil(precache()));
  scope.addEventListener("activate", (event) => event.waitUntil(dropOtherBuilds()));
  scope.addEventListener("fetch", (event) => {
    const { request } = event;
    if (request.method !== "GET") return;
    const url = new URL(request.url);
    if (url.origin !== origin) return;
    if (request.mode === "navigate") {
      if (navigations.has(url.pathname)) event.respondWith(page(request));
      return;
    }
    if (url.search === "" && shell.has(url.pathname)) event.respondWith(shellFile(request, url.pathname));
  });
}
