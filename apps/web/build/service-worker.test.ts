// SPDX-License-Identifier: Apache-2.0
//
// dist/sw.js: src/sw/worker.ts compiled alone into a classic script, with the shell of the build (H2 §9.6 item 5).

import { runInNewContext } from "node:vm";

import { describe, expect, it } from "vitest";

import { CACHE_PREFIX } from "../src/sw/worker";
import { integrityOf } from "./html";
import {
  NAVIGATIONS,
  ServiceWorkerError,
  compileWorker,
  isShellFile,
  serviceWorkerFile,
  serviceWorkerScript,
  shellConfig,
  workerCode,
} from "./service-worker";

const encode = (text: string) => new TextEncoder().encode(text);
const PAGE = encode("<!doctype html><title>P2PC</title>");
const FILES = new Map<string, Uint8Array>([
  ["assets/index-1a2b.js", encode("console.log(1)")],
  ["assets/index-3c4d.css", encode("p{}")],
  ["manifest.webmanifest", encode("{}")],
  ["icons/icon-192.png", encode("png")],
  ["index.html", PAGE],
  ["pair/index.html", PAGE],
  ["invite/index.html", PAGE],
  ["THIRD-PARTY-NOTICES.txt", encode("notices")],
  ["_headers", encode("/*")],
  ["sw.js", encode("old")],
]);
const WORKER = workerCode();

describe("isShellFile", () => {
  it("is what the page needs to start: assets/, the web app manifest and its icons", () => {
    expect([...FILES.keys()].filter(isShellFile)).toEqual([
      "assets/index-1a2b.js",
      "assets/index-3c4d.css",
      "manifest.webmanifest",
      "icons/icon-192.png",
    ]);
  });
});

describe("shellConfig", () => {
  it("lists the page under / and the shell's files sorted, each with its SRI digest", () => {
    const config = shellConfig("0.3.0", PAGE, FILES, WORKER);
    expect(config.page).toEqual({ url: "/", integrity: integrityOf(PAGE) });
    expect(config.navigations).toEqual(NAVIGATIONS);
    expect(NAVIGATIONS).toEqual([
      "/",
      "/index.html",
      "/pair",
      "/pair/",
      "/pair/index.html",
      "/invite",
      "/invite/",
      "/invite/index.html",
    ]);
    expect(config.files).toEqual(
      ["assets/index-1a2b.js", "assets/index-3c4d.css", "icons/icon-192.png", "manifest.webmanifest"].map((path) => ({
        url: `/${path}`,
        integrity: integrityOf(FILES.get(path) as Uint8Array),
      })),
    );
  });

  it("names the cache after the web version, the shell and the worker's code, so that every build gets its own", () => {
    const config = shellConfig("0.3.0", PAGE, FILES, WORKER);
    expect(config.cache).toMatch(new RegExp(`^${CACHE_PREFIX}0\\.3\\.0-[0-9a-f]{16}$`));
    expect(shellConfig("0.3.0", PAGE, new Map([...FILES].reverse()), WORKER).cache).toBe(config.cache);
    const changed = new Map(FILES).set("assets/index-1a2b.js", encode("console.log(2)"));
    expect(shellConfig("0.3.0", PAGE, changed, WORKER).cache).not.toBe(config.cache);
    expect(shellConfig("0.3.0", encode("other page"), FILES, WORKER).cache).not.toBe(config.cache);
    expect(shellConfig("0.3.1", PAGE, FILES, WORKER).cache).not.toBe(config.cache);
    // A new worker for the same shell must not share the cache of the worker it replaces: a failed install deletes
    // its own cache.
    expect(shellConfig("0.3.0", PAGE, FILES, `${WORKER}\n;`).cache).not.toBe(config.cache);
  });

  it("refuses a shell file whose path a URL would have to escape, which the worker would never match", () => {
    for (const path of ["assets/a b.js", "assets/é.js", "icons/a#b.png", "assets/a?b.js", "assets/a%41.js"]) {
      const files = new Map(FILES).set(path, encode("x"));
      expect(() => shellConfig("0.3.0", PAGE, files, WORKER), path).toThrow(ServiceWorkerError);
    }
  });
});

describe("compileWorker", () => {
  it("makes JavaScript with no import, no export and no type", () => {
    expect(WORKER).toContain("function startServiceWorker(scope, config)");
    expect(WORKER).not.toMatch(/^\s*(import|export)\b|\binterface\b|\brequire\(/m);
  });

  it("refuses a worker that imports a module, which a classic script cannot load", () => {
    for (const source of [
      'import { x } from "./y";\nexport const a = x;\n',
      'export * from "./y";\n',
      'export const load = () => import("./y");\n',
    ]) {
      expect(() => compileWorker(source), source).toThrow(ServiceWorkerError);
    }
    expect(compileWorker('import type { X } from "./y";\nexport const a: X | null = null;\n')).not.toContain("require(");
  });

  it("refuses a worker that does not parse", () => {
    expect(() => compileWorker("export const = ;")).toThrow(ServiceWorkerError);
  });
});

/** Runs a worker script as a browser would, with a scope that records its listeners and its fetches. */
function run(script: string) {
  const listeners = new Map<string, (event: unknown) => void>();
  const fetched: Array<{ url: string; integrity: string }> = [];
  const stores = new Map<string, Map<string, Response>>();
  const self = {
    location: { origin: "https://web.example.invalid" },
    caches: {
      open: async (name: string) => {
        const store = stores.get(name) ?? new Map<string, Response>();
        stores.set(name, store);
        return {
          put: async (url: string, response: Response) => void store.set(url, response),
          match: async (url: string) => store.get(url),
        };
      },
      keys: async () => [...stores.keys()],
      delete: async (name: string) => stores.delete(name),
    },
    clients: { claim: async () => undefined },
    fetch: async (request: Request) => {
      fetched.push({ url: request.url, integrity: request.integrity });
      return new Response("x");
    },
    addEventListener: (type: string, listener: (event: unknown) => void) => void listeners.set(type, listener),
  };
  runInNewContext(script, { self, URL, Request, Response });
  return { listeners, fetched, stores };
}

describe("serviceWorkerFile", () => {
  const config = shellConfig("0.3.0", PAGE, FILES, WORKER);
  const script = serviceWorkerFile("0.3.0", PAGE, FILES);

  it("is the worker started with the shell of the build", () => {
    expect(script).toBe(serviceWorkerScript(WORKER, config));
    expect(script).toContain(`exports.startServiceWorker(self, ${JSON.stringify(config)});`);
  });

  it("is a classic script: no import, no export", () => {
    expect(script).not.toMatch(/^\s*(import|export)\b/m);
    expect(script).toMatch(/^(\/\/.*\n)*"use strict";\n/);
  });

  it("registers its listeners, and precaches the shell of the build on install", async () => {
    const worker = run(script);
    expect([...worker.listeners.keys()].sort()).toEqual(["activate", "fetch", "install"]);
    const waits: Array<Promise<unknown>> = [];
    worker.listeners.get("install")?.({ waitUntil: (p: Promise<unknown>) => waits.push(p) });
    await Promise.all(waits);
    expect(worker.fetched).toEqual(
      [config.page, ...config.files].map((f) => ({ url: `https://web.example.invalid${f.url}`, integrity: f.integrity })),
    );
    expect([...worker.stores.keys()]).toEqual([config.cache]);
  });

  it("is the same text for the same build", () => {
    expect(serviceWorkerFile("0.3.0", PAGE, new Map([...FILES].reverse()))).toBe(script);
  });
});
