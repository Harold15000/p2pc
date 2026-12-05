// SPDX-License-Identifier: Apache-2.0
//
// Builds the web app (without the WebAssembly module) and checks what a static host would serve (H2 §9.5): the CSP
// <meta> before anything it governs, SRI on every script and stylesheet, one script bundle, /pair served by the same
// page, the headers file, the web app manifest with its icons, and the service worker (§9.6 item 5). Then builds it
// again, to check that the same sources give the same bytes (T2-34), and builds the desktop app's window (D3).

import { mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

import { build, resolveConfig } from "vite";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { CACHE_PREFIX, type ShellConfig } from "../src/sw/worker";
import { contentSecurityPolicy, securityHeaders } from "./csp";
import { ASSET_CACHE_CONTROL, cloudflareHeaders, parseCloudflareHeaders } from "./hosts";
import { integrityOf } from "./html";
import { NAVIGATIONS, isShellFile } from "./service-worker";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const RELAYS = ["https://relay.example.com"];
/** Every directory a build made, removed after the tests. */
const outputs: string[] = [];
let out = "";

function read(path: string, dir = out): Buffer {
  return readFileSync(join(dir, path));
}

function text(path: string): string {
  return read(path).toString("utf8");
}

/** Every file under `dir`, by its path from there. */
function files(dir: string): string[] {
  return readdirSync(dir, { recursive: true, withFileTypes: true })
    .filter((entry) => entry.isFile())
    .map((entry) => relative(dir, join(entry.parentPath, entry.name)).split(sep).join("/"));
}

/** The width and height in a PNG's IHDR chunk. */
function pngSize(bytes: Buffer): { width: number; height: number } {
  expect(bytes.subarray(1, 4).toString("latin1")).toBe("PNG");
  return { width: bytes.readUInt32BE(16), height: bytes.readUInt32BE(20) };
}

/**
 * Builds the app without the WebAssembly module, in `mode`, into a new directory. With NODE_ENV=production, as
 * `vite build` has it: Vitest sets NODE_ENV=test, under which Vite makes a development build (JSX with the source
 * files' paths, `import.meta.env.PROD` false), which is not what a host serves.
 */
async function buildApp(mode: "production" | "desktop"): Promise<string> {
  const dir = mkdtempSync(join(tmpdir(), "p2pc-web-build-"));
  outputs.push(dir);
  const saved = {
    relays: process.env.P2PC_WEB_RELAYS,
    wasm: process.env.P2PC_WEB_WITHOUT_WASM,
    nodeEnv: process.env.NODE_ENV,
  };
  process.env.P2PC_WEB_RELAYS = RELAYS.join(",");
  process.env.P2PC_WEB_WITHOUT_WASM = "1";
  process.env.NODE_ENV = "production";
  try {
    await build({
      root: ROOT,
      configFile: join(ROOT, "vite.config.ts"),
      mode,
      logLevel: "silent",
      build: { outDir: dir, emptyOutDir: true },
    });
  } finally {
    if (saved.relays === undefined) delete process.env.P2PC_WEB_RELAYS;
    else process.env.P2PC_WEB_RELAYS = saved.relays;
    if (saved.wasm === undefined) delete process.env.P2PC_WEB_WITHOUT_WASM;
    else process.env.P2PC_WEB_WITHOUT_WASM = saved.wasm;
    if (saved.nodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = saved.nodeEnv;
  }
  return dir;
}

beforeAll(async () => {
  out = await buildApp("production");
}, 120_000);

afterAll(() => {
  for (const dir of outputs) rmSync(dir, { recursive: true, force: true });
});

describe("the built web app (H2 §9.5)", () => {
  it("repeats the CSP in a <meta>, without frame-ancestors, before anything it governs", () => {
    const html = text("index.html");
    const meta = /<meta http-equiv="Content-Security-Policy" content="([^"]*)"\s*\/?>/.exec(html);
    expect(meta?.[1]).toBe(contentSecurityPolicy(RELAYS, { meta: true }));
    const at = html.indexOf(meta?.[0] ?? "<none>");
    expect(html.indexOf("<meta charset")).toBeLessThan(at);
    for (const tag of ["<link", "<script", "<style"]) {
      const first = html.indexOf(tag);
      if (first >= 0) expect(first, tag).toBeGreaterThan(at);
    }
  });

  it("loads one script bundle and every stylesheet with SRI, and nothing inline", () => {
    const html = text("index.html");
    const scripts = [...html.matchAll(/<script\b([^>]*)>/g)].map((m) => m[1] ?? "");
    const styles = [...html.matchAll(/<link\b([^>]*rel="stylesheet"[^>]*)>/g)].map((m) => m[1] ?? "");
    expect(scripts).toHaveLength(1);
    expect(styles.length).toBeGreaterThan(0);
    for (const attrs of [...scripts, ...styles]) {
      const url = /(?:src|href)="\/([^"]+)"/.exec(attrs)?.[1] ?? "<none>";
      expect(attrs, url).toContain(`integrity="${integrityOf(read(url))}"`);
    }
    expect(readdirSync(join(out, "assets")).filter((name) => name.endsWith(".js"))).toHaveLength(1);
    expect(html).not.toMatch(/\sstyle=|\son[a-z]+=/i);
  });

  it("serves /pair, where the pairing QR code points (§5.2), with the same page", () => {
    expect(text("pair/index.html")).toBe(text("index.html"));
  });

  it("serves /invite, where a new PC's QR code points (§5.4 step 2), with the same page", () => {
    expect(text("invite/index.html")).toBe(text("index.html"));
  });

  it("writes the page at exactly the paths a link opens, which web-manifest.json then lists (§9.6)", () => {
    expect(files(out).filter((path) => path.endsWith(".html")).sort()).toEqual([
      "index.html",
      "invite/index.html",
      "pair/index.html",
    ]);
  });

  it("writes the headers of §9.5 for the static host, as deploy/web/_headers has them for its relays", () => {
    expect(parseCloudflareHeaders(text("_headers"))).toEqual({
      "/*": Object.fromEntries(securityHeaders(RELAYS)),
      "/assets/*": { "Cache-Control": ASSET_CACHE_CONTROL },
    });
    expect(text("_headers")).toBe(cloudflareHeaders(RELAYS));
  });

  it("ships the web app manifest, with the icons it names at their sizes", () => {
    const manifest = JSON.parse(text("manifest.webmanifest")) as {
      start_url: string;
      display: string;
      icons: Array<{ src: string; sizes: string; type: string }>;
    };
    expect(manifest.start_url).toBe("/");
    expect(manifest.display).toBe("standalone");
    expect(manifest.icons.length).toBeGreaterThan(0);
    for (const icon of manifest.icons) {
      const [width, height] = icon.sizes.split("x").map(Number);
      expect(pngSize(read(icon.src.slice(1))), icon.src).toEqual({ width, height });
    }
    const touch = /<link rel="apple-touch-icon" href="\/([^"]+)"/.exec(text("index.html"))?.[1] ?? "<none>";
    expect(pngSize(read(touch))).toEqual({ width: 180, height: 180 });
  });

  it("ships the service worker with the shell of this build: the page, assets/, the manifest and its icons (§9.6)", () => {
    const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8")) as { version: string };
    const start = /^exports\.startServiceWorker\(self, (.*)\);$/m.exec(text("sw.js"));
    const config = JSON.parse(start?.[1] ?? "null") as ShellConfig;
    expect(config.cache.startsWith(`${CACHE_PREFIX}${pkg.version}-`)).toBe(true);
    expect(config.page).toEqual({ url: "/", integrity: integrityOf(read("index.html")) });
    expect(config.navigations).toEqual(NAVIGATIONS);
    expect(config.navigations).toContain("/invite");
    const shell = files(out).filter(isShellFile).sort();
    expect(shell).toContain("manifest.webmanifest");
    expect(shell.filter((path) => path.startsWith("assets/")).length).toBeGreaterThanOrEqual(2);
    expect(config.files).toEqual(shell.map((path) => ({ url: `/${path}`, integrity: integrityOf(read(path)) })));
  });

  it("ships the notices of the npm packages it bundles, each with its SPDX license and license text", () => {
    const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8")) as { dependencies: Record<string, string> };
    const notices = text("THIRD-PARTY-NOTICES.txt");
    expect(notices).toContain(`preact ${pkg.dependencies.preact}\nLicense: MIT\n`);
    expect(notices).toContain(`jsqr ${pkg.dependencies.jsqr}\nLicense: Apache-2.0\n`);
    expect(notices).toContain("The MIT License (MIT)");
    expect(notices).toContain("This build has no WebAssembly module.");
    expect(notices).not.toContain(ROOT);
  });
});

describe("a reproducible build (T2-34)", () => {
  it("gives the same bytes from the same sources in another directory, and names no path of this machine", async () => {
    const again = await buildApp("production");
    const names = files(out).sort();
    expect(files(again).sort()).toEqual(names);
    const repository = fileURLToPath(new URL("../../..", import.meta.url)).replace(/\/$/, "");
    for (const name of names) {
      const bytes = read(name);
      expect(bytes.equals(read(name, again)), name).toBe(true);
      for (const path of [repository, out, again]) expect(bytes.includes(path), `${name} names ${path}`).toBe(false);
    }
  }, 120_000);
});

/** The one script of the build in `dir`, as text. */
function bundleOf(dir: string): string {
  const scripts = readdirSync(join(dir, "assets")).filter((name) => name.endsWith(".js"));
  expect(scripts).toHaveLength(1);
  return read(`assets/${scripts[0] ?? ""}`, dir).toString("utf8");
}

describe("the desktop app's build (D3): the app's `frontendDist`, under the app's own CSP (H2 §8.9)", () => {
  let desktop = "";

  beforeAll(async () => {
    desktop = await buildApp("desktop");
  }, 120_000);

  it("is written to the folder the desktop app embeds (tauri.conf.json's `build.frontendDist`)", async () => {
    // Vite's own reading of vite.config.ts in this mode, without the test's outDir: a folder that moved on one side
    // only would leave the app embedding nothing, or an old build.
    const config = await resolveConfig(
      { root: ROOT, configFile: join(ROOT, "vite.config.ts"), mode: "desktop", logLevel: "silent" },
      "build",
    );
    const app = join(ROOT, "..", "desktop", "src-tauri");
    const tauri = JSON.parse(readFileSync(join(app, "tauri.conf.json"), "utf8")) as { build: { frontendDist: string } };
    expect(resolve(app, tauri.build.frontendDist)).toBe(resolve(ROOT, config.build.outDir));
  });

  it("writes the window's page as index.html and the uninstaller's as uninstall.html, without the browser's files", () => {
    // No service worker (§9.6 item 5), headers file, manifest or icons: no host serves this build to a browser.
    expect(files(desktop).filter((path) => !path.startsWith("assets/")).sort()).toEqual([
      "THIRD-PARTY-NOTICES.txt",
      "index.html",
      "uninstall.html",
    ]);
    expect(read("uninstall.html", desktop).equals(read("index.html", desktop))).toBe(true);
  });

  it("loads one script and its stylesheet from the app with SRI, and nothing inline or remote; the app sets the CSP", () => {
    const html = read("index.html", desktop).toString("utf8");
    expect(html).not.toContain("Content-Security-Policy");
    const scripts = [...html.matchAll(/<script\b([^>]*)>/g)].map((m) => m[1] ?? "");
    const styles = [...html.matchAll(/<link\b([^>]*rel="stylesheet"[^>]*)>/g)].map((m) => m[1] ?? "");
    expect(scripts).toHaveLength(1);
    expect(styles.length).toBeGreaterThan(0);
    for (const attrs of [...scripts, ...styles]) {
      const url = /(?:src|href)="\/([^"]+)"/.exec(attrs)?.[1] ?? "<none>";
      expect(attrs, url).toContain(`integrity="${integrityOf(read(url, desktop))}"`);
    }
    expect(html).not.toMatch(/\sstyle=|\son[a-z]+=/i);
    expect(html).not.toMatch(/(?:src|href)="(?:[a-z]+:)?\/\//i);
    expect(html).not.toContain("manifest");
  });

  it("runs the desktop app's pages over its commands and the Tauri transport, without WebAssembly or a service worker", () => {
    const code = bundleOf(desktop);
    expect(code).toContain("uninstall_run");
    expect(code).toContain("device_open");
    expect(code).not.toContain("serviceWorker");
    expect(code).not.toContain(".wasm");
    expect(files(desktop).some((path) => path.endsWith(".wasm"))).toBe(false);
  });

  it("leaves the desktop app's pages and its transport out of the browser's build", () => {
    const code = bundleOf(out);
    expect(code).not.toContain("uninstall_run");
    expect(code).not.toContain("device_open");
  });

  it("gives the same bytes from the same sources", async () => {
    const again = await buildApp("desktop");
    const names = files(desktop).sort();
    expect(files(again).sort()).toEqual(names);
    for (const name of names) expect(read(name, desktop).equals(read(name, again)), name).toBe(true);
  }, 120_000);
});
