// SPDX-License-Identifier: Apache-2.0
//
// dist/sw.js, the service worker of H2 §9.6 item 5: src/sw/worker.ts compiled on its own into a classic script that
// starts the worker with the shell of its build. The shell is what the page needs to start offline: the page
// (index.html, which /pair also serves), the files of assets/, and the web app manifest with its icons, each with its
// SRI digest, so that the worker caches only the bytes this build made. Nothing else is in it: not sw.js, not the
// notices, not web-manifest.json and its signature, not the host's config files.

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import ts from "typescript";

import { CACHE_PREFIX, type ShellConfig, type ShellFile } from "../src/sw/worker.ts";
import { integrityOf } from "./html.ts";

export class ServiceWorkerError extends Error {
  override name = "ServiceWorkerError";
}

/** The paths a browser opens the app by: its root, and /pair, where the pairing QR code points (§5.2). */
export const NAVIGATIONS: readonly string[] = ["/", "/index.html", "/pair", "/pair/", "/pair/index.html"];

const WORKER_SOURCE = fileURLToPath(new URL("../src/sw/worker.ts", import.meta.url));

/** A path that is the same in a URL: segments of unreserved characters, none `.` or `..`. */
const SEGMENT = /^[A-Za-z0-9._~-]+$/;

function isUrlPath(path: string): boolean {
  return path.split("/").every((segment) => SEGMENT.test(segment) && segment !== "." && segment !== "..");
}

/** Whether a file of the build belongs to the shell. */
export function isShellFile(path: string): boolean {
  return path.startsWith("assets/") || path.startsWith("icons/") || path === "manifest.webmanifest";
}

/** The worker's TypeScript as JavaScript: a CommonJS module body that must import nothing. */
export function compileWorker(source: string): string {
  const output = ts.transpileModule(source, {
    fileName: "worker.ts",
    reportDiagnostics: true,
    compilerOptions: {
      target: ts.ScriptTarget.ES2022,
      module: ts.ModuleKind.CommonJS,
      isolatedModules: true,
      removeComments: true,
      newLine: ts.NewLineKind.LineFeed,
    },
  });
  const diagnostic = output.diagnostics?.[0];
  if (diagnostic !== undefined) {
    const message = ts.flattenDiagnosticMessageText(diagnostic.messageText, "\n");
    throw new ServiceWorkerError(`the service worker does not compile: ${message}`);
  }
  if (/\brequire\(/.test(output.outputText)) {
    throw new ServiceWorkerError("the service worker imports a module, which a classic script cannot load");
  }
  return output.outputText;
}

/** src/sw/worker.ts, compiled. */
export function workerCode(): string {
  return compileWorker(readFileSync(WORKER_SOURCE, "utf8"));
}

/**
 * The shell of a build: its page (`index.html`), its files (path → bytes) and the compiled worker that will cache
 * them. The cache is named after the web version and a digest of the shell and of the worker, so that a new worker
 * never shares the cache of the one it replaces.
 */
export function shellConfig(
  webVersion: string,
  page: Uint8Array,
  files: ReadonlyMap<string, Uint8Array>,
  worker: string,
): ShellConfig {
  const shell: ShellFile[] = [];
  const paths = [...files.keys()].filter(isShellFile).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  for (const path of paths) {
    if (!isUrlPath(path)) throw new ServiceWorkerError(`${path}: the service worker caches only plain URL paths`);
    shell.push({ url: `/${path}`, integrity: integrityOf(files.get(path) as Uint8Array) });
  }
  const pageFile: ShellFile = { url: "/", integrity: integrityOf(page) };
  const digest = createHash("sha256")
    .update(worker)
    .update("\0")
    .update(JSON.stringify([pageFile, ...shell]))
    .digest("hex")
    .slice(0, 16);
  return { cache: `${CACHE_PREFIX}${webVersion}-${digest}`, page: pageFile, navigations: NAVIGATIONS, files: shell };
}

/** The text of sw.js: the compiled worker, started on `self` with `config`. */
export function serviceWorkerScript(worker: string, config: ShellConfig): string {
  return [
    "// The service worker of the P2PC web app (H2 spec, section 9.6 item 5): apps/web/src/sw/worker.ts, compiled by",
    "// apps/web/build/service-worker.ts and started with the shell of this build.",
    '"use strict";',
    "((exports) => {",
    worker.trimEnd(),
    `exports.startServiceWorker(self, ${JSON.stringify(config)});`,
    "})({});",
    "",
  ].join("\n");
}

/** dist/sw.js for a build: its web version, its page and its files (path → bytes). */
export function serviceWorkerFile(webVersion: string, page: Uint8Array, files: ReadonlyMap<string, Uint8Array>): string {
  const worker = workerCode();
  return serviceWorkerScript(worker, shellConfig(webVersion, page, files, worker));
}
