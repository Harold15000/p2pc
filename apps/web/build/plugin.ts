// SPDX-License-Identifier: Apache-2.0
//
// The build steps of H2 §9.5 as Vite plugins:
// - the CSP <meta> in index.html, right after the charset;
// - Subresource Integrity on every script and stylesheet index.html loads, which requires the whole app to be one
//   script (a chunk loaded with `import()` would escape it), and on the WebAssembly file (`virtual:p2pc-wasm`);
// - `pair/index.html` and `invite/index.html`, the same page, for the pairing link `https://<origin>/pair#…` (§5.2)
//   and a new PC's invite link `https://<origin>/invite#…` (§5.4 step 2) (pages.ts);
// - `_headers` with the headers of §9.5 (Cloudflare Pages' file, as deploy/web/ has it: hosts.ts), the web app
//   manifest and its icons;
// - THIRD-PARTY-NOTICES.txt, the notices of the packages the app and its WebAssembly module ship (notices.ts);
// - sw.js, the service worker of §9.6 item 5 with the shell of this build (service-worker.ts), in the browser's build
//   only.
// The desktop app's build (D3) is its window: desktop.html, written as index.html and uninstall.html (pages.ts), with
// SRI and the notices but none of a host's files, and no CSP <meta>, because the app sets the CSP of §8.9 itself.

import type { Plugin } from "vite";

import { HostConfigError, cloudflareHeaders } from "./hosts.ts";
import { HtmlError, addIntegrity, withCspMeta } from "./html.ts";
import { iconPng } from "./icons.ts";
import { APPLE_TOUCH_ICON, ICONS, webManifest } from "./manifest.ts";
import { NoticeError } from "./notices.ts";
import { DESKTOP_PAGE, DESKTOP_PAGE_FILES, PAGE_FILES } from "./pages.ts";
import { ServiceWorkerError, serviceWorkerFile } from "./service-worker.ts";
import { WASM_MODULE_ID, wasmAssetModule } from "./wasm-asset.ts";

export interface P2pcBuildOptions {
  /** The browser's build, which a static host serves (§9.5), or the desktop app's window (D3). */
  target: "web" | "desktop";
  /** The relay origins of this build (`P2PC_WEB_RELAYS`). */
  relays: readonly string[];
  /** The WebAssembly file, or `null` in a build without it. */
  wasm: { path: string; bytes: Uint8Array } | null;
  /** The text of THIRD-PARTY-NOTICES.txt, made when the build writes its files. */
  notices: () => string;
  /** The service worker's web version (package.json `version`), or `null` in a build without a service worker. */
  serviceWorker: { webVersion: string } | null;
}

/** The files the build adds besides the bundle and the headers, by their path in the output. */
export function staticFiles(): Map<string, string | Uint8Array> {
  const files = new Map<string, string | Uint8Array>();
  files.set("manifest.webmanifest", `${JSON.stringify(webManifest(), null, 2)}\n`);
  for (const icon of [...ICONS, APPLE_TOUCH_ICON]) files.set(icon.file, iconPng(icon.size, icon.shape));
  return files;
}

function contentType(path: string): string {
  return path.endsWith(".png") ? "image/png" : "application/manifest+json";
}

export function p2pcBuild(options: P2pcBuildOptions): Plugin[] {
  const wasmId = `\0${WASM_MODULE_ID}`;
  const encoder = new TextEncoder();
  const web = options.target === "web";
  const source = web ? "index.html" : DESKTOP_PAGE;
  return [
    {
      name: "p2pc:wasm-asset",
      resolveId(id) {
        return id === WASM_MODULE_ID ? wasmId : null;
      },
      load(id) {
        return id === wasmId ? wasmAssetModule(options.wasm) : null;
      },
    },
    {
      name: "p2pc:csp-meta",
      // The development server needs inline styles and its own WebSocket, which the CSP would block. The desktop
      // app's CSP is the app's (§8.9): a <meta> would add the browser's policy to it, which refuses the app's IPC.
      apply: (_config, env) => env.command === "build" && web,
      transformIndexHtml: { order: "pre", handler: (html) => withCspMeta(html, options.relays) },
    },
    {
      name: "p2pc:dev-static-files",
      apply: "serve",
      configureServer(server) {
        let files: Map<string, string | Uint8Array> | null = null;
        server.middlewares.use((request, response, next) => {
          const path = (request.url ?? "").split(/[?#]/, 1)[0]?.slice(1) ?? "";
          files ??= staticFiles();
          const file = files.get(path);
          if (file === undefined) {
            next();
            return;
          }
          response.setHeader("Content-Type", contentType(path));
          response.end(file);
        });
      },
    },
    {
      name: "p2pc:integrity",
      apply: "build",
      enforce: "post",
      generateBundle: {
        order: "post",
        handler(_output, bundle) {
          const chunks = Object.values(bundle).filter((file) => file.type === "chunk");
          if (chunks.length !== 1) {
            this.error(
              `the app must be one script for SRI to cover it (§9.5), but the build made ` +
                chunks.map((chunk) => chunk.fileName).join(", "),
            );
          }
          const page = bundle[source];
          if (page?.type !== "asset" || typeof page.source !== "string") this.error(`the build made no ${source}`);
          const files = new Map<string, Uint8Array>();
          for (const file of Object.values(bundle)) {
            if (file.type === "chunk") files.set(file.fileName, encoder.encode(file.code));
            else files.set(file.fileName, typeof file.source === "string" ? encoder.encode(file.source) : file.source);
          }
          let html: string;
          try {
            html = addIntegrity(page.source, files);
          } catch (error) {
            if (error instanceof HtmlError) this.error(error.message);
            throw error;
          }
          delete bundle[source];
          for (const fileName of web ? PAGE_FILES : DESKTOP_PAGE_FILES) {
            this.emitFile({ type: "asset", fileName, source: html });
          }
          if (web) {
            let headers: string;
            try {
              headers = cloudflareHeaders(options.relays);
            } catch (error) {
              if (error instanceof HostConfigError) this.error(error.message);
              throw error;
            }
            this.emitFile({ type: "asset", fileName: "_headers", source: headers });
            for (const [fileName, file] of staticFiles()) {
              this.emitFile({ type: "asset", fileName, source: file });
              files.set(fileName, typeof file === "string" ? encoder.encode(file) : file);
            }
          }
          if (options.serviceWorker !== null) {
            let script: string;
            try {
              script = serviceWorkerFile(options.serviceWorker.webVersion, encoder.encode(html), files);
            } catch (error) {
              if (error instanceof ServiceWorkerError) this.error(error.message);
              throw error;
            }
            this.emitFile({ type: "asset", fileName: "sw.js", source: script });
          }
          let notices: string;
          try {
            notices = options.notices();
          } catch (error) {
            if (error instanceof NoticeError) this.error(error.message);
            throw error;
          }
          this.emitFile({ type: "asset", fileName: "THIRD-PARTY-NOTICES.txt", source: notices });
        },
      },
    },
  ];
}
