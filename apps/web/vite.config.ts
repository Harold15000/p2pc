// SPDX-License-Identifier: Apache-2.0
//
// Build of the web app (H2 spec §9) and its tests. The build-time settings (README.md):
// - `P2PC_WEB_RELAYS`: the relay origins this copy may connect to, its CSP's `connect-src` (§9.5); n0's public relays
//   when unset, as in the beta (§10.2);
// - `P2PC_WEB_WITHOUT_WASM=1`: build without the WebAssembly module (apps/web/check.sh); that app cannot connect;
// - `--mode desktop`: the desktop app's window (H2 D3): desktop.html, whose entry (src/desktop/main.tsx) holds the pages
//   under src/desktop/ (§17) and the Tauri transport, into dist-desktop/, the app's `frontendDist`. It never has the
//   WebAssembly module, the service worker or a host's files.

import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { defineConfig } from "vitest/config";

import { parseRelayList } from "./build/csp.ts";
import { thirdPartyNotices } from "./build/notices.ts";
import { p2pcBuild } from "./build/plugin.ts";

function path(relative: string): string {
  return fileURLToPath(new URL(relative, import.meta.url));
}

interface PackageJson {
  version: string;
  p2pc: { minHubVersion: string };
}

/** wasm-bindgen's output for crates/p2pc-device-wasm (scripts/build-web.sh). */
const GLUE = path("./wasm-pkg/p2pc_device_wasm.js");
const WASM = "/wasm-pkg/p2pc_device_wasm_bg.wasm";
/** `cargo metadata` of the module's crates, for THIRD-PARTY-NOTICES.txt (scripts/build-web.sh). */
const CARGO_METADATA = path("./wasm-pkg/cargo-metadata.json");

export default defineConfig(({ command, mode }) => {
  const pkg = JSON.parse(readFileSync(path("./package.json"), "utf8")) as PackageJson;
  const target = mode === "desktop" ? "desktop" : "web";
  const desktop = target === "desktop";
  const relays = parseRelayList(process.env.P2PC_WEB_RELAYS);
  const haveWasm = existsSync(GLUE) && existsSync(path(`.${WASM}`));
  // The tests never load the real module: they run against the in-memory hub. The desktop app's window reaches the
  // hub through the app (D3).
  const withoutWasm = desktop || mode === "test" || process.env.P2PC_WEB_WITHOUT_WASM === "1" || !haveWasm;
  if (command === "build" && !desktop && withoutWasm && process.env.P2PC_WEB_WITHOUT_WASM !== "1") {
    throw new Error(
      "apps/web/wasm-pkg/ is missing: build with scripts/build-web.sh, or set P2PC_WEB_WITHOUT_WASM=1 for a build " +
        "that cannot connect",
    );
  }
  return {
    define: {
      __P2PC_BUILD__: JSON.stringify({ webVersion: pkg.version, minHubVersion: pkg.p2pc.minHubVersion, relays, target }),
    },
    resolve: {
      alias: {
        "p2pc-device-wasm": withoutWasm ? path("./src/transport/wasm-missing.ts") : GLUE,
      },
    },
    plugins: [
      p2pcBuild({
        target,
        relays,
        wasm: withoutWasm ? null : { path: WASM, bytes: readFileSync(path(`.${WASM}`)) },
        notices: () => thirdPartyNotices(path("."), withoutWasm ? null : CARGO_METADATA),
        // The desktop app's pages are not served to a browser by a host: no service worker (§9.6 item 5).
        serviceWorker: desktop ? null : { webVersion: pkg.version },
      }),
    ],
    oxc: { jsx: { runtime: "automatic", importSource: "preact" } },
    build: {
      // Every file is fetched from this origin under the CSP: nothing inlined as a data: URL, and no preload
      // polyfill (the app is one script).
      assetsInlineLimit: 0,
      modulePreload: { polyfill: false },
      // The desktop app's `frontendDist` (apps/desktop/src-tauri/tauri.conf.json).
      ...(desktop ? { outDir: "dist-desktop", rolldownOptions: { input: path("./desktop.html") } } : {}),
    },
    test: {
      include: [
        "src/**/*.test.ts",
        "src/**/*.test.tsx",
        "build/**/*.test.ts",
        "scripts/**/*.test.ts",
        "test/**/*.test.ts",
      ],
      environment: "node",
    },
  };
});
