// SPDX-License-Identifier: Apache-2.0
//
// What the build fixed (vite.config.ts defines `__P2PC_BUILD__`): this web app's version, the oldest hub it works
// with (§14.3), its relay origins (`P2PC_WEB_RELAYS`, the CSP's `connect-src`, §9.5) and its target.

export interface BuildInfo {
  /** `web_version` (package.json `version`). */
  webVersion: string;
  /** `min_hub_version` (package.json `p2pc.minHubVersion`). */
  minHubVersion: string;
  relays: readonly string[];
  /** `web` for browsers; `desktop` for the desktop app, which also loads the pages under src/desktop/. */
  target: "web" | "desktop";
}

declare const __P2PC_BUILD__: BuildInfo;

export const BUILD: BuildInfo = Object.freeze({ ...__P2PC_BUILD__, relays: Object.freeze([...__P2PC_BUILD__.relays]) });
