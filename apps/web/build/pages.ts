// SPDX-License-Identifier: Apache-2.0
//
// The paths the build serves the page at. Every page of the app is the one index.html (the router reads the hash), but
// a QR code opens a path: the pairing link `https://<origin>/pair#p2pc_pair_…` (H2 §5.2) and a new PC's invite link
// `https://<origin>/invite#p2pc_inv_…` (§5.4 step 2). A static host answers a path only with a file, so the build
// writes the page again at `<link>/index.html` for each of them (plugin.ts), web-manifest.json lists those files with
// the rest, and the service worker answers their navigations with the page (service-worker.ts). The app then takes the
// ticket or the invite out of the address and opens its page (src/shell/address.ts).

/** The directories a QR code opens the app at. */
export const LINK_PAGES: readonly string[] = ["pair", "invite"];

/** The files of the build that hold the page: index.html, and the same page for each link. */
export const PAGE_FILES: readonly string[] = ["index.html", ...LINK_PAGES.map((link) => `${link}/index.html`)];

/**
 * The desktop app's page (`vite build --mode desktop`, H2 D3), and the files the build writes it as: the window opens
 * index.html, and the uninstaller's cleanup opens uninstall.html (apps/desktop/src-tauri/src/uninstall/glue.rs, §8.7).
 */
export const DESKTOP_PAGE = "desktop.html";
export const DESKTOP_PAGE_FILES: readonly string[] = ["index.html", "uninstall.html"];

/** The paths a browser opens the app by: its root, and each link with or without its trailing `/` or `index.html`. */
export const NAVIGATIONS: readonly string[] = [
  "/",
  "/index.html",
  ...LINK_PAGES.flatMap((link) => [`/${link}`, `/${link}/`, `/${link}/index.html`]),
];
