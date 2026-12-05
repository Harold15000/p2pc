# apps/web

The P2PC web app (H2 spec §9): a static TypeScript app for the phone and any browser (pairing, device key storage,
home, jobs, chat, transcribe, uploads, invites). It talks to the hub through `crates/p2pc-device` compiled to
WebAssembly (`crates/p2pc-device-wasm`). The desktop app (`apps/desktop`) shows the desktop build of the same code
(H2 D3): `desktop.html`, whose pages under `src/desktop/` call the app's own commands, and whose transport
(`src/transport/tauri.ts`) reaches the hub over the app's own device connection instead of WebAssembly.

Built with [Preact](https://preactjs.com/), TypeScript and Vite, with a small hash router of its own. Every dependency
is pinned in `package-lock.json`.

## Commands

From `apps/web`, after `npm ci --ignore-scripts`:

| Command | What it does |
| --- | --- |
| `./check.sh` | Everything below, from a clean install, as CI runs it. |
| `npm test` | The tests (Vitest), against an in-memory hub: no network. `src/transport/wasm.binding.test.ts` checks the real WebAssembly module against `src/transport/wasm.ts`; it is skipped until `scripts/build-web.sh` has made `wasm-pkg/`. |
| `npm run typecheck` | `tsc --noEmit`. |
| `npm run lint` | The sink lint of SI-H2-12 (`scripts/lint-sinks.mjs`). |
| `npm run licenses` | Every npm package's license against `deny.toml`'s allow list, its registry and its integrity. |
| `npm audit --audit-level=high --omit=dev` | The advisory check of `package-lock.json`: fails on a high or critical advisory against a run-time package. It asks the npm registry, so it needs the network, and fails when the registry cannot answer. |
| `npm run build` | The production build into `dist/`. It needs `wasm-pkg/`, which `scripts/build-web.sh` makes. |
| `npm run build:desktop` | The desktop app's window into `dist-desktop/`, the app's `frontendDist`. It needs no `wasm-pkg/`. `apps/desktop/check.sh` runs it before cargo, which embeds it in the app. |
| `npm run deploy-configs -- <dir>` | Writes the host configs of `deploy/web/` (`_headers`, `vercel.json`, `nginx.conf`) into `<dir>`, for the relays of `P2PC_WEB_RELAYS`. |

The whole build, WebAssembly included, is `scripts/build-web.sh` from the repository root. It needs the
`wasm32-unknown-unknown` Rust target, a C compiler that can target it (clang, for `ring`), and `wasm-bindgen-cli` at
the version of the `wasm-bindgen` crate in `Cargo.lock` (`scripts/build-web.sh --wasm-bindgen-version`). It builds the
module with this machine's paths remapped, as `scripts/release.sh` does, and stops if one is left in it; then it runs
`wasm.binding.test.ts` against the module (`P2PC_WEB_BINDING=required`: a missing module fails instead of skipping)
before the Vite build, and writes `dist/web-manifest.json` last (`scripts/web-manifest`). With `--check-reproducible`
it builds everything a second time, from a clean cargo target dir, and fails unless the two `dist/` trees are the same
byte for byte; `build/build.test.ts` checks the same of the build without the module, in every test run.

## Build-time settings

| Setting | Effect |
| --- | --- |
| `P2PC_WEB_RELAYS` | The relay origins this copy may connect to, comma-separated (`https://relay.example.com`, `https://*.example.com`). They become the CSP's `connect-src` (§9.5). Unset: n0's public relays, as in the beta. A pairing ticket with other relays is refused with the message of §9.5. |
| `P2PC_WEB_WITHOUT_WASM=1` | Builds without the WebAssembly module, for checks on a machine without a wasm32 toolchain. That app starts but cannot connect. |
| `package.json` `version` | The web app's version (`web_version`, §14.3). |
| `package.json` `p2pc.minHubVersion` | The oldest hub this build works with (`min_hub_version`, §14.3). Below it, the app asks to update the hub and makes no request other than `GET /v1/server`. It is `0.2.0-0`, the first H2 hub with its pre-releases (the beta's hubs are `0.2.0-beta.N`): an H1 hub (0.1.x) has no `p2pc/device/1`, and the release pipeline's `plan` refuses a web build whose floor is below 0.2.0. |

## What the build writes

`dist/` is a static site for any host:

- `index.html`, with the CSP in a `<meta>` right after the charset, and SRI on its script and stylesheet;
- `pair/index.html`, the same page, which the pairing QR code opens (`https://<origin>/pair#p2pc_pair_…`, §5.2);
- `invite/index.html`, the same page, which a new PC's QR code opens (`https://<origin>/invite#p2pc_inv_…`, §5.4
  step 2). `build/pages.ts` lists these pages, and the service worker answers each of their paths with the page;
- `assets/`: one script (the build fails if there would be more, since SRI would not cover them), one stylesheet,
  and the WebAssembly file, which the app fetches with its SHA-384 as the fetch's integrity;
- `_headers`: the headers of §9.5 in Cloudflare Pages' format (`build/hosts.ts`, from `build/csp.ts`; `deploy/web/`
  has it with the configs for Vercel and nginx, and how to deploy);
- `manifest.webmanifest` and `icons/`, drawn by the build;
- `sw.js`, the service worker (§9.6 item 5), in the browser's build only: `src/sw/worker.ts` compiled on its own by
  `build/service-worker.ts`, with the shell of this build (the page, `assets/`, the web app manifest and its icons,
  each with its SRI digest). It caches that shell and answers nothing else. `src/sw/register.ts` registers it, except
  in a browser with Trusted Types, which refuses a worker's URL under the CSP's `trusted-types 'none'`;
- `web-manifest.json`, written by `scripts/build-web.sh` after the Vite build: the versions above and every file with
  its SHA-256, for the release key's signature and the desktop app's check (§9.6, `deploy/web/README.md`);
- `THIRD-PARTY-NOTICES.txt` (`build/notices.ts`): each npm package the app bundles (the packages of
  `package-lock.json` that are not dev tools) and each crate the WebAssembly module is built from (`cargo metadata`
  for `p2pc-device-wasm` on `wasm32-unknown-unknown`, which `scripts/build-web.sh` writes to `wasm-pkg/`), with its
  version, SPDX license and license files. A package that ships no license file gets the standard texts of its
  licenses from `build/licenses/` (SPDX License List 3.27.0) and its authors; one with no text to give fails the build.

`dist-desktop/` is the desktop app's window (`npm run build:desktop`): `desktop.html` written as `index.html` (the
window) and `uninstall.html` (the uninstaller's cleanup, §8.7), with SRI on its script and stylesheet, `assets/` and
`THIRD-PARTY-NOTICES.txt`. It has no CSP `<meta>` (the app sets the CSP of §8.9), no WebAssembly, no service worker
and none of a host's files. `build/build.test.ts` checks it, and that the browser's build holds none of it.

## Layout

| Path | Contents |
| --- | --- |
| `src/main.tsx` | The entry: checks the browser, builds the shell's services. |
| `src/shell/` | The shell: router, page collection, start-up, the address and install-offer handling. |
| `src/pages/` | The web app's pages: `*.page.tsx`. |
| `src/desktop/` | The desktop app's window, in the desktop build only: its entry (`main.tsx`), its shell (`DesktopApp.tsx`), its pages (`*.page.tsx`: first run while the app is in `setup`, "This PC", Settings, `/join`), the uninstaller's page, the app's commands (`native.ts`) with what they answer (`views.ts`), and its sentences (`messages.ts`). |
| `src/pairing/` | Pairing tickets, the QR scanner's camera, platform detection, the pairing flow (§5). |
| `src/storage/` | The device key in IndexedDB, sealed with a non-extractable AES-GCM key (§9.3). |
| `src/hub/` | The session with the hub: connection state, version checks (§14.3), forgetting the device. |
| `src/transport/` | `DeviceTransport`, the only way to the hub: the browser's over WebAssembly (`wasm.ts`) and the desktop app's over its commands (`tauri.ts`), which one suite checks alike (`contract.test.ts`). |
| `src/ui/` | Shared components and every sentence the app shows (`messages.ts`). |
| `src/sw/` | The service worker (§9.6 item 5) and its registration. |
| `src/testing/` | The in-memory hub the tests use, and fakes of the desktop app's commands and device connection. |
| `build/` | The build steps of §9.5 (CSP, SRI, headers, manifest, icons), the service worker's build, the hosts' configs and the third-party notices, as a Vite plugin. |
| `scripts/` | The sink lint, the license check and the writer of the hosts' configs. |

## Adding a page

Add `src/pages/<name>.page.tsx` exporting `page`:

```tsx
import type { PageDef, PageProps } from "../shell/pages";

function Jobs({ app }: PageProps) {
  // app.session?.request({ method: "GET", path: "/v1/jobs" }) asks the hub.
  return <h1>Jobs</h1>;
}

export const page: PageDef = { path: "/jobs", title: "Jobs", nav: 20, component: Jobs };
```

The shell finds it; no list is edited. `nav` places it in the navigation bar; `unpaired: true` lets it show on a
device that is not paired (otherwise the shell sends the user to `/pair`). Requests go through `app.session`
(`request`, `openPort`), which refuses them while the hub is below `min_hub_version`.

A page of the desktop app's window is `src/desktop/<name>.page.tsx` exporting a `DesktopPageDef`
(`src/desktop/context.ts`). Its component gets `desktop`: the app's commands (`desktop.native`), the app's state
(`desktop.status`, asked again every five seconds) and the app's device connection (`desktop.device()`, which holds
neither the device key nor the hub's address). `duringSetup: true` shows it during first run too.

## Rules for the code

- Untrusted text (model output, logs, file names, hub and device names) is shown as JSX text or with `textContent`.
  `npm run lint` rejects `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, `new Function`,
  `dangerouslySetInnerHTML` and their relatives; the CSP enforces Trusted Types where the browser supports it.
- No inline scripts or styles: the CSP allows neither. Styles go in `src/styles.css`.
- No third-party code at run time, no remote fonts or images, no analytics.
- Everything the app says is in `src/ui/messages.ts`, so that it can be read and reviewed in one place; the desktop
  app's window says its own in `src/desktop/messages.ts`.
