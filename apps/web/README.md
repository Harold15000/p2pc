# apps/web

The P2PC web app (H2 spec §9): a static TypeScript app for the phone and any browser (pairing, device key storage,
home, jobs, chat, transcribe, uploads, invites). It talks to the hub through `crates/p2pc-device` compiled to
WebAssembly (`crates/p2pc-device-wasm`). The desktop app (`apps/desktop`) embeds the same UI build; its own pages go
under `src/desktop/`.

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
| `npm run build` | The production build into `dist/`. It needs `wasm-pkg/`, which `scripts/build-web.sh` makes. |
| `npm run build:desktop` | The desktop app's build, with the pages under `src/desktop/`. |

The whole build, WebAssembly included, is `scripts/build-web.sh` from the repository root. It needs the
`wasm32-unknown-unknown` Rust target, a C compiler that can target it (clang, for `ring`), and `wasm-bindgen-cli` at
the version of the `wasm-bindgen` crate in `Cargo.lock`. It builds the module with this machine's paths remapped, as
`scripts/release.sh` does, and stops if one is left in it; then it runs `wasm.binding.test.ts` against the module
(`P2PC_WEB_BINDING=required`: a missing module fails instead of skipping) before the Vite build.

## Build-time settings

| Setting | Effect |
| --- | --- |
| `P2PC_WEB_RELAYS` | The relay origins this copy may connect to, comma-separated (`https://relay.example.com`, `https://*.example.com`). They become the CSP's `connect-src` (§9.5). Unset: n0's public relays, as in the beta. A pairing ticket with other relays is refused with the message of §9.5. |
| `P2PC_WEB_WITHOUT_WASM=1` | Builds without the WebAssembly module, for checks on a machine without a wasm32 toolchain. That app starts but cannot connect. |
| `package.json` `version` | The web app's version (`web_version`, §14.3). |
| `package.json` `p2pc.minHubVersion` | The oldest hub this build works with (`min_hub_version`, §14.3). Below it, the app asks to update the hub and makes no request other than `GET /v1/server`. |

## What the build writes

`dist/` is a static site for any host:

- `index.html`, with the CSP in a `<meta>` right after the charset, and SRI on its script and stylesheet;
- `pair/index.html`, the same page, which the pairing QR code opens (`https://<origin>/pair#p2pc_pair_…`, §5.2);
- `assets/`: one script (the build fails if there would be more, since SRI would not cover them), one stylesheet,
  and the WebAssembly file, which the app fetches with its SHA-384 as the fetch's integrity;
- `_headers`: the headers of §9.5 in Cloudflare Pages' format (`build/csp.ts` makes them; the configs for other
  hosts belong in `deploy/web/`);
- `manifest.webmanifest` and `icons/`, drawn by the build;
- `THIRD-PARTY-NOTICES.txt` (`build/notices.ts`): each npm package the app bundles (the packages of
  `package-lock.json` that are not dev tools) and each crate the WebAssembly module is built from (`cargo metadata`
  for `p2pc-device-wasm` on `wasm32-unknown-unknown`, which `scripts/build-web.sh` writes to `wasm-pkg/`), with its
  version, SPDX license and license files. A package that ships no license file gets the standard texts of its
  licenses from `build/licenses/` (SPDX License List 3.27.0) and its authors; one with no text to give fails the build.

## Layout

| Path | Contents |
| --- | --- |
| `src/main.tsx` | The entry: checks the browser, builds the shell's services. |
| `src/shell/` | The shell: router, page collection, start-up, the address and install-offer handling. |
| `src/pages/` | The pages of both builds: `*.page.tsx`. |
| `src/desktop/` | The desktop app's own pages (T2-43, T2-44): `*.page.tsx`, in the desktop build only. |
| `src/pairing/` | Pairing tickets, the QR scanner's camera, platform detection, the pairing flow (§5). |
| `src/storage/` | The device key in IndexedDB, sealed with a non-extractable AES-GCM key (§9.3). |
| `src/hub/` | The session with the hub: connection state, version checks (§14.3), forgetting the device. |
| `src/transport/` | `DeviceTransport`, the only way to the hub, and its WebAssembly implementation. |
| `src/ui/` | Shared components and every sentence the app shows (`messages.ts`). |
| `src/testing/` | The in-memory hub the tests use. |
| `build/` | The build steps of §9.5 (CSP, SRI, headers, manifest, icons) and the third-party notices, as a Vite plugin. |
| `scripts/` | The sink lint and the license check. |

## Adding a page

Add `src/pages/<name>.page.tsx` (or `src/desktop/` for a desktop-only page) exporting `page`:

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

## Rules for the code

- Untrusted text (model output, logs, file names, hub and device names) is shown as JSX text or with `textContent`.
  `npm run lint` rejects `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, `new Function`,
  `dangerouslySetInnerHTML` and their relatives; the CSP enforces Trusted Types where the browser supports it.
- No inline scripts or styles: the CSP allows neither. Styles go in `src/styles.css`.
- No third-party code at run time, no remote fonts or images, no analytics.
- Everything the app says is in `src/ui/messages.ts`, so that it can be read and reviewed in one place.
