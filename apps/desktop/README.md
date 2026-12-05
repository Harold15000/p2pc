# apps/desktop

The P2PC desktop app (H2 spec §8): a per-user Tauri 2 app for Windows 11 with the tray, first run, the states and
controls, the install of the `p2pc-node` WSL2 distro (through `crates/p2pc-wsl`), the join flow, updates and uninstall.

## Layout

- `src-tauri/`: the Rust crate `p2pc-desktop` (its own Cargo workspace, excluded from the root one; lock file
  `src-tauri/Cargo.lock`).
  - Plain Rust, built and tested anywhere: `state` (§8.4 states and controls), `core` (the window's commands over
    them), `tray` (menu, tooltip, icons as data), `settings`, `autostart` (`HKCU\…\Run` and `RunOnce`), `launch`
    (single instance, start in the tray at sign-in), `keystore` (the DPAPI-protected device key, §8.9), `navigation`
    (bundled pages only, links to the system browser), `commands` and `capabilities` (the checks that pin the
    capability, the CSP and the plugin list), `setup/` (first run, §8.2: the flow, `setup.json`, the disk
    arithmetic, the §8.8 errors, the WSL host over `crates/p2pc-wsl`, the hub API trait, the web app's origin and
    the relays of §10.2, and what the app changes after first run), `device/` (the app's own device connection to
    its hub, `p2pc/device/1`, and the REST calls it makes), `bridge/` (the window's device transport, D3: the
    `device_*` commands over that same connection), `node/` (§8.4, §8.8: the controls over `crates/p2pc-wsl`
    and the status poll), `wiring` (the one hub client and the one node that the glue installs), `update/` (§14,
    §9.6: the update policy, the artifact gate, the web app verification, the template bundle's delivery, the
    distro's upgrade plan) and `uninstall/` (§8.7: the cleanup the uninstaller runs).
  - The Tauri glue, `src/app.rs` and `src/main.rs`, behind the cargo feature **`app`** (off by default).
  - `tauri.conf.json`, `capabilities/main.json` (the main window gets the app's own commands only), `icons/`
    (placeholders written by `icons/generate.py`), `nsis/hooks.nsh` (the uninstaller runs the cleanup, never during
    an update).
  - `examples/exe-imports.rs`: the release pipeline's check that a built `.exe` needs no Visual C++ runtime (§14.4).
    Not part of the app.
- The window is not in this folder: it is the desktop build of the web app (H2 D3), `apps/web/src/desktop/` built by
  `npm run build:desktop` into `apps/web/dist-desktop` (`build.frontendDist`), which the `app` feature embeds. Its
  pages call the commands of `src/commands.rs` and show the JSON they answer (`StatusView` in `src/core.rs`,
  `SetupView` in `src/setup/flow.rs`, …); its transport (`apps/web/src/transport/tauri.ts`) reaches the hub through
  `bridge/`. The uninstaller's cleanup opens `uninstall.html` of the same build.
- `check.sh`: the crate's gates, after the window's build (`npm ci --ignore-scripts` and `npm run build:desktop` in
  `apps/web`: they need Node.js and the npm registry). CI does not run them (the workspace gates stay green without a
  webview toolkit).
  `cargo deny` checks licenses, bans and sources on every target, and advisories on Windows only: Tauri's Linux
  stack (GTK, D-Bus through `zbus` 5) brings four "unmaintained" notices with no known vulnerability
  (RUSTSEC-2024-0370, RUSTSEC-2026-0370, -0371, -0372), which the root `deny.toml` does not ignore.

## Checks

```sh
apps/desktop/check.sh          # fmt, clippy, tests, cargo-deny; no webview toolkit needed
apps/desktop/check.sh --app    # plus clippy, tests and a build with the `app` feature
```

Without the webview toolkit, the `app` glue can still be type-checked and linted (nothing is linked): put a
`pkg-config` that answers every query on `PATH`, build the window it embeds (`npm --prefix apps/web run
build:desktop`) and run
`cargo clippy --manifest-path apps/desktop/src-tauri/Cargo.toml --all-targets --features app -- -D warnings`.

A clean Windows 11 has no Visual C++ runtime, so no built `.exe` may import `VCRUNTIME140.dll` (§14.4). Tauri's
build script links that runtime statically by default (`build > windows > staticVCRuntime`), and the release
workflow's app job runs `src-tauri/examples/exe-imports.rs` on the app and the installer: it fails when one of them
imports a DLL of the Visual C++ redistributable (the runtime, the C++ library, MFC, OpenMP, …). The check reads PE
files on any OS, so a cross-built app can be checked on the build host:

```sh
cargo run --manifest-path apps/desktop/src-tauri/Cargo.toml --example exe-imports -- <path to an .exe>…
```

## Building the app

Needs the Rust toolchain of `rust-toolchain.toml` and the Tauri 2 prerequisites: on Linux the WebKitGTK 4.1, GTK 3,
libappindicator (or libayatana-appindicator) and librsvg development packages; on Windows WebView2 (in Windows 11)
and the MSVC build tools. The Tauri CLI is only needed for the installer. The window is built first, with the Node.js
of `apps/web/.node-version`: the app embeds `apps/web/dist-desktop` as it is when cargo builds it.

```sh
# The window, from the repository root, again after each change to apps/web:
npm --prefix apps/web ci --ignore-scripts
npm --prefix apps/web run build:desktop

# Debug build and run, from the repository root (any OS with the prerequisites):
CARGO_TARGET_DIR=target/desktop cargo run --manifest-path apps/desktop/src-tauri/Cargo.toml --features app

# Windows installer (NSIS, per-user), from apps/desktop/src-tauri:
cargo install tauri-cli --version "^2" --locked
cargo tauri build --features app
```

What to expect in this version (T2-42, T2-43, T2-45, T2-47, T2-48):

- The app starts in the state `setup` with a **grey** tray icon and shows first run (§8.2): the welcome and its
  update-check choice (nothing preselected), the checks (with the elevated WSL install and its one reboot), the image
  download, the import and the share, then "Create my cloud" and "Add my phone". Its progress is in
  `%LOCALAPPDATA%\P2PC\setup.json`: a closed window, a crash or the reboot resumes at the first unfinished step.
- The node image pin is compiled in from the release's plan (`P2PC_NODE_IMAGE_URL`, `P2PC_NODE_IMAGE_SHA256`, with the
  image's version and `min_server_version`; `scripts/release/README.md`, T2-52). A build without them, as with the
  commands above, says that the image download is not available.
- The app talks to its hub over its own device connection (`p2pc/device/1`), with the DPAPI-protected device key
  and the hub's address from `setup.json`. On an OS without that key store (Linux) every hub call answers "not
  available".
- "Create my cloud" writes the release's web origin (`P2PC_WEB_ORIGIN`) and relay list (n0's public relays in the
  beta) into the hub's `server.toml` before the hub starts, after checking the list with the hub's relay rules. A
  build without `P2PC_WEB_ORIGIN`, as with the commands above, creates no cloud and says "not available": no phone
  could pair with it. "Add my phone" then shows the pairing QR code, and each phone that paired with one of this
  step's codes as "Paired: <platform> — not you? Revoke" (§5.3 step 5): "Revoke" revokes that device on the hub.
  "Join my cloud" is T2-44: the window says it comes in a later version.
- After first run the controls of §8.4 act on the node: "Pause" and "Resume" run `p2pc-agent share set --paused`,
  "Stop sharing" and "Turn off my cloud" disable the scheduled task and terminate the distro, "Start sharing" and
  "Turn on my cloud" start it again, and "Stop sharing this PC" (hub PC) pauses and cancels this node's jobs.
- Every ten seconds the app reads the node's status. A node removed from its cloud, a hub that cannot be reached
  (after one minute; after fourteen days the app stops the node for good), a node waiting for approval, and a
  pause or a stop made outside the app all show in the window and the tray.
- "What this PC shares" changes the share (`p2pc-agent share set`); the disk share can be kept or lowered. On the
  hub PC, Settings has the web app's address and the relays (§9.6 item 3): saving them restarts the cloud, and
  phones pair again after a change of the address. A hub PC whose own node was removed offers "Join again".
- Started by hand, it opens the window "P2PC". Started with `--autostart` (the `Run` entry), it
  stays in the tray. Any other argument: it exits with code 2.
- Closing the window hides it; the tray icon stays. A left click on the tray icon (Windows) or "Open P2PC" in its
  menu shows the window again. "Quit" ends the app.
- Starting the app a second time does not start a second process: the running one shows its window.
- The tray menu shows "P2PC: Setting up", then "Open P2PC" and "Quit". The controls of §8.4 appear only once first
  run has finished.
- Settings: "Start P2PC when I sign in" is on by default and writes
  `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\P2PC` = `"<path>\P2PC.exe" --autostart`; turning it off
  deletes that value. On Linux the switch reports that it is not available.
- The window cannot navigate away from the bundled page; web links open in the system browser.
- Updates (T2-45): Settings has "Check for updates and verify the web app automatically", "Check for updates",
  "Verify web app" and, once an update passed its checks, "Install". A build without the release values
  (`P2PC_UPDATER_PUBKEY`, `P2PC_UPDATE_ENDPOINT`, `P2PC_RELEASE_PUBKEY`, `P2PC_TEMPLATES_ENDPOINT`,
  `P2PC_WEB_ORIGIN`, `P2PC_WEB_VERSION`, `P2PC_NODE_IMAGE_VERSION`, `P2PC_NODE_IMAGE_MIN_SERVER_VERSION`; see
  `src/update/release.rs`) checks nothing. Without the user's yes the app never contacts the update endpoint by
  itself. On the hub PC a check asks the hub which template bundle it serves (`GET /v1/templates`) and delivers a
  newer signed one; "Verify web app" checks the address set in Settings.
- Uninstall (T2-45): Windows' "Uninstall" runs `P2PC.exe --uninstall-cleanup`, which asks first (on the hub PC with
  an explicit checkbox), then removes the node and logs each step to `%TEMP%\p2pc-uninstall-<time>.log`. On the hub
  PC it first deletes the cloud's other nodes through the hub, so that their agents stop. Cancelling stops the
  uninstall. An app update never runs it.

Filled by:

- T2-42: the Tauri app shell (§8.1, §8.4, §8.9).
- T2-43: first run (`setup/`, §8.2).
- T2-44: the join flow (`invite/`, §5.4).
- T2-45: updates and uninstall (`update/`, `uninstall/`, §8.7, §14.1).
- T2-47: the hub connection and the node after first run (`device/`, `node/`, `wiring`, §8.4, §8.8, §10.2).
- T2-48: the window as the desktop build of `apps/web` (D3), its device transport (`bridge/`), and step 5's paired
  phones (§5.3).
