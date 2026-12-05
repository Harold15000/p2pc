// SPDX-License-Identifier: Apache-2.0

//! The app's own commands, the only thing the main window may call (H2 §8.9).
//!
//! This file is shared with `build.rs` (through `#[path]`), which declares the list in Tauri's app manifest. With an
//! app manifest, Tauri checks every app command against the capabilities, so a command that is not in this list, or
//! not granted in `capabilities/main.json`, is refused at the IPC layer (fail closed). `capabilities::tests` checks
//! that the capability grants exactly this list. Keep it free of dependencies: `build.rs` compiles it on its own.

/// The commands, in snake case. Tauri's permission for each is `allow-<name with dashes>`.
pub const COMMANDS: &[&str] = &[
    // The state, tray colour, role and offered controls (§8.4).
    "status",
    // One of the offered controls of §8.4, by name.
    "control",
    // The app's settings.
    "settings",
    // Start at sign-in on or off (§8.1).
    "set_autostart",
    // First run (§8.2, T2-43): where it is and what the window shows.
    "setup_status",
    // Step 1: the update-check choice.
    "setup_welcome",
    // Step 2: the checks.
    "setup_checks",
    // Step 2a: install WSL (elevated).
    "setup_install_wsl",
    // Steps 2-3: the node image download, in the background.
    "setup_download",
    // Step 3: import the distro and measure the disk.
    "setup_prepare_node",
    // Step 3: apply the share.
    "setup_share",
    // Step 4: "Create my cloud".
    "setup_create_cloud",
    // Step 5: the pairing QR code.
    "setup_pair_phone",
    // Step 5: has the phone paired?
    "setup_phone_status",
    // Step 5: "Not you? Revoke" for a phone that used this step's code (§5.3 step 5).
    "setup_revoke_phone",
    // Step 5: "Continue" or "Skip for now"; first run ends.
    "setup_finish_phone",
    // After first run (T2-47): a share change (§8.4).
    "share_change",
    // Settings on the hub PC: the web app's address and the hub's relays (§9.6 item 3).
    "web_access",
    "set_web_access",
    // "Join again" on the hub PC (§8.8 `node_removed`).
    "join_again",
    // "Join my cloud" (§5.4, T2-44): the screen, a new invite, "Cancel", "Join" after the hub phrase, "Paste invite"
    // and "Start sharing". The listener and the join token stay in Rust.
    "join_status",
    "join_start",
    "join_cancel",
    "join_confirm",
    "join_paste",
    "join_start_sharing",
    // "Remove" on a joined PC whose cloud is gone (§8.8 `hub_gone`, T2-44): the app starts its uninstaller, which asks
    // first, and quits.
    "start_uninstaller",
    // Updates (§14.1, T2-45): what the window shows.
    "update_status",
    // "Check for updates".
    "update_check",
    // "Install now" of a downloaded update.
    "update_install",
    // "Verify web app" (§9.6).
    "web_verify",
    // Settings' automatic checks on or off (§8.2 step 1).
    "set_update_checks",
    // "Update now", "Tonight at 03:00" or "Later" for the distro (§14.2).
    "distro_upgrade",
    // The web app's device transport over the app's own device connection (T2-48, D3): `apps/web`'s `tauri.ts`. The
    // window names its session and what it holds by number; the key and the hub stay in Rust (`bridge`).
    "device_open",
    "device_close",
    "device_connect",
    "device_status_changed",
    // A request to the hub, and its answer's body.
    "device_request",
    "device_body_chunk",
    "device_body_bytes",
    // A job's service port (§7.4).
    "device_port_open",
    "device_port_read",
    "device_port_write",
    "device_port_shutdown",
    "device_port_close",
    // A request whose body is sent piece by piece (an upload).
    "device_upload_start",
    "device_upload_write",
    "device_upload_answer",
    "device_upload_abort",
    // A phone-assisted join (§5.4, T2-44).
    "device_join",
    "device_join_step",
    "device_join_close",
    // The uninstaller's cleanup (§8.7, T2-45). Registered only in the `--uninstall-cleanup` app, never in the normal
    // one, so the normal window cannot run the cleanup: it can only start the uninstaller ("Remove", above), which
    // asks first.
    "uninstall_view",
    "uninstall_run",
    "uninstall_finish",
];
