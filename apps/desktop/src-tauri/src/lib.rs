// SPDX-License-Identifier: Apache-2.0

//! The P2PC desktop app (H2 spec §8): a per-user Tauri 2 app that lives in the tray.
//!
//! This crate is the app shell (T2-42: §8.1, §8.4 states, §8.9). Everything except the Tauri glue is plain Rust,
//! built and tested without a webview toolkit:
//!
//! - [`state`]: the six states and the controls of §8.4, as a state machine that refuses illegal transitions;
//! - [`core`]: the window's commands over that machine, one control at a time, with the node actions behind a trait;
//! - [`tray`]: the tray's menu, tooltip and icons as data;
//! - [`settings`]: the app's settings file (start at sign-in, opt-out);
//! - [`autostart`]: the `HKCU\…\Run` entry behind a trait;
//! - [`launch`]: start in the window or in the tray, and what a second start does (single instance);
//! - [`keep_awake`]: "Keep this PC awake while sharing" (§8.6), `SetThreadExecutionState` behind a trait;
//! - [`host_report`]: the host reporter (§8.10 "WSL2"): Windows' free memory and power, one line every 5 s to the
//!   agent's `host-report` in the distro;
//! - [`live`]: live capacity (§8.10): the two share switches and what the agent's status says about them;
//! - [`keystore`]: the device key, DPAPI-protected in `%LOCALAPPDATA%\P2PC\device.key`;
//! - [`device`]: the app's own device connection to its hub (`p2pc/device/1`, §6.3) and the REST calls it makes;
//! - [`bridge`]: the window's transport into that connection (§9.1, D3): requests, service ports, uploads and joins of
//!   the web app's pages, over the app's own link;
//! - [`invite`]: "Join my cloud" on a PC that joins (T2-44, §5.4): the relay-only invite listener under the §6.2
//!   limits, its QR, the check phrases and the join;
//! - [`node`]: this PC's node after first run: the controls of §8.4 over `p2pc-wsl`, and the status poll that enters
//!   `node_removed`, `hub_unreachable`, `hub_gone` and `join_pending` (§8.8);
//! - [`navigation`]: bundled pages only, web links to the system browser;
//! - [`commands`] and [`capabilities`]: the window's commands and the checks that pin the capability, the CSP and the
//!   plugin list;
//! - [`uninstall`]: the uninstaller's cleanup (T2-45, §8.7);
//! - [`wiring`]: the one client of the hub that first run, the controls, the template delivery and the uninstaller
//!   share;
//! - [`update`]: the app's updates, the template bundle's delivery, the web app's verification and the distro's upgrade
//!   (T2-45, §14, §9.6).
//!
//! The Tauri glue (builder, tray, window, commands) is the `app` module, behind the cargo feature `app` (off by
//! default; see `apps/desktop/README.md`).

pub mod autostart;
pub mod bridge;
pub mod capabilities;
pub mod commands;
pub mod core;
pub mod device;
pub mod host_report;
pub mod invite;
pub mod keep_awake;
pub mod keystore;
pub mod launch;
pub mod live;
pub mod navigation;
pub mod node;
pub mod settings;
pub mod setup;
pub mod state;
pub mod tray;
pub mod uninstall;
pub mod update;
pub mod wiring;

#[cfg(feature = "app")]
pub mod app;

#[cfg(test)]
pub(crate) mod testkit;
