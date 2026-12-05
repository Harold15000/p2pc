// SPDX-License-Identifier: Apache-2.0

//! The web app's signed manifest (H2 spec §9.6 item 1).
//!
//! `web-manifest.json` lists every file of a web build with its SHA-256, with the build's `web_version` and its
//! `min_hub_version`, both taken from `apps/web/package.json`. `web-manifest.json.minisig` is its signature with the
//! release key (§5.1). Both are served at the web app's origin and published with the build. The desktop app checks a
//! deployed web app against them (`apps/desktop/src-tauri/src/update/web.rs`, T2-45), so the shape and the limits
//! here are its own.
//!
//! - [`manifest`]: what a manifest lists, how it is written, and the rules every manifest keeps;
//! - [`sign`]: signing it with the release key, and verifying it.

pub mod manifest;
pub mod sign;
