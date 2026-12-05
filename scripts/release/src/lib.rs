// SPDX-License-Identifier: Apache-2.0

//! The release pipeline of the desktop app (H2 spec §14, §9.6, §7.6; T2-52).
//!
//! - [`version`]: the release's tag, version and channel, and the repository's versions that must match them;
//! - [`preflight`]: the release workflow's gate, before anything is built: the release and its node image are above
//!   the channels' releases;
//! - [`plan`]: what the desktop app compiles in (keys, endpoints, web version, node image pin), decided before it is
//!   built;
//! - [`updater`]: the Tauri updater's signature of the installer, with the version in its trusted comment;
//! - [`channel`]: the channel's `latest.json` and `templates-latest.json`;
//! - [`staging`]: the release directory, collected from the builds and checked against the plan;
//! - [`sign`]: signing it offline with the release key, and [`verify`]: checking it as the app and the hub will;
//! - [`deployed`]: the deploy order, the web build at the origin before the app update (§9.6);
//! - [`publish`]: the release page, then the channel, and the published release checked as the app will read it;
//! - [`world`]: reading what the app reads, over HTTPS or, in a dry run, from a local directory;
//! - [`standins`]: what a dry run uses for the builds its host cannot make;
//! - [`authenticode`]: whether the installer carries an Authenticode signature (§14.4).

pub mod authenticode;
pub mod channel;
pub mod deployed;
pub mod plan;
pub mod preflight;
pub mod publish;
pub mod sign;
pub mod staging;
pub mod standins;
pub mod updater;
pub mod verify;
pub mod version;
pub mod world;
