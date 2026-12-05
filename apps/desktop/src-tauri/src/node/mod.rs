// SPDX-License-Identifier: Apache-2.0

//! This PC's node after first run, as the app drives it and watches it (H2 §8.4, §8.8).
//!
//! - [`agent`]: what `p2pc-agent status --json` says, as far as the app reads it;
//! - [`control`]: the controls of §8.4 (pause, resume, stop, start, "Stop sharing this PC"), over `p2pc-wsl`;
//! - [`monitor`]: the status poll, which turns what the node reports into the app's states and errors
//!   (`node_removed`, `hub_unreachable`, `hub_gone`, `join_pending`).

pub mod agent;
pub mod control;
pub mod monitor;
