// SPDX-License-Identifier: Apache-2.0

//! This PC's node after first run, as the app drives it (H2 §8.4).
//!
//! - [`agent`]: what `p2pc-agent status --json` says, as far as the app reads it;
//! - [`control`]: the controls of §8.4 (pause, resume, stop, start, "Stop sharing this PC"), over `p2pc-wsl`.

pub mod agent;
pub mod control;
