// SPDX-License-Identifier: Apache-2.0

//! "Join my cloud" on a PC that joins another PC's cloud (H2 §5.4, §6.2, T2-44).
//!
//! - [`rules`]: what the invite listener takes and answers (§6.2), as plain data: the binding to one phone, the two
//!   exchanges of one join, the failure counters.
//! - [`listener`]: the listener itself, relay-only (no IP transport), under the §6.2 limits, for one invite's life.
//! - [`failure`]: why a step of the join did not happen, in fixed words.
//!
//! The join itself, and what first run records of it, is the setup flow's (`crate::setup::flow::Setup::join_cloud`).

pub mod failure;
pub mod listener;
pub mod rules;
