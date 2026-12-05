// SPDX-License-Identifier: Apache-2.0

//! "Join my cloud" on a PC that joins another PC's cloud (H2 §5.4, §6.2, T2-44).
//!
//! - [`rules`]: what the invite listener takes and answers (§6.2), as plain data: the binding to one phone, the two
//!   exchanges of one join, the failure counters.
//! - [`listener`]: the listener itself, relay-only (no IP transport), under the §6.2 limits, for one invite's life.

pub mod listener;
pub mod rules;
