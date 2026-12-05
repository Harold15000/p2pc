// SPDX-License-Identifier: Apache-2.0

//! "Join my cloud" on a PC that joins another PC's cloud (H2 §5.4, §6.2, T2-44).
//!
//! - [`rules`]: what the invite listener takes and answers (§6.2), as plain data: the binding to one phone, the two
//!   exchanges of one join, the failure counters.
//! - [`listener`]: the listener itself, relay-only (no IP transport), under the §6.2 limits, for one invite's life.
//! - [`session`]: the "Join my cloud" screen: the agent's NodeId, the invite and its QR code, the approval, hub and
//!   node phrases, the join token handed out once, and the pasted invite text.
//! - [`place`]: when a join may run (first-run step 4, or a joined PC whose cloud is gone or that was removed), and
//!   how the node of a PC that has joined starts.
//! - [`failure`]: why a step of the join did not happen, in fixed words.
//!
//! The join itself, and what first run records of it, is the setup flow's (`crate::setup::flow::Setup::join_cloud`);
//! the window's commands are in `crate::app`.

pub mod failure;
pub mod listener;
pub mod place;
pub mod rules;
pub mod session;

#[cfg(test)]
pub(crate) mod testing;
