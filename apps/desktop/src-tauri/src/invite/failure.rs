// SPDX-License-Identifier: Apache-2.0

//! Why "Join my cloud" did not go on (H2 §5.4, §8.8), in fixed words for the window.

use serde::Serialize;

/// Why a step of the join did not happen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum JoinFailure {
    /// The hub refused the join token, or it has expired (§8.8 `join_rejected`, agent exits 4 and 5).
    Rejected,
    /// This PC's node is already in a cloud (agent exit 3): first run does not move it to another one.
    AlreadyEnrolled,
    /// `p2pc-agent join` failed otherwise, or could not run.
    JoinFailed,
    /// The node did not start after the join.
    NotStarted,
    /// The pasted text is not an invite.
    InvalidInvite,
    /// The local agent's NodeId could not be read (§5.4 step 2).
    AgentUnreadable,
    /// The invite listener could not start.
    ListenerFailed,
    /// This build names no web app for the QR code, or no relay for the listener.
    NotAvailable,
    /// Not in this state: outside first run's step 4, on a PC where "Create my cloud" has begun, or on the hub PC.
    NotAllowed,
}

impl JoinFailure {
    /// What the window says.
    pub fn message(self) -> &'static str {
        match self {
            JoinFailure::Rejected => "The invite was refused: ask for a new invite",
            JoinFailure::AlreadyEnrolled => "This PC is already in a cloud",
            JoinFailure::JoinFailed => "This PC could not join the cloud",
            JoinFailure::NotStarted => "P2PC could not start on this PC",
            JoinFailure::InvalidInvite => "This is not a P2PC invite",
            JoinFailure::AgentUnreadable => "P2PC on this PC could not be read",
            JoinFailure::ListenerFailed => "The invite could not be made: check this PC's internet connection",
            JoinFailure::NotAvailable => "This is not available in this version of the app yet",
            JoinFailure::NotAllowed => "That is not possible right now",
        }
    }
}
