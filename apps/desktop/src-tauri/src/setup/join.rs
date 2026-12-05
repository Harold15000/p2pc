// SPDX-License-Identifier: Apache-2.0

//! "Join my cloud" (H2 §5.4 step 8, §8.2 step 4, §8.8): this PC's agent joins another PC's cloud with the join token
//! that the invite listener received or that the owner pasted (`crate::invite`).
//!
//! - [`Setup::join_cloud`]: step 4. `p2pc-agent join -` with the token on its stdin; on success this PC's role is
//!   `joined` and first run has finished. Step 5 is the hub PC's: its pairing code is made with the hub's own device,
//!   which a joined PC does not have, and the owner's phone is already paired (it scanned the invite).
//! - [`Setup::start_joined_node`]: the node of a PC that joined at step 4 starts (its task, registered disabled at step
//!   3, is enabled and started): at once after a QR join, and after an invite text once the owner confirms (§5.4
//!   "Fallback").
//! - [`Setup::rejoin_cloud`]: after first run, a joined PC whose cloud is gone or that was removed from it joins a
//!   cloud again (§8.8 "Join another cloud", "Join again"). Forced: the agent's config still names the old one. The
//!   app's "Start sharing" control then starts the node.
//!
//! The token comes from the caller only, and goes to the agent's stdin only.

use super::*;
use crate::invite::failure::JoinFailure;
use crate::setup::host::JoinToken;

impl Setup {
    /// Step 4's "Join my cloud": the local agent joins with `token`, and the role `joined` is recorded. Not on a PC
    /// where "Create my cloud" has begun: it holds a hub's data. An agent already in a cloud is not moved to another
    /// one ([`JoinFailure::AlreadyEnrolled`]).
    pub fn join_cloud(&self, token: &JoinToken) -> Result<(), JoinFailure> {
        let _op = self.begin().map_err(refused)?;
        let record = self.at(Step::CreateOrJoin).map_err(refused)?;
        if record.hub.is_some() {
            return Err(JoinFailure::NotAllowed);
        }
        joined(self.host.join_agent(token))?;
        self.commit(|r| r.role = Some(Role::Joined))
            .map_err(|_| JoinFailure::JoinFailed)?;
        // An error of an earlier attempt at this step says nothing any more.
        self.inner().map_err(refused)?.error = None;
        Ok(())
    }

    /// Starts the node of a PC that joined a cloud: its task is enabled and started.
    pub fn start_joined_node(&self) -> Result<(), JoinFailure> {
        let _op = self.begin().map_err(refused)?;
        self.joined_pc()?;
        self.host.restart_node().map_err(|_| JoinFailure::NotStarted)
    }

    /// After first run, on a joined PC: the agent joins with `token` again, forced (`p2pc-agent join --force -`).
    pub fn rejoin_cloud(&self, token: &JoinToken) -> Result<(), JoinFailure> {
        let _op = self.begin().map_err(refused)?;
        self.joined_pc()?;
        joined(self.host.rejoin_agent(token))
    }

    /// First run has finished on a PC that joined a cloud.
    fn joined_pc(&self) -> Result<(), JoinFailure> {
        match self.record().map_err(refused)?.finished() {
            Some(Role::Joined) => Ok(()),
            _ => Err(JoinFailure::NotAllowed),
        }
    }
}

/// How `p2pc-agent join` ended, as the join screen says it.
fn joined(result: JoinResult) -> Result<(), JoinFailure> {
    match result {
        JoinResult::Joined => Ok(()),
        JoinResult::AlreadyEnrolled => Err(JoinFailure::AlreadyEnrolled),
        JoinResult::Rejected => Err(JoinFailure::Rejected),
        JoinResult::Failed { .. } => Err(JoinFailure::JoinFailed),
    }
}

/// A command the flow refused: another action runs, or the step does not offer it.
fn refused(error: CommandError) -> JoinFailure {
    match error {
        CommandError::NotAllowed | CommandError::Busy => JoinFailure::NotAllowed,
        _ => JoinFailure::JoinFailed,
    }
}
