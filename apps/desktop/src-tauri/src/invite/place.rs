// SPDX-License-Identifier: Apache-2.0

//! When "Join my cloud" may run, how the node of a PC that has joined starts, and when a joined PC offers "Remove"
//! (H2 §5.4, §8.2 step 4, §8.4, §8.8).

use crate::setup::record::{SetupRecord, Step};
use crate::state::{AttentionCode, Machine, Role, State};

/// Where a join may run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// First-run step 4, "Join my cloud", while "Create my cloud" has not been tried on this PC: the agent joins its
    /// first cloud.
    FirstRun,
    /// A joined PC whose cloud is gone, or that was removed from it (§8.8 `hub_gone`, `node_removed`): "Join another
    /// cloud", "Join again". Its agent still names the old cloud, so the join is forced.
    Again,
}

/// Where a join may run now, if anywhere.
pub fn place(machine: &Machine, record: &SetupRecord) -> Option<Place> {
    if machine.state() == State::Setup {
        let at_step_4 = record.step() == Step::CreateOrJoin && record.hub.is_none();
        return at_step_4.then_some(Place::FirstRun);
    }
    joins_again(machine).then_some(Place::Again)
}

/// A joined PC in `attention` because its cloud is gone or it was removed from it.
pub fn joins_again(machine: &Machine) -> bool {
    machine.state() == State::Attention
        && machine.role() == Some(Role::Joined)
        && matches!(
            machine.attention(),
            Some(AttentionCode::HubGone | AttentionCode::NodeRemoved)
        )
}

/// A joined PC whose cloud is gone (§8.8 `hub_gone`): besides "Join another cloud", it offers "Remove", which starts
/// the app's uninstaller ([`super::remove`]). A PC that was removed from its cloud joins again instead.
pub fn removes(machine: &Machine) -> bool {
    machine.state() == State::Attention
        && machine.role() == Some(Role::Joined)
        && machine.attention() == Some(AttentionCode::HubGone)
}

/// How the node of a PC that has joined starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Start {
    /// First run's last step: the node's task starts, and first run ends (`setup` to `sharing`, §8.4).
    FirstRun,
    /// "Start sharing" from `stopped` (§8.4), where a cleared final error leaves a joined PC.
    Control,
}

/// How the node of a PC that has just joined starts now, if it can.
pub fn start(machine: &Machine, record: &SetupRecord) -> Option<Start> {
    match (machine.state(), machine.role()) {
        (State::Setup, _) => (record.finished() == Some(Role::Joined)).then_some(Start::FirstRun),
        (State::Stopped, Some(Role::Joined)) => Some(Start::Control),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::setup::record::{HubRecord, NetworkingMode, NodeRecord, PhoneOutcome, ShareRecord};
    use crate::state::{AttentionCode, Event, Role, State};

    /// A record at step 4: the checks passed, the distro is in place and the share applied.
    fn at_step_4() -> SetupRecord {
        SetupRecord {
            update_checks: Some(false),
            checks_passed: true,
            node: Some(NodeRecord {
                image_version: "1.0.0".to_owned(),
                cpu_cores: 4,
                memory_mb: 8192,
                gpu_offerable: false,
                default_cpu: 2,
                default_memory_mb: 4096,
                networking: NetworkingMode::Nat,
                live_capacity: false,
            }),
            share: Some(ShareRecord {
                cpu: 2,
                memory_mb: 4096,
                gpu: false,
                share_gib: 20,
                disk_mb: 10_240,
                volumes_mb: 10_240,
                memory_mode: None,
                on_battery: None,
            }),
            ..SetupRecord::default()
        }
    }

    fn settled(role: Role, state: State) -> Machine {
        Machine::settled(role, state).expect("a settled state")
    }

    fn with_fault(mut machine: Machine, code: AttentionCode) -> Machine {
        machine.apply(Event::Fault(code)).expect("the fault");
        machine
    }

    #[test]
    fn a_join_runs_at_first_run_step_4_until_create_my_cloud_was_tried() {
        let setup = Machine::new();
        assert_eq!(place(&setup, &at_step_4()), Some(Place::FirstRun));
        // Before step 4 there is no share, and maybe no agent to read.
        let early = SetupRecord {
            share: None,
            ..at_step_4()
        };
        assert_eq!(place(&setup, &early), None);
        assert_eq!(place(&setup, &SetupRecord::default()), None);
        // "Create my cloud" was tried: this PC holds a hub's data, and maybe an agent enrolled with it.
        let tried = SetupRecord {
            hub: Some(HubRecord::default()),
            ..at_step_4()
        };
        assert_eq!(place(&setup, &tried), None);
        // Step 4 is done.
        for role in [Role::Hub, Role::Joined] {
            let done = SetupRecord {
                role: Some(role),
                ..at_step_4()
            };
            assert_eq!(place(&setup, &done), None, "{role:?}");
        }
    }

    #[test]
    fn a_joined_pc_whose_cloud_is_gone_or_that_was_removed_joins_again() {
        let record = SetupRecord {
            role: Some(Role::Joined),
            ..at_step_4()
        };
        for code in [AttentionCode::HubGone, AttentionCode::NodeRemoved] {
            let machine = with_fault(settled(Role::Joined, State::Sharing), code);
            assert_eq!(place(&machine, &record), Some(Place::Again), "{code:?}");
            assert!(joins_again(&machine), "{code:?}");
        }
        // An error that passes, or no error: the PC stays in its cloud.
        for code in [AttentionCode::HubUnreachable, AttentionCode::DistroUnhealthy] {
            let machine = with_fault(settled(Role::Joined, State::Sharing), code);
            assert_eq!(place(&machine, &record), None, "{code:?}");
            assert!(!joins_again(&machine), "{code:?}");
        }
        for state in [State::Sharing, State::Paused, State::Stopped] {
            assert_eq!(place(&settled(Role::Joined, state), &record), None, "{state:?}");
        }
        // The hub PC's own node has its own "Join again" (`join_again`), into its own cloud.
        let hub_record = SetupRecord {
            role: Some(Role::Hub),
            phone: Some(PhoneOutcome::Skipped),
            ..at_step_4()
        };
        for code in [AttentionCode::HubGone, AttentionCode::NodeRemoved] {
            let machine = with_fault(settled(Role::Hub, State::Sharing), code);
            assert_eq!(place(&machine, &hub_record), None, "{code:?}");
            assert!(!joins_again(&machine), "{code:?}");
        }
    }

    #[test]
    fn only_a_joined_pc_whose_cloud_is_gone_offers_remove() {
        let gone = with_fault(settled(Role::Joined, State::Sharing), AttentionCode::HubGone);
        assert!(removes(&gone));
        // Its other errors: one that passes, and a removal, after which it joins again (§8.8).
        for code in [
            AttentionCode::NodeRemoved,
            AttentionCode::HubUnreachable,
            AttentionCode::DistroUnhealthy,
        ] {
            let machine = with_fault(settled(Role::Joined, State::Sharing), code);
            assert!(!removes(&machine), "{code:?}");
        }
        for state in [State::Sharing, State::Paused, State::Stopped] {
            assert!(!removes(&settled(Role::Joined, state)), "{state:?}");
        }
        assert!(!removes(&Machine::new()), "first run");
        // The hub PC's cloud runs on the PC itself: it never gives it up.
        let hub = with_fault(settled(Role::Hub, State::Sharing), AttentionCode::HubGone);
        assert!(!removes(&hub));
        // Once it joined another cloud, the error is cleared: the PC stays.
        let mut joined_again = gone.clone();
        joined_again.apply(Event::FaultCleared).expect("cleared");
        assert!(!removes(&joined_again));
    }

    #[test]
    fn the_node_of_a_pc_that_joined_starts_at_the_end_of_first_run_or_from_stopped() {
        let joined = SetupRecord {
            role: Some(Role::Joined),
            ..at_step_4()
        };
        assert_eq!(start(&Machine::new(), &joined), Some(Start::FirstRun));
        // First run has not ended with a join.
        assert_eq!(start(&Machine::new(), &at_step_4()), None);
        let hub = SetupRecord {
            role: Some(Role::Hub),
            phone: Some(PhoneOutcome::Skipped),
            ..at_step_4()
        };
        assert_eq!(start(&Machine::new(), &hub), None);
        // After joining again, the cleared error has left the PC stopped: "Start sharing".
        let mut machine = with_fault(settled(Role::Joined, State::Sharing), AttentionCode::HubGone);
        machine.apply(Event::FaultCleared).expect("cleared");
        assert_eq!(machine.state(), State::Stopped);
        assert_eq!(start(&machine, &joined), Some(Start::Control));
        for state in [State::Sharing, State::Paused] {
            assert_eq!(start(&settled(Role::Joined, state), &joined), None, "{state:?}");
        }
        assert_eq!(start(&settled(Role::Hub, State::Stopped), &hub), None);
    }
}
