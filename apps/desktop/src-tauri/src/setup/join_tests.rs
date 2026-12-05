// SPDX-License-Identifier: Apache-2.0

//! Tests of "Join my cloud" in first run (step 4) and of a joined PC's join into another cloud (§8.8). The fakes are
//! the first-run flow's.

use super::*;
use crate::invite::failure::JoinFailure;

fn token() -> JoinToken {
    JoinToken::new(TOKEN.into())
}

/// The host calls made since `before`.
fn since(w: &World, before: usize) -> Vec<String> {
    w.host.calls()[before..].to_vec()
}

/// First run, finished on a PC that joined a cloud at step 4.
fn joined(w: &World) -> Setup {
    let s = to_create(w);
    s.join_cloud(&token()).expect("joined");
    s
}

#[test]
fn join_my_cloud_joins_the_agent_through_stdin_and_finishes_first_run_as_a_joined_pc() {
    let w = World::new();
    let s = to_create(&w);
    let before = w.host.calls().len();
    assert_eq!(s.join_cloud(&token()), Ok(()));
    // `p2pc-agent join -`, the token on its stdin (the host's join), and nothing else yet: the node starts once the
    // owner confirms (an invite text) or at once (a QR join), with `start_joined_node`.
    assert_eq!(since(&w, before), ["join_agent"]);
    assert_eq!(*w.host.tokens.lock().expect("lock"), [TOKEN]);
    // Step 5 is the hub PC's (its pairing code needs the hub's own device): first run has finished.
    let saved = w.saved();
    assert_eq!((saved.role, saved.phone.clone()), (Some(Role::Joined), None));
    assert_eq!(saved.finished(), Some(Role::Joined));
    let v = s.view().expect("view");
    assert_eq!(
        (v.step, v.role, v.phone, v.hub_notice),
        (Step::Ready, Some(Role::Joined), None, None)
    );
    // The hub's own calls never ran: this PC has no hub.
    assert!(w.hub.calls().is_empty(), "{:?}", w.hub.calls());
    assert_eq!(saved.hub, None);
    // A restarted app finds first run finished, and starts as a joined PC.
    assert_eq!(w.start().finished(), Ok(Some(Role::Joined)));
    let machine = crate::setup::starting_machine(&w.saved());
    assert_eq!(
        (machine.state(), machine.role()),
        (crate::state::State::Sharing, Some(Role::Joined))
    );
}

#[test]
fn the_joined_node_starts_when_asked() {
    let w = World::new();
    let s = joined(&w);
    let before = w.host.calls().len();
    assert_eq!(s.start_joined_node(), Ok(()));
    // The task, registered disabled at step 3, is enabled and started.
    assert_eq!(since(&w, before), ["restart_node"]);
}

#[test]
fn a_node_that_does_not_start_is_not_started_and_can_be_started_again() {
    let w = World::new();
    w.host.script().restart = VecDeque::from([Err(SetupError::new(SetupErrorCode::HubFailed)), Ok(())]);
    let s = joined(&w);
    assert_eq!(s.start_joined_node(), Err(JoinFailure::NotStarted));
    assert_eq!(s.start_joined_node(), Ok(()));
    assert_eq!(w.host.count("restart_node"), 2);
}

#[test]
fn join_my_cloud_runs_only_at_step_4_and_never_beside_create_my_cloud() {
    // Before step 4.
    let w = World::new();
    let s = w.start();
    s.welcome(true).expect("welcome");
    assert_eq!(s.join_cloud(&token()), Err(JoinFailure::NotAllowed));
    assert_eq!(s.start_joined_node(), Err(JoinFailure::NotAllowed));
    assert_eq!(w.host.count("join_agent"), 0);

    // "Create my cloud" has begun on this PC: its hub's data is there, and it is no PC to join another cloud.
    let w = World::new();
    w.host.script().enable_hub = VecDeque::from([Err(SetupError::new(SetupErrorCode::HubFailed))]);
    let s = to_create(&w);
    let v = s.create_cloud().expect("create");
    assert_eq!(error_code(&v), Some(SetupErrorCode::HubFailed));
    assert!(w.saved().hub.is_some());
    let joins = w.host.count("join_agent");
    assert_eq!(s.join_cloud(&token()), Err(JoinFailure::NotAllowed));
    assert_eq!(w.host.count("join_agent"), joins);
    assert_eq!(w.saved().role, None);
}

#[test]
fn a_refused_or_expired_token_is_join_rejected_and_first_run_stays_at_step_4() {
    let w = World::new();
    w.host.script().join = VecDeque::from([JoinResult::Rejected, JoinResult::Joined]);
    let s = to_create(&w);
    assert_eq!(s.join_cloud(&token()), Err(JoinFailure::Rejected));
    assert_eq!(w.saved().role, None);
    assert_eq!(s.view().expect("view").step, Step::CreateOrJoin);
    // The next invite joins.
    assert_eq!(s.join_cloud(&token()), Ok(()));
    assert_eq!(w.saved().role, Some(Role::Joined));
}

#[test]
fn an_agent_already_in_a_cloud_is_not_moved_to_another_at_step_4() {
    let w = World::new();
    w.host.script().join = VecDeque::from([JoinResult::AlreadyEnrolled]);
    let s = to_create(&w);
    assert_eq!(s.join_cloud(&token()), Err(JoinFailure::AlreadyEnrolled));
    // Never forced: `p2pc-agent join` refused before it used the token.
    assert_eq!(w.host.count("rejoin_agent"), 0);
    assert_eq!(w.saved().role, None);
}

#[test]
fn a_join_that_fails_otherwise_is_join_failed() {
    for result in [
        JoinResult::Failed { exit_code: Some(1) },
        JoinResult::Failed { exit_code: None },
    ] {
        let w = World::new();
        w.host.script().join = VecDeque::from([result]);
        let s = to_create(&w);
        assert_eq!(s.join_cloud(&token()), Err(JoinFailure::JoinFailed));
        assert_eq!(w.saved().role, None);
    }
}

#[test]
fn a_joined_pc_joins_another_cloud_with_a_forced_join_and_stays_joined() {
    let w = World::new();
    let s = joined(&w);
    let before = w.host.calls().len();
    assert_eq!(s.rejoin_cloud(&token()), Ok(()));
    // Forced: the agent's config still names the cloud that is gone, or that removed it (§8.8).
    assert_eq!(since(&w, before), ["rejoin_agent"]);
    assert_eq!(
        w.host.tokens.lock().expect("lock").last().map(String::as_str),
        Some(TOKEN)
    );
    assert_eq!(w.saved().finished(), Some(Role::Joined));

    w.host.script().join = VecDeque::from([JoinResult::Rejected]);
    assert_eq!(s.rejoin_cloud(&token()), Err(JoinFailure::Rejected));
    w.host.script().join = VecDeque::from([JoinResult::Failed { exit_code: Some(1) }]);
    assert_eq!(s.rejoin_cloud(&token()), Err(JoinFailure::JoinFailed));
}

#[test]
fn only_a_joined_pc_joins_another_cloud_after_first_run() {
    // During first run.
    let w = World::new();
    let s = to_create(&w);
    assert_eq!(s.rejoin_cloud(&token()), Err(JoinFailure::NotAllowed));
    assert_eq!(w.host.count("rejoin_agent"), 0);
    // On the hub PC ("Join again" is its own, with a token of its own hub).
    let w = World::new();
    let s = to_phone(&w);
    s.finish_phone().expect("skip");
    assert_eq!(w.saved().finished(), Some(Role::Hub));
    assert_eq!(s.rejoin_cloud(&token()), Err(JoinFailure::NotAllowed));
    assert_eq!(s.start_joined_node(), Err(JoinFailure::NotAllowed));
    assert_eq!(w.host.count("rejoin_agent"), 0);
}
