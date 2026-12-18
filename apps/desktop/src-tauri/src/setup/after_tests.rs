// SPDX-License-Identifier: Apache-2.0

//! Tests of what the app changes after first run: a share change, the Settings field for the web app's address and
//! the relays, and "Join again" on the hub PC. The fakes are the first-run flow's.

use super::*;
use crate::live::{MemoryMode, OnBattery};
use crate::setup::web_access::WebAccess;

const OTHER_ORIGIN: &str = "https://cloud.example.invalid";
const OTHER_RELAY: &str = "https://relay.example.invalid/";

/// First run, finished on the hub PC with "Skip for now".
fn ready(w: &World) -> Setup {
    let s = to_phone(w);
    let (v, role) = s.finish_phone().expect("skip");
    assert_eq!((v.step, role), (Step::Ready, Some(Role::Hub)));
    s
}

/// The host calls made after `ready`.
fn since_ready(w: &World, before: usize) -> Vec<String> {
    w.host.calls()[before..].to_vec()
}

fn relays(list: &[&str]) -> Vec<String> {
    list.iter().map(|r| (*r).to_owned()).collect()
}

// --- A share change (§8.4) ---

#[test]
fn a_share_change_runs_share_set_again_and_is_recorded() {
    let w = World::new();
    let s = ready(&w);
    let before = w.host.calls().len();
    let quota = w.saved().hub.expect("hub").blobs_quota_mb;
    let changed = s
        .change_share(
            ShareRequest {
                cpu: 4,
                memory_mb: 8192,
                gpu: true,
                share_gib: 90,
                memory_mode: None,
                on_battery: None,
            },
            false,
        )
        .expect("changed");
    let split = disk::split(90);
    assert_eq!(
        changed,
        ShareRecord {
            cpu: 4,
            memory_mb: 8192,
            gpu: true,
            share_gib: 90,
            disk_mb: split.disk_mb,
            volumes_mb: split.volumes_mb,
            memory_mode: None,
            on_battery: None,
        }
    );
    // One `p2pc-agent share set`, with exactly these values; nothing else on the PC is touched.
    assert_eq!(since_ready(&w, before), ["apply_share"]);
    assert_eq!(w.host.shares.lock().expect("lock").last(), Some(&changed));
    assert_eq!(w.saved().share, Some(changed));
    // The hub's blob quota is step 4's: a share change after first run leaves it alone.
    let hub = w.saved().hub.expect("hub");
    assert_eq!((hub.blobs_quota_mb, hub.quota_written), (quota, true));
    // First run stays finished.
    assert_eq!(s.finished(), Ok(Some(Role::Hub)));
}

#[test]
fn the_disk_share_is_kept_or_lowered_never_raised() {
    let w = World::new();
    let s = ready(&w);
    let before = w.host.calls().len();
    for gib in [0, 91, 500] {
        assert_eq!(
            s.change_share(share(gib), false),
            Err(CommandError::InvalidArgument),
            "{gib}"
        );
    }
    assert!(since_ready(&w, before).is_empty(), "nothing ran for a refused share");
    let lowered = s.change_share(share(40), false).expect("lowered");
    assert_eq!(lowered.share_gib, 40);
    assert_eq!((lowered.disk_mb, lowered.volumes_mb), {
        let split = disk::split(40);
        (split.disk_mb, split.volumes_mb)
    });
    // The new share is the new ceiling.
    assert_eq!(s.change_share(share(41), false), Err(CommandError::InvalidArgument));
    assert_eq!(s.change_share(share(40), false).map(|r| r.share_gib), Ok(40));
}

#[test]
fn a_share_change_is_checked_against_the_node_as_in_first_run() {
    let mut host = FakeHost::default();
    host.script.get_mut().expect("script").facts.gpu_offerable = false;
    let w = World::with(host, FakeHub::default());
    let s = ready(&w);
    let before = w.host.calls().len();
    let good = share(90);
    for bad in [
        ShareRequest { cpu: 0, ..good },
        ShareRequest { cpu: 17, ..good },
        ShareRequest {
            memory_mb: MIN_MEMORY_MB - 1,
            ..good
        },
        ShareRequest {
            memory_mb: 32_001,
            ..good
        },
        // This PC offers no GPU.
        ShareRequest { gpu: true, ..good },
    ] {
        assert_eq!(
            s.change_share(bad, false),
            Err(CommandError::InvalidArgument),
            "{bad:?}"
        );
    }
    assert!(since_ready(&w, before).is_empty());
    assert_eq!(w.saved().share.map(|r| r.cpu), Some(8));
}

#[test]
fn a_share_the_agent_refuses_is_failed_and_not_recorded() {
    let w = World::new();
    let s = ready(&w);
    let recorded = w.saved().share;
    w.host.script().apply_share = Err(SetupError::new(SetupErrorCode::ShareFailed));
    assert_eq!(
        s.change_share(ShareRequest { cpu: 2, ..share(90) }, false),
        Err(CommandError::Failed)
    );
    assert_eq!(w.saved().share, recorded);
}

#[test]
fn a_share_change_carries_the_switches_only_to_an_agent_with_live_capacity() {
    let w = World::new();
    let s = ready(&w);
    let before = w.host.calls().len();
    let memory = ShareRequest {
        memory_mode: Some(MemoryMode::Fixed),
        ..share(90)
    };
    // The agent's status has no live capacity now: refused, nothing runs.
    assert_eq!(s.change_share(memory, false), Err(CommandError::InvalidArgument));
    assert!(since_ready(&w, before).is_empty());

    let changed = s.change_share(memory, true).expect("changed");
    let sent = *w.host.shares.lock().expect("lock").last().expect("sent");
    assert_eq!((sent.memory_mode, sent.on_battery), (Some(MemoryMode::Fixed), None));
    assert_eq!(w.saved().share, Some(changed));

    // "Share on battery" from Settings: only that flag is sent, and the memory mode sent before stays recorded.
    let battery = ShareRequest {
        on_battery: Some(OnBattery::Run),
        ..share(90)
    };
    let changed = s.change_share(battery, true).expect("changed");
    let sent = *w.host.shares.lock().expect("lock").last().expect("sent");
    assert_eq!((sent.memory_mode, sent.on_battery), (None, Some(OnBattery::Run)));
    assert_eq!(
        (changed.memory_mode, changed.on_battery),
        (Some(MemoryMode::Fixed), Some(OnBattery::Run))
    );
}

#[test]
fn the_one_time_switch_sets_available_memory_and_records_it() {
    let w = World::new();
    let s = ready(&w);
    let before = w.host.calls().len();
    let share_before = w.saved().share.expect("share");
    s.switch_to_available_memory().expect("switched");
    assert_eq!(since_ready(&w, before), ["set_memory_mode available"]);
    let recorded = w.saved().share.expect("share");
    assert_eq!(recorded.memory_mode, Some(MemoryMode::Available));
    // The cap is the figure chosen before.
    assert_eq!(recorded.memory_mb, share_before.memory_mb);
}

#[test]
fn a_one_time_switch_the_agent_refuses_is_not_recorded() {
    let w = World::new();
    let s = ready(&w);
    w.host.script().set_memory_mode = Err(SetupError::new(SetupErrorCode::ShareFailed));
    assert_eq!(s.switch_to_available_memory(), Err(CommandError::Failed));
    assert_eq!(w.saved().share.and_then(|r| r.memory_mode), None);
}

#[test]
fn nothing_after_first_run_is_available_before_first_run_has_finished() {
    let w = World::new();
    let s = to_phone(&w);
    let before = w.host.calls().len();
    let hub_calls = w.hub.calls().len();
    assert_eq!(s.change_share(share(90), false), Err(CommandError::NotAllowed));
    assert_eq!(s.web_access(), Err(CommandError::NotAllowed));
    assert_eq!(
        s.change_web_access(OTHER_ORIGIN, &relays(&[OTHER_RELAY])),
        Err(CommandError::NotAllowed)
    );
    assert_eq!(s.rejoin(), Err(CommandError::NotAllowed));
    assert_eq!(s.switch_to_available_memory(), Err(CommandError::NotAllowed));
    assert!(since_ready(&w, before).is_empty());
    assert_eq!(w.hub.calls().len(), hub_calls);
}

// --- The Settings field (§9.6 item 3) ---

#[test]
fn settings_shows_the_web_access_that_create_my_cloud_wrote() {
    let w = World::new();
    let s = ready(&w);
    let release = test_release();
    let view = s.web_access().expect("view");
    assert_eq!(
        view,
        WebAccessView {
            web_app_origin: release.web_origin.clone(),
            relays: release.hub_relays(),
            official_origin: release.web_origin.clone(),
            official: true,
            error: None,
        }
    );
    assert_eq!(s.configured_web_origin(), release.web_origin);
}

#[test]
fn a_new_address_and_relay_list_are_written_and_the_node_restarts() {
    let w = World::new();
    let s = ready(&w);
    let before = w.host.calls().len();
    let view = s
        .change_web_access(
            " https://CLOUD.example.invalid/ ",
            &relays(&["", " https://relay.example.invalid "]),
        )
        .expect("changed");
    assert_eq!(
        view,
        WebAccessView {
            web_app_origin: Some(OTHER_ORIGIN.to_owned()),
            relays: relays(&[OTHER_RELAY]),
            official_origin: test_release().web_origin,
            // Not this release's web app: "Not verified: self-built copy" (§9.6 item 2).
            official: false,
            error: None,
        }
    );
    // Written, the address read from the new config (it names the relays), and the restart that makes the hub read
    // it. Only then is it all recorded.
    assert_eq!(
        since_ready(&w, before),
        [
            format!("set_web_access {OTHER_ORIGIN} 1"),
            "hub_address".to_owned(),
            "restart_node".to_owned()
        ]
    );
    let hub = w.saved().hub.expect("hub");
    assert_eq!(
        hub.web_access,
        Some(WebAccess {
            web_app_origin: OTHER_ORIGIN.to_owned(),
            relays: relays(&[OTHER_RELAY]),
        })
    );
    assert_eq!(hub.server_address.as_deref(), Some(ADDRESS_WITH_RELAYS));
    assert_eq!(s.configured_web_origin().as_deref(), Some(OTHER_ORIGIN));
    assert_eq!(s.web_access(), Ok(view));
}

#[test]
fn the_same_web_access_again_writes_nothing_and_restarts_nothing() {
    let w = World::new();
    let s = ready(&w);
    let before = w.host.calls().len();
    let release = test_release();
    let view = s
        .change_web_access(release.web_origin.as_deref().expect("an origin"), &release.hub_relays())
        .expect("unchanged");
    assert_eq!((view.official, view.error), (true, None));
    assert!(since_ready(&w, before).is_empty());
}

#[test]
fn a_web_access_that_breaks_the_rules_is_refused_in_words_and_nothing_is_written() {
    let w = World::new();
    let s = ready(&w);
    let before = w.host.calls().len();
    let shown = s.web_access().expect("view");
    for (origin, list) in [
        // Not an https origin.
        ("http://cloud.example.invalid", relays(&[OTHER_RELAY])),
        ("https://cloud.example.invalid/app", relays(&[OTHER_RELAY])),
        ("", relays(&[OTHER_RELAY])),
        // A hub needs a relay a browser can reach (§10.3).
        (OTHER_ORIGIN, relays(&[])),
        (OTHER_ORIGIN, relays(&["http://relay.example.invalid"])),
        // More than a hub's config takes.
        (
            OTHER_ORIGIN,
            (0..9).map(|n| format!("https://relay{n}.example.invalid")).collect(),
        ),
    ] {
        let view = s.change_web_access(origin, &list).expect("a view");
        assert!(
            view.error.as_deref().is_some_and(|e| !e.is_empty()),
            "{origin} {list:?}"
        );
        // What is in force is still shown.
        assert_eq!(WebAccessView { error: None, ..view }, shown);
    }
    assert!(since_ready(&w, before).is_empty());
    assert_eq!(
        w.saved().hub.expect("hub").web_access.map(|a| a.web_app_origin),
        test_release().web_origin
    );
}

#[test]
fn a_web_access_that_cannot_be_written_is_failed_and_the_record_keeps_what_is_in_force() {
    let w = World::new();
    let s = ready(&w);
    let before = w.host.calls().len();
    w.host.script().set_web_access = VecDeque::from([Err(SetupError::new(SetupErrorCode::HubFailed))]);
    assert_eq!(
        s.change_web_access(OTHER_ORIGIN, &relays(&[OTHER_RELAY])),
        Err(CommandError::Failed)
    );
    // No restart for a config that did not change.
    assert_eq!(since_ready(&w, before), [format!("set_web_access {OTHER_ORIGIN} 1")]);
    assert_eq!(s.configured_web_origin(), test_release().web_origin);
}

#[test]
fn a_restart_that_fails_puts_the_old_web_access_back_and_records_nothing() {
    const RUNNING: &str = "p2pc_srv_RUNNING";
    let w = World::new();
    let s = ready(&w);
    let release = test_release();
    let old_origin = release.web_origin.clone().expect("an origin");
    let put_back = format!("set_web_access {old_origin} {}", release.hub_relays().len());
    // The hub runs at the address `setup.json` has.
    w.host.script().address = RUNNING.to_owned();
    s.commit(|r| {
        if let Some(hub) = r.hub.as_mut() {
            hub.server_address = Some(RUNNING.to_owned());
        }
    })
    .expect("recorded");
    let in_force = w.saved().hub.expect("hub");
    w.host.script().restart = VecDeque::from([Err(SetupError::new(SetupErrorCode::HubFailed)), Ok(())]);
    let before = w.host.calls().len();
    assert_eq!(
        s.change_web_access(OTHER_ORIGIN, &relays(&[OTHER_RELAY])),
        Err(CommandError::Failed)
    );
    // Written, read, and the restart failed: the old pair goes back into `server.toml`. The hub still runs with it,
    // or it was stopped and reads it at its next start: either way it is at the address `setup.json` has.
    assert_eq!(
        since_ready(&w, before),
        [
            format!("set_web_access {OTHER_ORIGIN} 1"),
            "hub_address".to_owned(),
            "restart_node".to_owned(),
            put_back.clone()
        ]
    );
    let hub = w.saved().hub.expect("hub");
    assert_eq!(hub.web_access, in_force.web_access);
    assert_eq!(hub.server_address.as_deref(), Some(RUNNING));
    // Settings shows what is in force.
    assert_eq!(s.web_access().map(|v| v.web_app_origin), Ok(Some(old_origin.clone())));

    // "Save" again: it is all done again, and recorded once the hub has restarted.
    let before = w.host.calls().len();
    let view = s
        .change_web_access(OTHER_ORIGIN, &relays(&[OTHER_RELAY]))
        .expect("restarted");
    assert_eq!(view.error, None);
    assert_eq!(
        since_ready(&w, before),
        [
            format!("set_web_access {OTHER_ORIGIN} 1"),
            "hub_address".to_owned(),
            "restart_node".to_owned()
        ]
    );
    let hub = w.saved().hub.expect("hub");
    assert_eq!(hub.web_access.map(|a| a.web_app_origin).as_deref(), Some(OTHER_ORIGIN));
    assert_eq!(hub.server_address.as_deref(), Some(ADDRESS_WITH_RELAYS));
    // Nothing is left to do.
    let before = w.host.calls().len();
    s.change_web_access(OTHER_ORIGIN, &relays(&[OTHER_RELAY]))
        .expect("unchanged");
    assert!(since_ready(&w, before).is_empty());
}

#[test]
fn when_the_old_web_access_cannot_be_put_back_nothing_is_recorded_either() {
    // The restart failed, and so did the write of the old pair: `server.toml` has the new one. Nothing is recorded,
    // so that saving the pair again writes it, restarts the node and records it.
    let w = World::new();
    let s = ready(&w);
    let in_force = w.saved().hub.expect("hub");
    w.host.script().set_web_access = VecDeque::from([Ok(()), Err(SetupError::new(SetupErrorCode::HubFailed)), Ok(())]);
    w.host.script().restart = VecDeque::from([Err(SetupError::new(SetupErrorCode::HubFailed)), Ok(())]);
    assert_eq!(
        s.change_web_access(OTHER_ORIGIN, &relays(&[OTHER_RELAY])),
        Err(CommandError::Failed)
    );
    assert_eq!(w.saved().hub.expect("hub"), in_force);
    s.change_web_access(OTHER_ORIGIN, &relays(&[OTHER_RELAY]))
        .expect("restarted");
    assert_eq!(s.configured_web_origin().as_deref(), Some(OTHER_ORIGIN));

    // A cloud made before the app wrote a pair has none to put back: nothing is recorded, as above.
    let w = World::new();
    let s = ready(&w);
    s.commit(|r| {
        if let Some(hub) = r.hub.as_mut() {
            hub.web_access = None;
        }
    })
    .expect("recorded");
    let in_force = w.saved().hub.expect("hub");
    w.host.script().restart = VecDeque::from([Err(SetupError::new(SetupErrorCode::HubFailed))]);
    let before = w.host.calls().len();
    assert_eq!(
        s.change_web_access(OTHER_ORIGIN, &relays(&[OTHER_RELAY])),
        Err(CommandError::Failed)
    );
    assert_eq!(since_ready(&w, before).len(), 3, "written, read, the restart failed");
    assert_eq!(w.saved().hub.expect("hub"), in_force);
}

#[test]
fn the_web_access_is_the_hub_pc_s_alone() {
    // A PC that joined a cloud has no hub to configure.
    let w = World::new();
    let s = ready(&w);
    s.commit(|r| r.role = Some(Role::Joined)).expect("recorded");
    let before = w.host.calls().len();
    assert_eq!(s.web_access(), Err(CommandError::NotAllowed));
    assert_eq!(
        s.change_web_access(OTHER_ORIGIN, &relays(&[OTHER_RELAY])),
        Err(CommandError::NotAllowed)
    );
    assert_eq!(s.rejoin(), Err(CommandError::NotAllowed));
    assert!(since_ready(&w, before).is_empty());
    // "Verify web app" then checks the release's own web app.
    assert_eq!(s.configured_web_origin(), None);
}

#[test]
fn a_cloud_made_before_the_app_wrote_a_web_access_shows_none_and_takes_one() {
    let w = World::new();
    let s = ready(&w);
    s.commit(|r| {
        if let Some(hub) = r.hub.as_mut() {
            hub.web_access = None;
        }
    })
    .expect("recorded");
    assert_eq!(
        s.web_access(),
        Ok(WebAccessView {
            web_app_origin: None,
            relays: Vec::new(),
            official_origin: test_release().web_origin,
            official: false,
            error: None,
        })
    );
    assert_eq!(s.configured_web_origin(), None);
    let release = test_release();
    let before = w.host.calls().len();
    let view = s
        .change_web_access(release.web_origin.as_deref().expect("an origin"), &release.hub_relays())
        .expect("written");
    assert!(view.official);
    assert_eq!(since_ready(&w, before).len(), 3, "written, read, restarted");
}

// --- "Join again" on the hub PC (§8.8 `node_removed`) ---

#[test]
fn join_again_joins_this_pc_s_node_with_a_pre_approved_token_and_restarts_it() {
    let w = World::new();
    let s = ready(&w);
    let before = w.host.calls().len();
    let minted = w.hub.token_requests.lock().expect("lock").len();
    assert_eq!(s.rejoin(), Ok(()));
    // The token: this PC's own node, pre-approved, short-lived, as at "Create my cloud".
    let requests = w.hub.token_requests.lock().expect("lock").clone();
    assert_eq!(requests.len(), minted + 1);
    assert_eq!(requests.last(), Some(&JoinTokenRequest::OWN_NODE));
    // The agent is enrolled already (its config still names the hub), so the join is forced; the token goes through
    // stdin. Then the node restarts: the supervisor starts a removed agent only in a new run.
    assert_eq!(since_ready(&w, before), ["rejoin_agent", "restart_node"]);
    assert_eq!(
        w.host.tokens.lock().expect("lock").last().map(String::as_str),
        Some(TOKEN)
    );
    assert_eq!(s.finished(), Ok(Some(Role::Hub)));
}

#[test]
fn join_again_fails_when_the_hub_gives_no_token_or_the_agent_refuses_it() {
    // No token: nothing runs on the PC.
    let w = World::new();
    let s = ready(&w);
    let before = w.host.calls().len();
    *w.hub.mint_failures.lock().expect("lock") = 1;
    assert_eq!(s.rejoin(), Err(CommandError::Failed));
    assert!(since_ready(&w, before).is_empty());
    // The agent refuses the token, or cannot run: the node is not restarted.
    for answer in [
        JoinResult::Rejected,
        JoinResult::AlreadyEnrolled,
        JoinResult::Failed { exit_code: Some(1) },
        JoinResult::Failed { exit_code: None },
    ] {
        let w = World::new();
        let s = ready(&w);
        let before = w.host.calls().len();
        w.host.script().join = VecDeque::from([answer]);
        assert_eq!(s.rejoin(), Err(CommandError::Failed), "{answer:?}");
        assert_eq!(since_ready(&w, before), ["rejoin_agent"]);
    }
}

#[test]
fn join_again_fails_when_the_node_cannot_be_restarted() {
    let w = World::new();
    let s = ready(&w);
    w.host.script().restart = VecDeque::from([Err(SetupError::new(SetupErrorCode::HubFailed))]);
    assert_eq!(s.rejoin(), Err(CommandError::Failed));
}

#[test]
fn join_again_says_not_available_without_a_connection_to_the_hub() {
    let w = World::new();
    let s = ready(&w);
    // The same record, in a build that has no device connection.
    let unwired = World {
        host: w.host.clone(),
        hub: Arc::new(FakeHub {
            unwired: true,
            ..FakeHub::default()
        }),
        dir: w.dir,
    };
    drop(s);
    let s = unwired.start();
    let before = unwired.host.calls().len();
    assert_eq!(s.rejoin(), Err(CommandError::NotAvailable));
    assert!(since_ready(&unwired, before).is_empty());
}
