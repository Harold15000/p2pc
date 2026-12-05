// SPDX-License-Identifier: Apache-2.0

//! Tests of the "Join my cloud" screen: the agent's NodeId, the QR code's invitation, what the screen shows as the
//! listener hears the phone, the three check phrases against the vectors of SI-H2-16, the join token handed out once,
//! and the invite text. The listener is a fake, except in the last test, which binds a real one, relay-only, against a
//! "relay" on loopback that never answers.

use std::sync::{Arc, Mutex};

use p2pc_proto::invite::{HubNonce, INVITE_TTL, InviteCode};
use serde_json::json;

use super::*;
use crate::invite::testing::{BlackHole, STEP, runtime};
use crate::testkit::{FakePause, FakeRunner, output, runs};

const ORIGIN: &str = "https://app.example.invalid";
const RELAY: &str = "https://relay.example.invalid/";
const PHONE: u8 = 0x21;

fn rep(b: u8) -> [u8; 32] {
    [b; 32]
}

/// `(i * mul + add) mod 256` for `i` in `0..N`, as the second vector set of SI-H2-16 has them.
fn seq<const N: usize>(mul: u8, add: u8) -> [u8; N] {
    std::array::from_fn(|i| (i as u8).wrapping_mul(mul).wrapping_add(add))
}

fn key(bytes: [u8; 32]) -> EndpointKey {
    EndpointKey::from_bytes(bytes)
}

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("a time")
}

fn offer() -> Offer {
    Offer::new(ORIGIN, &[RELAY.to_owned()]).expect("an offer")
}

/// An invitation with these values (the listener's NodeId, the agent's, the code and the listener nonce).
fn invitation_of(listener: [u8; 32], agent: [u8; 32], code: [u8; 16], nonce: [u8; 32]) -> Invitation {
    let nonce = ListenerNonce::from_bytes(nonce);
    let invite = Invite {
        listener: key(listener),
        agent: key(agent),
        relays: vec![Url::parse(RELAY).expect("a URL")],
        code: InviteCode::from_bytes(code),
        commitment: nonce.commitment(),
        expires_at: now() + INVITE_TTL,
    };
    Invitation::from_parts(invite, nonce, &offer())
}

fn an_invitation() -> Invitation {
    invitation_of(rep(0x22), rep(0x33), seq(1, 0), rep(0x55))
}

/// What the fake listener has heard, and what it was asked.
#[derive(Default)]
struct Ears {
    heard: Mutex<Heard>,
    token: Mutex<Option<JoinToken>>,
    takes: Mutex<u32>,
    closes: Mutex<u32>,
}

#[derive(Clone, Default)]
struct FakeListener(Arc<Ears>);

impl FakeListener {
    fn hears(&self, change: impl FnOnce(&mut Heard)) {
        change(&mut self.0.heard.lock().expect("lock"));
    }

    fn holds(&self, token: JoinToken) {
        *self.0.token.lock().expect("lock") = Some(token);
    }

    fn takes(&self) -> u32 {
        *self.0.takes.lock().expect("lock")
    }

    fn closes(&self) -> u32 {
        *self.0.closes.lock().expect("lock")
    }
}

impl Serving for FakeListener {
    fn heard(&self) -> Heard {
        self.0.heard.lock().expect("lock").clone()
    }

    fn take_join_token(&self) -> Option<JoinToken> {
        *self.0.takes.lock().expect("lock") += 1;
        self.0.token.lock().expect("lock").take()
    }

    fn close(&self) {
        *self.0.closes.lock().expect("lock") += 1;
    }
}

/// The accepted `InviteOpen` of the phone, for `hub` and its hub nonce.
fn opened_by(hub: [u8; 32], hub_nonce: [u8; 32]) -> Opened {
    Opened {
        phone: key(rep(PHONE)),
        hub: key(hub),
        hub_nonce: HubNonce::from_bytes(hub_nonce),
    }
}

/// A screen that shows `invitation`, served by a fake listener.
fn showing(invitation: Invitation) -> (Joining, FakeListener) {
    let joining = Joining::default();
    let fake = FakeListener::default();
    let ticket = joining.begin().expect("begin");
    assert!(joining.show(ticket, invitation, Box::new(fake.clone())));
    (joining, fake)
}

/// A screen whose phone has handed over a join token for the hub it opened the invite with.
fn handed() -> (Joining, FakeListener, JoinToken) {
    let (joining, fake) = showing(an_invitation());
    let token = token_for(key(rep(0x11)), now());
    fake.hears(|h| h.opened = Some(opened_by(rep(0x11), rep(0x66))));
    fake.holds(token.clone());
    fake.hears(|h| {
        h.hub_name = Some(String::new());
        h.closed = Some(Closed::Used);
    });
    (joining, fake, token)
}

fn token_for(hub: EndpointKey, now: OffsetDateTime) -> JoinToken {
    JoinToken::generate(
        hub.to_string(),
        vec![Url::parse(RELAY).expect("a URL")],
        INVITE_TTL,
        now,
    )
    .expect("a token")
}

fn invite_text() -> String {
    token_for(key(rep(0x11)), now()).encode().expect("encoded")
}

fn failure(code: JoinFailure) -> Option<FailureView> {
    Some(FailureView {
        code,
        message: code.message(),
    })
}

// --- The agent's NodeId (§5.4 step 2) ---

#[test]
fn the_agent_s_node_id_is_read_from_its_status() {
    let agent = key(rep(0x33));
    let runner = FakeRunner::default();
    let status = json!({"iroh_node_id": agent.to_string(), "enrolled": false});
    runner.on(runs(&STATUS_COMMAND), output(0, &status.to_string()));
    let pause = FakePause::default();
    assert_eq!(agent_node_id(Host::new(&runner, &pause)), Ok(agent));
    // `p2pc-agent status --json` in the distro, with its time limit.
    assert_eq!(runner.distro_commands(), [STATUS_COMMAND.map(str::to_owned).to_vec()]);
    assert_eq!(runner.calls()[0].time_limit(), Some(STATUS_TIMEOUT));
}

#[test]
fn an_agent_whose_node_id_cannot_be_read_gives_no_invite() {
    let pause = FakePause::default();
    let id = key(rep(0x33)).to_string();
    for (code, stdout) in [
        (0, json!({"iroh_node_id": null}).to_string()),
        (0, json!({"enrolled": false}).to_string()),
        (0, json!({"iroh_node_id": "not a NodeId"}).to_string()),
        (0, json!([{ "iroh_node_id": id }]).to_string()),
        (0, "Node phrase:   blame swim enroll fire wagon custom".to_owned()),
        (1, json!({ "iroh_node_id": id }).to_string()),
    ] {
        let runner = FakeRunner::default();
        runner.on(runs(&STATUS_COMMAND), output(code, &stdout));
        assert_eq!(
            agent_node_id(Host::new(&runner, &pause)),
            Err(JoinFailure::AgentUnreadable),
            "{code} {stdout}"
        );
    }
    let runner = FakeRunner::default();
    runner.fails(runs(&STATUS_COMMAND), "no wsl.exe");
    assert_eq!(
        agent_node_id(Host::new(&runner, &pause)),
        Err(JoinFailure::AgentUnreadable)
    );
}

// --- The QR code (§5.4 step 2) ---

#[test]
fn the_qr_code_needs_this_release_s_web_app_and_relays() {
    let relays = |n: usize| {
        (0..n)
            .map(|i| format!("https://relay{i}.example.invalid/"))
            .collect::<Vec<_>>()
    };
    assert!(Offer::new(ORIGIN, &relays(1)).is_ok());
    assert!(Offer::new(ORIGIN, &relays(8)).is_ok());
    for (origin, list) in [
        ("http://app.example.invalid", relays(1)),
        ("not a URL", relays(1)),
        (ORIGIN, relays(0)),
        (ORIGIN, relays(9)),
        (ORIGIN, vec!["ftp://relay.example.invalid/".to_owned()]),
        (ORIGIN, vec!["https://user@relay.example.invalid/".to_owned()]),
        (ORIGIN, vec!["not a URL".to_owned()]),
    ] {
        assert_eq!(
            Offer::new(origin, &list),
            Err(JoinFailure::NotAvailable),
            "{origin} {list:?}"
        );
    }
    // A developer build names no web app: no QR code could point anywhere.
    assert_eq!(Offer::of_release(&Release::default()), Err(JoinFailure::NotAvailable));
    let release = Release::from_values(None, None, None, None, Some(ORIGIN), None, None, None);
    let offer = Offer::of_release(&release).expect("an offer");
    assert_eq!(offer.origin.as_str(), "https://app.example.invalid/");
    assert_eq!(
        offer.relays.iter().map(Url::to_string).collect::<Vec<_>>(),
        release.hub_relays()
    );
}

#[test]
fn the_qr_code_points_at_the_web_app_s_invite_page_with_the_commitment_never_the_nonce() {
    let (listener, agent) = (key(rep(0x22)), key(rep(0x33)));
    let invitation = Invitation::new(listener, agent, &offer(), now()).expect("an invitation");
    let link = &invitation.link;
    assert_eq!(
        (link.scheme(), link.host_str(), link.path()),
        ("https", Some("app.example.invalid"), "/invite")
    );
    let fragment = link.fragment().expect("the invite");
    assert!(fragment.starts_with("p2pc_inv_"), "{fragment}");
    let invite = Invite::decode(fragment).expect("an invite");
    assert_eq!(invite, invitation.invite);
    assert_eq!((invite.listener, invite.agent), (listener, agent));
    assert_eq!(invite.relays, [Url::parse(RELAY).expect("a URL")]);
    assert!(invite.commitment.verify(&invitation.nonce));
    assert_eq!(invite.expires_at, now() + INVITE_TTL);
    // The listener lives as long as the invite.
    assert_eq!(invitation.lifetime(now()), INVITE_TTL.unsigned_abs());
    assert_eq!(invitation.lifetime(now() + INVITE_TTL), Duration::ZERO);
    assert_eq!(invitation.lifetime(now() + INVITE_TTL + INVITE_TTL), Duration::ZERO);
    // Each invitation draws its own code and nonce.
    let other = Invitation::new(listener, agent, &offer(), now()).expect("an invitation");
    assert!(!other.invite.code.ct_eq(&invitation.invite.code));
    assert!(!other.nonce.ct_eq(&invitation.nonce));
}

// --- What the screen shows (§5.4 steps 4-7) ---

#[test]
fn the_screen_shows_the_qr_code_then_the_approval_phrase_then_the_hub_phrase() {
    let (joining, fake) = showing(an_invitation());
    let v = joining.view();
    assert_eq!(v.phase, Phase::Waiting);
    assert_eq!(v.qr, qr_of(an_invitation().link.as_str()));
    assert!(v.qr.is_some());
    assert_eq!(
        (v.approval_phrase, v.hub_phrase, v.hub_name, v.node_phrase, v.error),
        (None, None, None, None, None)
    );

    // The phone opened the invite: the listener takes no other phone, and the QR code goes.
    fake.hears(|h| h.opened = Some(opened_by(rep(0x11), rep(0x66))));
    let v = joining.view();
    assert_eq!((v.phase, v.qr, v.hub_phrase), (Phase::Opened, None, None));
    assert!(v.approval_phrase.is_some());
    // No join before the hub phrase.
    assert_eq!(joining.take_token().err(), Some(JoinFailure::NotAllowed));

    // The phone handed over its token, with the hub's name.
    fake.holds(token_for(key(rep(0x11)), now()));
    fake.hears(|h| {
        h.hub_name = Some("My cloud".to_owned());
        h.closed = Some(Closed::Used);
    });
    let v = joining.view();
    assert_eq!((v.phase, v.qr, v.approval_phrase), (Phase::Handed, None, None));
    assert_eq!(v.hub_name.as_deref(), Some("My cloud"));
    assert!(v.hub_phrase.is_some());
}

/// SI-H2-16: the approval phrase this PC shows after `InviteReveal` (§5.4 step 4), from the hub NodeId and the hub
/// nonce of the `InviteOpen`, its agent NodeId and its listener nonce.
#[test]
fn the_approval_phrase_shown_is_that_of_si_h2_16() {
    for (hub, agent, nonce, hub_nonce, words) in [
        (
            rep(0x11),
            rep(0x33),
            rep(0x55),
            rep(0x66),
            "proof cheese clay parrot treat dove",
        ),
        (
            seq(7, 1),
            seq(29, 3),
            seq(37, 6),
            seq(41, 7),
            "prize egg invest recipe camp feature",
        ),
    ] {
        let (joining, fake) = showing(invitation_of(rep(0x22), agent, seq(1, 0), nonce));
        fake.hears(|h| h.opened = Some(opened_by(hub, hub_nonce)));
        assert_eq!(joining.view().approval_phrase.as_deref(), Some(words));
    }
}

/// SI-H2-16: the hub phrase this PC shows with "Join" (§5.4 step 7), from the hub NodeId of the `InviteOpen`, the
/// listener's NodeId and the code.
#[test]
fn the_hub_phrase_shown_is_that_of_si_h2_16() {
    for (hub, listener, code, words) in [
        (
            rep(0x11),
            rep(0x22),
            seq(1, 0),
            "boring seek carry absurd promote credit",
        ),
        (
            seq(7, 1),
            seq(13, 2),
            seq(17, 5),
            "ride spray mammal purse mixed regret",
        ),
    ] {
        let (joining, fake) = showing(invitation_of(listener, rep(0x33), code, rep(0x55)));
        fake.hears(|h| {
            h.opened = Some(opened_by(hub, rep(0x66)));
            h.hub_name = Some(String::new());
        });
        let v = joining.view();
        assert_eq!(v.phase, Phase::Handed);
        assert_eq!(v.hub_phrase.as_deref(), Some(words));
        // A hub without a name has none shown.
        assert_eq!(v.hub_name, None);
    }
}

/// SI-H2-16: the node phrase (§5.5) this PC shows once it joined, before its node starts.
#[test]
fn the_node_phrase_shown_is_that_of_si_h2_16() {
    for (node, words) in [
        (rep(0x44), "blame swim enroll fire wagon custom"),
        (seq(31, 4), "bless type depend like purpose unlock"),
    ] {
        let joining = Joining::default();
        joining.paste(&invite_text(), now()).expect("an invite");
        joining.settle(Settled::Joined { node: Some(key(node)) });
        let v = joining.view();
        assert_eq!((v.phase, v.node_phrase.as_deref()), (Phase::Confirm, Some(words)));
    }
}

#[test]
fn join_hands_out_the_token_once_and_closes_the_listener() {
    let (joining, fake, token) = handed();
    let taken = joining.take_token().expect("the token");
    assert_eq!(taken.expose(), token.encode().expect("encoded"));
    assert_eq!(fake.closes(), 1);
    assert_eq!(joining.view().phase, Phase::Joining);
    assert_eq!(joining.take_token().err(), Some(JoinFailure::NotAllowed));
    assert_eq!(fake.takes(), 1);
    // Nothing stops a join that runs.
    joining.cancel();
    assert_eq!(joining.view().phase, Phase::Joining);
    assert_eq!(joining.begin().err(), Some(JoinFailure::NotAllowed));
    assert_eq!(
        joining.paste(&invite_text(), now()).err(),
        Some(JoinFailure::NotAllowed)
    );
}

#[test]
fn a_node_that_did_not_start_after_the_join_is_started_again_with_its_node_phrase() {
    let (joining, _fake, _token) = handed();
    joining.take_token().expect("the token");
    joining.settle(Settled::NotStarted);
    let v = joining.view();
    assert_eq!((v.phase, v.error), (Phase::Confirm, failure(JoinFailure::NotStarted)));
    // The node is the invite's agent.
    assert_eq!(v.node_phrase, Some(node_phrase(&key(rep(0x33))).to_string()));
    assert_eq!(joining.start_sharing(), Ok(()));
    assert_eq!(joining.view().phase, Phase::Joining);
    joining.settle(Settled::Done);
    assert_eq!(joining.view().phase, Phase::Done);
}

#[test]
fn a_join_that_did_not_happen_says_why_and_a_new_invite_can_be_made() {
    let (joining, _fake, _token) = handed();
    joining.take_token().expect("the token");
    joining.settle(Settled::Failed(JoinFailure::Rejected));
    let v = joining.view();
    assert_eq!((v.phase, v.error), (Phase::Failed, failure(JoinFailure::Rejected)));
    assert!(joining.begin().is_ok());
    // What ends a join is ignored when no join runs.
    for settled in [
        Settled::Done,
        Settled::NotStarted,
        Settled::Joined { node: None },
        Settled::Failed(JoinFailure::JoinFailed),
    ] {
        let joining = Joining::default();
        joining.settle(settled);
        assert_eq!(joining.view().phase, Phase::Idle, "{settled:?}");
    }
}

#[test]
fn a_join_token_for_another_cloud_shows_the_warning_and_is_never_handed_out() {
    let (joining, fake) = showing(an_invitation());
    fake.hears(|h| {
        h.opened = Some(opened_by(rep(0x11), rep(0x66)));
        h.closed = Some(Closed::HubMismatch);
    });
    let v = joining.view();
    assert_eq!(v.phase, Phase::HubMismatch);
    assert_eq!(
        (v.qr, v.approval_phrase, v.hub_phrase, v.hub_name),
        (None, None, None, None)
    );
    assert_eq!(joining.take_token().err(), Some(JoinFailure::NotAllowed));
    assert_eq!(fake.takes(), 0);
}

#[test]
fn an_invite_that_expired_or_stopped_says_so_and_shows_no_qr_code() {
    for (closed, phase) in [(Closed::Expired, Phase::Expired), (Closed::Cancelled, Phase::Stopped)] {
        let (joining, fake) = showing(an_invitation());
        fake.hears(|h| h.closed = Some(closed));
        let v = joining.view();
        assert_eq!((v.phase, v.qr), (phase, None));
        // Also once the phone had opened it: the words of a closed invite are no use.
        fake.hears(|h| h.opened = Some(opened_by(rep(0x11), rep(0x66))));
        let v = joining.view();
        assert_eq!((v.phase, v.approval_phrase), (phase, None));
        assert_eq!(joining.take_token().err(), Some(JoinFailure::NotAllowed));
        assert_eq!(fake.takes(), 0);
    }
}

#[test]
fn cancel_closes_the_listener_and_a_new_invite_closes_the_one_shown() {
    let (joining, fake) = showing(an_invitation());
    joining.cancel();
    assert_eq!(fake.closes(), 1);
    assert_eq!(joining.view().phase, Phase::Idle);

    let (joining, fake) = showing(an_invitation());
    joining.begin().expect("begin");
    assert_eq!(fake.closes(), 1);
    assert_eq!(joining.view().phase, Phase::Starting);
}

#[test]
fn one_invite_is_made_at_a_time_and_a_cancelled_one_is_never_shown() {
    let joining = Joining::default();
    let first = joining.begin().expect("begin");
    assert_eq!(joining.begin().err(), Some(JoinFailure::NotAllowed));
    // Cancelled while it was being made: the listener it was made with closes at once, also when another invite is
    // being made by then.
    joining.cancel();
    assert_eq!(joining.view().phase, Phase::Idle);
    let second = joining.begin().expect("begin");
    let fake = FakeListener::default();
    assert!(!joining.show(first, an_invitation(), Box::new(fake.clone())));
    assert_eq!(fake.closes(), 1);
    assert_eq!(joining.view().phase, Phase::Starting);
    // Nor is the failure of a cancelled one.
    joining.not_made(first, JoinFailure::ListenerFailed);
    assert_eq!(joining.view().phase, Phase::Starting);
    // One that was not cancelled is.
    joining.not_made(second, JoinFailure::ListenerFailed);
    let v = joining.view();
    assert_eq!(
        (v.phase, v.error),
        (Phase::Failed, failure(JoinFailure::ListenerFailed))
    );
    // "Start again".
    let third = joining.begin().expect("begin");
    // A pasted invite replaces the one being made.
    joining.paste(&invite_text(), now()).expect("an invite");
    let fake = FakeListener::default();
    assert!(!joining.show(third, an_invitation(), Box::new(fake.clone())));
    assert_eq!(fake.closes(), 1);
    assert_eq!(joining.view().phase, Phase::Joining);
}

// --- The invite text (§5.4 "Fallback") ---

#[test]
fn a_pasted_invite_is_checked_before_it_is_used() {
    let text = invite_text();
    let joining = Joining::default();
    // With the spaces and the line break a copy brings.
    let pasted = joining.paste(&format!("  {text}\r\n"), now()).expect("an invite");
    assert_eq!(pasted.expose(), text);
    assert_eq!(joining.view().phase, Phase::Joining);
    // One join at a time.
    assert_eq!(joining.paste(&text, now()).err(), Some(JoinFailure::NotAllowed));

    let qr_invite = an_invitation().invite.encode().expect("encoded");
    let long = "p2pc_join_a".repeat(1000);
    for bad in ["", "hello", "p2pc_join_", qr_invite.as_str(), long.as_str()] {
        let joining = Joining::default();
        assert_eq!(
            joining.paste(bad, now()).err(),
            Some(JoinFailure::InvalidInvite),
            "{bad}"
        );
        let v = joining.view();
        assert_eq!((v.phase, v.error), (Phase::Failed, failure(JoinFailure::InvalidInvite)));
    }
    // An expired one is refused here: the hub would refuse it.
    let joining = Joining::default();
    assert_eq!(
        joining.paste(&text, now() + INVITE_TTL).err(),
        Some(JoinFailure::Rejected)
    );
}

#[test]
fn a_pasted_invite_closes_the_invite_shown() {
    let (joining, fake) = showing(an_invitation());
    joining.paste(&invite_text(), now()).expect("an invite");
    assert_eq!(fake.closes(), 1);
    assert_eq!(joining.view().phase, Phase::Joining);
}

#[test]
fn after_a_pasted_invite_the_screen_waits_for_start_sharing_then_is_done() {
    let joining = Joining::default();
    joining.paste(&invite_text(), now()).expect("an invite");
    joining.settle(Settled::Joined {
        node: Some(key(rep(0x44))),
    });
    assert_eq!(joining.view().phase, Phase::Confirm);
    // The node has joined: nothing but "Start sharing" goes on from here.
    joining.cancel();
    assert_eq!(joining.view().phase, Phase::Confirm);
    assert_eq!(joining.begin().err(), Some(JoinFailure::NotAllowed));
    assert_eq!(joining.start_sharing(), Ok(()));
    assert_eq!(joining.view().phase, Phase::Joining);
    assert_eq!(joining.start_sharing(), Err(JoinFailure::NotAllowed));
    // The node did not start: "Start sharing" again, with the same words.
    joining.settle(Settled::NotStarted);
    let v = joining.view();
    assert_eq!((v.phase, v.error), (Phase::Confirm, failure(JoinFailure::NotStarted)));
    assert_eq!(v.node_phrase.as_deref(), Some("blame swim enroll fire wagon custom"));
    joining.start_sharing().expect("start");
    joining.settle(Settled::Done);
    assert_eq!(joining.view().phase, Phase::Done);
    // Later (that cloud gone), a new invite can be made.
    assert!(joining.begin().is_ok());
}

#[test]
fn a_start_that_failed_after_the_join_keeps_start_sharing() {
    let joining = Joining::default();
    joining.paste(&invite_text(), now()).expect("an invite");
    joining.settle(Settled::Joined {
        node: Some(key(rep(0x44))),
    });
    joining.start_sharing().expect("start");
    // The PC has joined, whatever stopped the start: never back to a new invite.
    joining.settle(Settled::Failed(JoinFailure::NotAllowed));
    let v = joining.view();
    assert_eq!((v.phase, v.error), (Phase::Confirm, failure(JoinFailure::NotAllowed)));
    assert_eq!(v.node_phrase.as_deref(), Some("blame swim enroll fire wagon custom"));
    assert_eq!(joining.begin().err(), Some(JoinFailure::NotAllowed));
}

#[test]
fn a_node_whose_node_id_could_not_be_read_is_confirmed_without_words() {
    let joining = Joining::default();
    joining.paste(&invite_text(), now()).expect("an invite");
    joining.settle(Settled::Joined { node: None });
    let v = joining.view();
    assert_eq!((v.phase, v.node_phrase), (Phase::Confirm, None));
}

// --- A real listener ---

#[test]
fn an_invite_is_served_by_a_relay_only_listener_with_the_qr_code_s_node_id() {
    let runtime = runtime();
    let relay = BlackHole::start();
    let offer = Offer::new(ORIGIN, &[relay.url.to_string()]).expect("an offer");
    let agent = key(rep(0x33));
    let (invitation, listener) = runtime
        .block_on(open(agent, &offer, runtime.handle()))
        .expect("an invite");
    relay.dialled();
    assert_eq!(invitation.invite.listener, listener.node_id());
    assert_eq!(invitation.invite.agent, agent);
    assert_eq!(listener.heard(), Heard::default());
    listener.close();
    let closed = runtime.block_on(async { tokio::time::timeout(STEP, listener.closed()).await });
    assert_eq!(closed.expect("closed in time"), Closed::Cancelled);
}
