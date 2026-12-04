// SPDX-License-Identifier: Apache-2.0

//! The invite client (H2 §5.4, §6.2): the phone's side of a phone-assisted join.
//!
//! Hermetic: the fake hub, the fake invite listener and the phone are in-process endpoints on loopback, with relays
//! disabled.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code: a panic is a test failure"
)]

mod common;

use std::time::Duration;

use common::listener::{FakeListener, Handed, ListenerStep, Opened};
use common::{FakeHub, Reply, bounded, not_a_key, paired_client, test_relay};
use p2pc_device::DeviceKey;
use p2pc_device::device::{DeviceClient, DeviceError, DeviceOptions, Status};
use p2pc_device::invite::{AssistedJoin, JoinError, JoinOptions, JoinParams};
use p2pc_proto::api::{CreateJoinRequest, JoinRequestState};
use p2pc_proto::auth::JoinToken;
use p2pc_proto::invite::{INVITE_TTL, InviteCode, InviteErrorCode, InviteRequest, InviteResponse, hub_phrase};
use time::OffsetDateTime;
use url::Url;

/// The route of the join requests.
const JOIN_REQUESTS: &str = "/v1/nodes/join-requests";

/// A hub, a phone paired with it, and a PC that shows an invite.
struct Scene {
    hub: FakeHub,
    listener: FakeListener,
    phone: DeviceKey,
    client: DeviceClient,
}

async fn scene_with(options: DeviceOptions) -> Scene {
    let hub = FakeHub::start().await;
    let listener = FakeListener::start().await;
    let (phone, client) = paired_client(&hub, options).await;
    Scene {
        hub,
        listener,
        phone,
        client,
    }
}

async fn scene() -> Scene {
    scene_with(DeviceOptions::default()).await
}

/// The limits of a join whose waits are short enough for a test.
fn quick() -> JoinOptions {
    JoinOptions {
        retry_base: Duration::from_millis(10),
        retry_max: Duration::from_millis(40),
        poll_interval: Duration::from_millis(20),
        ..JoinOptions::default()
    }
}

impl Scene {
    /// Opens a join request for the PC's invite, with `options`.
    async fn request_with(&self, options: JoinOptions) -> AssistedJoin {
        bounded(AssistedJoin::request(&self.client, self.listener.params(), options))
            .await
            .expect("the hub takes the join request")
    }

    /// Opens a join request for the PC's invite.
    async fn request(&self) -> AssistedJoin {
        self.request_with(quick()).await
    }

    /// A join request whose nonces are exchanged: the hub PC can approve it.
    async fn revealed(&self) -> AssistedJoin {
        let mut join = self.request().await;
        bounded(join.reveal()).await.expect("the nonces are exchanged");
        join
    }

    /// A join request that the hub PC approved.
    async fn approved(&self) -> AssistedJoin {
        let join = self.revealed().await;
        self.hub.set_join_request_state(join.id(), JoinRequestState::Approved);
        join
    }

    /// How many times the phone called `action` of the join request, for example `POST` and `/token`.
    fn calls(&self, join: &AssistedJoin, method: &str, action: &str) -> usize {
        self.hub
            .requests_to(&format!("{method} {JOIN_REQUESTS}/{}{action}", join.id()))
            .len()
    }
}

/// The hub's answer to a request that it refuses because of the state of the join request.
fn closed() -> JoinError {
    JoinError::Hub(DeviceError::Api {
        status: 409,
        code: "join_request_closed".to_string(),
        detail: None,
    })
}

#[tokio::test]
async fn a_phone_joins_a_pc_through_its_invite() {
    let scene = scene().await;

    let mut join = bounded(AssistedJoin::request(&scene.client, scene.listener.params(), quick()))
        .await
        .expect("the hub takes the join request");
    bounded(join.reveal()).await.expect("the nonces are exchanged");
    scene.hub.set_join_request_state(join.id(), JoinRequestState::Approved);
    bounded(join.approved()).await.expect("the hub PC approved");
    bounded(join.deliver()).await.expect("the new PC takes the join token");

    let record = scene.hub.join_request(join.id());
    assert_eq!(record.state, JoinRequestState::Delivered);
    assert_eq!(
        scene.listener.handed(),
        Some(Handed {
            join_token: record.join_token.expect("the hub minted a token"),
            hub_name: "Test cloud".to_string(),
        })
    );
}

#[tokio::test]
async fn the_join_request_carries_what_the_invite_says() {
    let scene = scene().await;
    let invite = scene.listener.invite();

    let join = scene.request().await;

    let record = scene.hub.join_request(join.id());
    assert_eq!(record.requested_by, scene.phone.node_id());
    assert_eq!(
        record.request,
        CreateJoinRequest {
            listener_node_id: invite.listener.to_string(),
            iroh_node_id: invite.agent.to_string(),
            invite_expires_at: invite.expires_at,
            listener_commitment: invite.commitment.to_string(),
        }
    );
    let seen = scene.hub.requests_to(&format!("POST {JOIN_REQUESTS}"));
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].header("content-type"), Some("application/json"));
    assert_eq!(
        scene.listener.connections(),
        0,
        "the new PC is dialled only once the hub has the request"
    );
}

#[tokio::test]
async fn the_invite_is_opened_with_the_hub_and_the_nonce_of_the_request() {
    let scene = scene().await;
    let mut join = scene.request().await;

    bounded(join.reveal()).await.expect("the nonces are exchanged");

    let record = scene.hub.join_request(join.id());
    assert_eq!(
        scene.listener.opened(),
        Some(Opened {
            phone: scene.phone.node_id(),
            hub: scene.hub.node_id(),
            hub_nonce: record.hub_nonce,
        })
    );
    // The hub got the nonce that the listener revealed, and it matched the commitment of the invite.
    assert_eq!(record.state, JoinRequestState::Pending);
    let reveals = scene
        .hub
        .requests_to(&format!("POST {JOIN_REQUESTS}/{}/reveal", join.id()));
    assert_eq!(reveals.len(), 1);
    let body: serde_json::Value = serde_json::from_slice(&reveals[0].body).expect("a JSON body");
    assert_eq!(body, serde_json::json!({ "listener_nonce": scene.listener.nonce() }));
}

#[tokio::test]
async fn the_hub_phrase_is_the_one_of_the_hub_the_listener_and_the_code() {
    let scene = scene().await;
    let invite = scene.listener.invite();

    let join = scene.request().await;

    assert_eq!(
        join.hub_phrase(),
        hub_phrase(&scene.hub.node_id(), &invite.listener, &invite.code)
    );
}

#[tokio::test]
async fn a_join_request_that_the_hub_refuses_reaches_no_listener() {
    let scene = scene().await;
    scene.hub.on_request(|request| {
        (request.route() == format!("POST {JOIN_REQUESTS}")).then(|| Reply::problem(429, "too_many_join_requests"))
    });

    let error = bounded(AssistedJoin::request(&scene.client, scene.listener.params(), quick()))
        .await
        .expect_err("refused");

    assert_eq!(
        error,
        JoinError::Hub(DeviceError::Api {
            status: 429,
            code: "too_many_join_requests".to_string(),
            detail: None,
        })
    );
    assert_eq!(scene.listener.connections(), 0);
}

#[tokio::test]
async fn an_invite_whose_listener_is_not_a_key_is_refused_before_anything_is_sent() {
    let scene = scene().await;
    let mut invite = scene.listener.invite();
    invite.listener = not_a_key();
    let params = JoinParams::new(invite).with_direct_addrs(scene.listener.direct_addrs());

    let error = bounded(AssistedJoin::request(&scene.client, params, quick()))
        .await
        .expect_err("refused");

    assert!(
        matches!(error, JoinError::InvalidInput { field: "invite", .. }),
        "{error:?}"
    );
    assert!(scene.hub.requests().is_empty(), "nothing was sent to the hub");
    assert_eq!(scene.listener.connections(), 0);
}

#[tokio::test]
async fn a_pc_that_another_phone_opened_first_refuses_this_one() {
    let scene = scene().await;
    // Another phone of the same cloud scanned the QR code first.
    let (_key, other) = paired_client(&scene.hub, DeviceOptions::default()).await;
    let mut first = bounded(AssistedJoin::request(&other, scene.listener.params(), quick()))
        .await
        .expect("the hub takes the first phone's request");
    bounded(first.reveal()).await.expect("the first phone opens the invite");
    let mut join = scene.request().await;

    let error = bounded(join.reveal()).await.expect_err("refused");

    assert_eq!(error, JoinError::Refused(InviteErrorCode::AlreadyOpen));
    assert_eq!(
        scene.hub.join_request(join.id()).state,
        JoinRequestState::AwaitingReveal,
        "there was no nonce to give the hub"
    );
}

#[tokio::test]
async fn a_wrong_code_is_refused_by_the_new_pc() {
    let scene = scene().await;
    let mut invite = scene.listener.invite();
    invite.code = InviteCode::from_bytes([7; 16]);
    let params = JoinParams::new(invite).with_direct_addrs(scene.listener.direct_addrs());
    let mut join = bounded(AssistedJoin::request(&scene.client, params, quick()))
        .await
        .expect("the hub takes the join request");

    let error = bounded(join.reveal()).await.expect_err("refused");

    assert_eq!(error, JoinError::Refused(InviteErrorCode::InvalidCode));
    assert_eq!(
        scene.listener.connections(),
        1,
        "a refusal is final: it is not tried again"
    );
}

#[tokio::test]
async fn the_reveal_retries_while_the_new_pc_cannot_be_reached() {
    let scene = scene().await;
    scene
        .listener
        .script([ListenerStep::CloseNoDetail, ListenerStep::CloseNoDetail]);
    let mut join = scene.request().await;

    bounded(join.reveal())
        .await
        .expect("the third attempt reaches the listener");

    assert_eq!(scene.listener.connections(), 3);
    assert_eq!(scene.hub.join_request(join.id()).state, JoinRequestState::Pending);
}

#[tokio::test]
async fn a_new_pc_that_stays_out_of_reach_ends_the_reveal_at_the_retry_limit() {
    let scene = scene().await;
    scene
        .listener
        .script(std::iter::repeat_n(ListenerStep::CloseNoDetail, 256));
    let mut join = scene
        .request_with(JoinOptions {
            retry_limit: Duration::from_millis(600),
            ..quick()
        })
        .await;

    let error = bounded(join.reveal()).await.expect_err("out of reach");

    assert!(matches!(error, JoinError::Unreachable(_)), "{error:?}");
    assert!(scene.listener.connections() > 1, "it was tried again");
    assert_eq!(
        scene.hub.join_request(join.id()).state,
        JoinRequestState::AwaitingReveal
    );
}

#[tokio::test]
async fn a_new_pc_that_never_answers_ends_at_the_exchange_deadline() {
    let scene = scene().await;
    scene.listener.script([ListenerStep::Silent]);
    let mut join = scene
        .request_with(JoinOptions {
            exchange_deadline: Duration::from_millis(200),
            // No second attempt: the first one's end is what this test looks at.
            retry_limit: Duration::ZERO,
            ..quick()
        })
        .await;

    let error = bounded(join.reveal()).await.expect_err("no answer");

    assert_eq!(error, JoinError::Timeout);
    assert_eq!(scene.listener.connections(), 1);
}

#[tokio::test]
async fn an_answer_that_is_not_one_to_the_question_is_a_protocol_error() {
    // A frame that announces 4 KiB + 1: one byte over the limit of `p2pc/invite/1`.
    let mut oversized = 4097u32.to_be_bytes().to_vec();
    oversized.extend(std::iter::repeat_n(b' ', 4097));
    for step in [
        ListenerStep::Answer(InviteResponse::InviteAck {}),
        ListenerStep::Answer(InviteResponse::unsupported_message()),
        ListenerStep::Raw(oversized),
    ] {
        let scene = scene().await;
        scene.listener.script([step.clone()]);
        let mut join = scene.request().await;

        let error = bounded(join.reveal()).await.expect_err("not an answer");

        assert!(matches!(error, JoinError::Protocol(_)), "{step:?}: {error:?}");
        assert_eq!(scene.listener.connections(), 1, "{step:?}: it is not tried again");
    }
}

#[tokio::test]
async fn a_reveal_whose_answer_was_lost_can_be_repeated() {
    let scene = scene_with(DeviceOptions {
        response_timeout: Duration::from_millis(300),
        ..DeviceOptions::default()
    })
    .await;
    let mut join = scene.request().await;
    // The next request that reaches the hub is the reveal, since the nonce is asked of the new PC before it. The hub
    // gets the nonce and makes the request `pending`, but its answer never arrives.
    scene.hub.lose_answers(1);

    let error = bounded(join.reveal()).await.expect_err("the answer is lost");
    assert!(matches!(error, JoinError::Hub(DeviceError::Timeout(_))), "{error:?}");
    assert_eq!(scene.hub.join_request(join.id()).state, JoinRequestState::Pending);

    bounded(join.reveal()).await.expect("the request is already revealed");

    assert_eq!(
        scene.listener.connections(),
        1,
        "the nonce is asked of the new PC only once"
    );
    assert_eq!(scene.calls(&join, "POST", "/reveal"), 2);
}

#[tokio::test]
async fn a_nonce_that_does_not_match_the_invite_ends_the_request() {
    let scene = scene().await;
    // A listener that reveals another nonce than the one its QR code committed to.
    let other = FakeListener::start().await;
    scene
        .listener
        .script([ListenerStep::Answer(InviteResponse::InviteReveal {
            listener_nonce: other.nonce(),
        })]);
    let mut join = scene.request().await;

    let error = bounded(join.reveal()).await.expect_err("rejected");

    assert_eq!(error, JoinError::Request(JoinRequestState::Rejected));
}

#[tokio::test]
async fn the_wait_ends_when_the_hub_pc_approves() {
    let scene = scene().await;
    let join = scene.revealed().await;
    let state = format!("GET {JOIN_REQUESTS}/{}", join.id());

    let (result, ()) = tokio::join!(bounded(join.approved()), async {
        // The owner takes a moment: the phone asks more than once.
        bounded(scene.hub.received(&state, 3)).await;
        scene.hub.set_join_request_state(join.id(), JoinRequestState::Approved);
    });

    result.expect("approved");
    assert!(scene.calls(&join, "GET", "") >= 3);
}

#[tokio::test]
async fn the_wait_ends_when_the_hub_pc_rejects() {
    let scene = scene().await;
    let join = scene.revealed().await;
    let state = format!("GET {JOIN_REQUESTS}/{}", join.id());

    let (result, ()) = tokio::join!(bounded(join.approved()), async {
        bounded(scene.hub.received(&state, 2)).await;
        scene.hub.set_join_request_state(join.id(), JoinRequestState::Rejected);
    });

    assert_eq!(
        result.expect_err("rejected"),
        JoinError::Request(JoinRequestState::Rejected)
    );
}

#[tokio::test]
async fn the_wait_ends_when_the_request_is_too_old_to_be_approved() {
    let scene = scene().await;
    let mut join = scene
        .request_with(JoinOptions {
            approval_limit: Duration::from_millis(300),
            ..quick()
        })
        .await;
    bounded(join.reveal()).await.expect("the nonces are exchanged");

    // Nobody approves, and the hub's sweep has not marked the request yet.
    let error = bounded(join.approved()).await.expect_err("too old");

    assert_eq!(error, JoinError::Request(JoinRequestState::Expired));
    assert_eq!(scene.hub.join_request(join.id()).state, JoinRequestState::Pending);
}

#[tokio::test]
async fn the_wait_goes_on_while_the_hub_cannot_be_reached() {
    let scene = scene_with(DeviceOptions {
        reconnect_base: Duration::from_millis(20),
        reconnect_max: Duration::from_millis(20),
        ..DeviceOptions::default()
    })
    .await;
    let join = scene.revealed().await;
    let state = format!("GET {JOIN_REQUESTS}/{}", join.id());

    let (result, ()) = tokio::join!(bounded(join.approved()), async {
        bounded(scene.hub.received(&state, 1)).await;
        // The hub restarts, and for a moment it is over its limits.
        scene.hub.close_next_device_connections(2);
        scene.hub.drop_device_connections();
        let asked = scene.hub.requests_to(&state).len();
        bounded(scene.hub.received(&state, asked + 1)).await;
        scene.hub.set_join_request_state(join.id(), JoinRequestState::Approved);
    });

    result.expect("approved once the hub is back");
    assert!(scene.hub.device_connections() >= 4, "the phone dialled again");
}

#[tokio::test]
async fn a_phone_that_is_revoked_stops_waiting() {
    let scene = scene().await;
    let join = scene.revealed().await;
    let state = format!("GET {JOIN_REQUESTS}/{}", join.id());

    let (result, ()) = tokio::join!(bounded(join.approved()), async {
        bounded(scene.hub.received(&state, 1)).await;
        scene.hub.revoke_device(scene.phone.node_id());
    });

    assert_eq!(result.expect_err("revoked"), JoinError::Hub(DeviceError::NotPaired));
    assert_eq!(scene.client.status(), Status::NotPaired);
}

#[tokio::test]
async fn a_request_that_was_never_revealed_is_not_waited_for() {
    let scene = scene().await;
    let join = scene.request().await;

    let error = bounded(join.approved()).await.expect_err("not revealed");

    assert_eq!(error, JoinError::Request(JoinRequestState::AwaitingReveal));
}

#[tokio::test]
async fn a_token_that_names_another_hub_is_refused_by_the_new_pc() {
    let scene = scene().await;
    let join_token = JoinToken::generate(
        scene.phone.node_id().to_string(),
        vec![test_relay()],
        INVITE_TTL,
        OffsetDateTime::now_utc(),
    )
    .expect("a valid test token");
    scene.hub.hand_out_join_token(join_token);
    let mut join = scene.approved().await;

    let error = bounded(join.deliver()).await.expect_err("refused");

    assert_eq!(error, JoinError::Refused(InviteErrorCode::HubMismatch));
    assert_eq!(scene.listener.handed(), None);
    // The phone keeps no token that the new PC will not take: a further call asks the hub, which hands one out once.
    let error = bounded(join.deliver()).await.expect_err("no second token");
    assert_eq!(error, closed());
    assert_eq!(scene.calls(&join, "POST", "/token"), 2);
}

#[tokio::test]
async fn a_step_that_worked_is_not_repeated() {
    let scene = scene().await;
    let mut join = scene.approved().await;
    bounded(join.deliver()).await.expect("the new PC takes the join token");

    bounded(join.reveal()).await.expect("already revealed");
    bounded(join.deliver()).await.expect("already delivered");

    assert_eq!(scene.calls(&join, "POST", "/reveal"), 1);
    assert_eq!(scene.calls(&join, "POST", "/token"), 1);
    assert_eq!(
        scene.listener.connections(),
        2,
        "one for the nonces and one for the token"
    );
}

#[tokio::test]
async fn a_delivery_that_failed_is_repeated_with_the_same_token() {
    let scene = scene().await;
    let mut join = scene
        .request_with(JoinOptions {
            retry_limit: Duration::ZERO,
            ..quick()
        })
        .await;
    bounded(join.reveal()).await.expect("the nonces are exchanged");
    scene.hub.set_join_request_state(join.id(), JoinRequestState::Approved);
    // The new PC is out of reach for a moment, after the hub has handed the token over.
    scene.listener.script([ListenerStep::CloseNoDetail]);

    let error = bounded(join.deliver()).await.expect_err("out of reach");
    assert!(matches!(error, JoinError::Unreachable(_)), "{error:?}");

    bounded(join.deliver()).await.expect("the new PC takes the join token");

    // The hub hands a token over once only: the phone kept it.
    assert_eq!(scene.calls(&join, "POST", "/token"), 1);
    let minted = scene
        .hub
        .join_request(join.id())
        .join_token
        .expect("the hub minted a token");
    assert_eq!(scene.listener.handed().map(|handed| handed.join_token), Some(minted));
}

#[tokio::test]
async fn a_token_asked_before_the_approval_is_the_hubs_refusal() {
    let scene = scene().await;
    let mut join = scene.revealed().await;

    let error = bounded(join.deliver()).await.expect_err("not approved");

    assert_eq!(error, closed());
    assert_eq!(scene.listener.handed(), None);
    assert_eq!(
        scene.listener.connections(),
        1,
        "the new PC is dialled again only with a token"
    );
}

#[tokio::test]
async fn withdrawing_gives_the_request_up_on_the_hub() {
    let scene = scene().await;
    let join = scene.revealed().await;

    bounded(join.withdraw()).await.expect("withdrawn");

    assert_eq!(scene.hub.join_request(join.id()).state, JoinRequestState::Rejected);
    assert_eq!(scene.calls(&join, "DELETE", ""), 1);
    let error = bounded(join.approved()).await.expect_err("withdrawn");
    assert_eq!(error, JoinError::Request(JoinRequestState::Rejected));
}

#[tokio::test]
async fn a_request_that_can_no_longer_be_withdrawn_is_the_hubs_refusal() {
    let scene = scene().await;
    let join = scene.approved().await;

    let error = bounded(join.withdraw()).await.expect_err("approved already");

    assert_eq!(error, closed());
}

#[tokio::test]
async fn a_join_token_too_large_for_the_frame_is_never_sent() {
    let scene = scene().await;
    // A valid join token, but with relay hints that make it longer than a whole frame of `p2pc/invite/1`.
    let relays = (0..8)
        .map(|n| Url::parse(&format!("https://relay-{n}.example.invalid/{}", "a".repeat(440))).expect("a valid URL"))
        .collect();
    let join_token = JoinToken::generate(
        scene.hub.node_id().to_string(),
        relays,
        INVITE_TTL,
        OffsetDateTime::now_utc(),
    )
    .expect("a valid test token");
    scene.hub.hand_out_join_token(join_token);
    let mut join = scene.approved().await;

    let error = bounded(join.deliver()).await.expect_err("too large");

    assert!(
        matches!(
            error,
            JoinError::InvalidInput {
                field: "join_token",
                ..
            }
        ),
        "{error:?}"
    );
    assert_eq!(
        scene.listener.connections(),
        1,
        "the new PC is not dialled with a message it must refuse"
    );
}

#[tokio::test]
async fn a_hub_name_that_breaks_the_limits_is_never_sent() {
    let scene = scene().await;
    // A name with a control character: the listener's rules refuse it (§6.2).
    scene.hub.set_hub_name(Some("Test\u{7}cloud"));
    let mut join = scene.approved().await;

    let error = bounded(join.deliver()).await.expect_err("refused");

    assert!(
        matches!(error, JoinError::InvalidInput { field: "hub_name", .. }),
        "{error:?}"
    );
    assert_eq!(scene.listener.connections(), 1);
}

#[tokio::test]
async fn a_hub_that_was_never_named_sends_an_empty_name() {
    let scene = scene().await;
    scene.hub.set_hub_name(None);
    let mut join = scene.approved().await;

    bounded(join.deliver()).await.expect("the new PC takes the join token");

    assert_eq!(
        scene.listener.handed().map(|handed| handed.hub_name),
        Some(String::new())
    );
}

#[tokio::test]
async fn the_messages_to_the_new_pc_are_the_ones_of_the_protocol() {
    let scene = scene().await;
    let invite = scene.listener.invite();
    let mut join = scene.approved().await;

    bounded(join.deliver()).await.expect("the new PC takes the join token");

    let record = scene.hub.join_request(join.id());
    let seen: Vec<Option<InviteRequest>> = scene
        .listener
        .seen()
        .into_iter()
        .map(|seen| {
            assert_eq!(seen.node_id, scene.phone.node_id());
            seen.request
        })
        .collect();
    assert_eq!(
        seen,
        vec![
            Some(InviteRequest::InviteOpen {
                code: invite.code.clone(),
                hub_node_id: scene.hub.node_id(),
                hub_nonce: record.hub_nonce,
            }),
            Some(InviteRequest::Invite {
                code: invite.code,
                join_token: record.join_token.expect("the hub minted a token"),
                hub_name: "Test cloud".to_string(),
            }),
        ]
    );
}
