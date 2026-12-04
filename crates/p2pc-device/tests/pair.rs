// SPDX-License-Identifier: Apache-2.0

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code: a panic is a test failure"
)]

//! The pairing client against a fake hub (H2 §5.3): the device side of `p2pc/pair/1`.

mod common;

use std::time::Duration;

use common::{FakeHub, PairStep, bounded, device_endpoint};
use p2pc_device::DeviceKey;
use p2pc_device::pair::{PairError, PairOptions, PairParams, pair_once};
use p2pc_proto::api::Scope;
use p2pc_proto::ids::AccountId;
use p2pc_proto::pair::{EndpointKey, PairErrorCode, PairRequest, PairResponse};

/// Short limits, so that a test of a silent or absent hub takes a fraction of a second.
fn quick() -> PairOptions {
    PairOptions {
        connect_timeout: Duration::from_millis(500),
        exchange_deadline: Duration::from_millis(300),
    }
}

/// The hub's answer to a valid `Pair`.
fn paired_answer(device_id: &str) -> PairResponse {
    PairResponse::Paired {
        device_id: device_id.to_string(),
        hub_name: "Test cloud".to_string(),
        account_id: AccountId::generate(),
        scopes: vec![Scope::NodesInvite],
        server_version: "0.2.0".to_string(),
        api_version: 2,
    }
}

#[tokio::test]
async fn pairs_with_a_valid_ticket() {
    let hub = FakeHub::start().await;
    hub.script_pair([PairStep::Answer(paired_answer("dev_01TEST"))]);
    let key = DeviceKey::generate();
    let endpoint = device_endpoint(&key).await;
    let ticket = hub.ticket();
    let params = PairParams::new(ticket.clone(), "Test phone", "iOS Safari").with_direct_addrs(hub.direct_addrs());

    let paired = bounded(pair_once(&endpoint, &params, &PairOptions::default()))
        .await
        .expect("the device pairs");

    assert_eq!(paired.device_id, "dev_01TEST");
    assert_eq!(paired.hub_name, "Test cloud");
    assert_eq!(paired.scopes, vec![Scope::NodesInvite]);
    assert_eq!(paired.server_version, "0.2.0");
    assert_eq!(paired.api_version, 2);
    // What the device stores (§5.3 step 4): the hub NodeId and the relays of the ticket.
    assert_eq!(paired.hub.node_id, hub.node_id());
    assert_eq!(paired.hub.relays, ticket.relays);

    let seen = hub.pair_requests();
    assert_eq!(seen.len(), 1, "one Pair on one connection");
    assert_eq!(seen[0].node_id, key.node_id(), "the hub sees the device's own NodeId");
    assert_eq!(
        seen[0].request,
        Some(PairRequest::Pair {
            ticket,
            label: "Test phone".to_string(),
            platform: "iOS Safari".to_string(),
        })
    );
}

#[tokio::test]
async fn the_hubs_refusal_is_reported_with_its_code() {
    let hub = FakeHub::start().await;
    hub.script_pair([PairStep::Answer(PairResponse::PairError {
        code: PairErrorCode::InvalidTicket,
    })]);
    let endpoint = device_endpoint(&DeviceKey::generate()).await;
    let params = PairParams::new(hub.ticket(), "Test phone", "iOS Safari").with_direct_addrs(hub.direct_addrs());

    let error = bounded(pair_once(&endpoint, &params, &PairOptions::default()))
        .await
        .expect_err("the hub refused");

    assert_eq!(error, PairError::Refused(PairErrorCode::InvalidTicket));
}

#[tokio::test]
async fn a_label_or_platform_over_the_limits_is_refused_before_dialling() {
    let hub = FakeHub::start().await;
    hub.script_pair([PairStep::Answer(paired_answer("dev_01TEST"))]);
    let endpoint = device_endpoint(&DeviceKey::generate()).await;
    let long_label = "x".repeat(129);
    let cases = [
        ("line\nbreak", "iOS Safari", "label"),
        (long_label.as_str(), "iOS Safari", "label"),
        ("Test phone", "right\u{202e}to-left override", "platform"),
    ];

    for (label, platform, field) in cases {
        let params = PairParams::new(hub.ticket(), label, platform).with_direct_addrs(hub.direct_addrs());
        let error = bounded(pair_once(&endpoint, &params, &PairOptions::default()))
            .await
            .expect_err("the input is refused");
        assert!(
            matches!(error, PairError::InvalidInput { field: f, .. } if f == field),
            "{error:?} names {field}"
        );
    }
    assert_eq!(hub.pair_connections(), 0, "nothing was sent to the hub");
}

#[tokio::test]
async fn a_ticket_whose_hub_is_not_a_key_is_refused_before_dialling() {
    let hub = FakeHub::start().await;
    let endpoint = device_endpoint(&DeviceKey::generate()).await;
    // 32 bytes that are not the encoding of a curve point: about half of all byte strings are not.
    let not_a_point = (0u8..=255)
        .map(|byte| [byte; 32])
        .find(|bytes| iroh::PublicKey::from_bytes(bytes).is_err())
        .expect("some repeated byte is not a curve point");
    let mut ticket = hub.ticket();
    ticket.hub = EndpointKey::from_bytes(not_a_point);
    let params = PairParams::new(ticket, "Test phone", "iOS Safari").with_direct_addrs(hub.direct_addrs());

    let error = bounded(pair_once(&endpoint, &params, &PairOptions::default()))
        .await
        .expect_err("the ticket is refused");

    assert!(
        matches!(error, PairError::InvalidInput { field: "ticket", .. }),
        "{error:?}"
    );
    assert_eq!(hub.pair_connections(), 0);
}

#[tokio::test]
async fn a_hub_that_never_answers_ends_at_the_exchange_deadline() {
    let hub = FakeHub::start().await;
    hub.script_pair([PairStep::Silent]);
    let endpoint = device_endpoint(&DeviceKey::generate()).await;
    let params = PairParams::new(hub.ticket(), "Test phone", "iOS Safari").with_direct_addrs(hub.direct_addrs());

    let error = bounded(pair_once(&endpoint, &params, &quick()))
        .await
        .expect_err("no answer");

    assert_eq!(error, PairError::Timeout);
    assert_eq!(hub.pair_connections(), 1);
}

#[tokio::test]
async fn a_hub_that_is_gone_ends_at_the_connect_timeout() {
    let hub = FakeHub::start().await;
    let (ticket, addrs) = (hub.ticket(), hub.direct_addrs());
    bounded(hub.shutdown()).await;
    let endpoint = device_endpoint(&DeviceKey::generate()).await;
    let params = PairParams::new(ticket, "Test phone", "iOS Safari").with_direct_addrs(addrs);

    let error = bounded(pair_once(&endpoint, &params, &quick()))
        .await
        .expect_err("nobody answers");

    assert!(matches!(error, PairError::Unreachable(_)), "{error:?}");
}

#[tokio::test]
async fn an_answer_over_the_frame_limit_is_a_protocol_error() {
    let hub = FakeHub::start().await;
    // A frame that announces 4 KiB + 1: one byte over the limit of `p2pc/pair/1`.
    let mut oversized = 4097u32.to_be_bytes().to_vec();
    oversized.extend(std::iter::repeat_n(b' ', 4097));
    hub.script_pair([PairStep::Raw(oversized)]);
    let endpoint = device_endpoint(&DeviceKey::generate()).await;
    let params = PairParams::new(hub.ticket(), "Test phone", "iOS Safari").with_direct_addrs(hub.direct_addrs());

    let error = bounded(pair_once(&endpoint, &params, &PairOptions::default()))
        .await
        .expect_err("the answer is refused");

    assert!(matches!(error, PairError::Protocol(_)), "{error:?}");
}

#[tokio::test]
async fn an_answer_that_breaks_the_field_limits_is_a_protocol_error() {
    let hub = FakeHub::start().await;
    hub.script_pair([PairStep::Answer(paired_answer("not a valid device id"))]);
    let endpoint = device_endpoint(&DeviceKey::generate()).await;
    let params = PairParams::new(hub.ticket(), "Test phone", "iOS Safari").with_direct_addrs(hub.direct_addrs());

    let error = bounded(pair_once(&endpoint, &params, &PairOptions::default()))
        .await
        .expect_err("the answer is refused");

    assert!(matches!(error, PairError::Protocol(_)), "{error:?}");
}
