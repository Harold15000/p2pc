// SPDX-License-Identifier: Apache-2.0

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code: a panic is a test failure"
)]

//! The device connection against a fake hub (H2 §6.3): `p2pc/device/1`, one HTTP/1.1 exchange per stream.

mod common;

use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use common::{ChannelBody, FakeHub, Recorded, Reply, bounded, device_endpoint, paired_client, test_relay};
use http_body_util::{Empty, Full};
use hyper::body::{Body, Frame};
use iroh::endpoint::ConnectionError;
use p2pc_device::DeviceKey;
use p2pc_device::device::{DeviceClient, DeviceError, DeviceOptions, Status};
use p2pc_proto::api::ServerInfo;
use p2pc_proto::auth::ServerAddress;
use p2pc_proto::pair::EndpointKey;
use tokio::sync::{mpsc, oneshot};
use url::Url;

/// A `GET` of `path`.
fn get(path: &str) -> hyper::Request<Empty<Bytes>> {
    hyper::Request::get(path).body(Empty::new()).expect("a valid request")
}

/// The fake hub's answer to `GET /v1/jobs`: an empty list.
fn no_jobs(request: &Recorded) -> Option<Reply> {
    (request.route() == "GET /v1/jobs").then(|| Reply::json(200, &serde_json::json!({"items": []})))
}

#[tokio::test]
async fn connecting_passes_the_device_check_and_reads_the_server_info() {
    let hub = FakeHub::start().await;
    let (key, client) = paired_client(&hub, DeviceOptions::default()).await;
    assert_eq!(client.status(), Status::Disconnected);

    let info = bounded(client.connect()).await.expect("the device connects");

    assert_eq!(info.node_id, hub.node_id().to_string());
    assert_eq!(info.api_version, 2);
    assert_eq!(info.hub_name.as_deref(), Some("Test cloud"));
    assert_eq!(client.status(), Status::Connected);
    let seen = hub.requests();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].route(), "GET /v1/server");
    assert_eq!(seen[0].node_id, key.node_id(), "the hub sees the device's own NodeId");
    assert_eq!(seen[0].header("authorization"), None);
    assert_eq!(hub.device_connections(), 1);
}

#[tokio::test]
async fn a_request_gets_the_hubs_answer_on_a_stream_of_its_own() {
    let hub = FakeHub::start().await;
    hub.on_request(|request| {
        (request.route() == "GET /v1/jobs").then(|| Reply::json(200, &serde_json::json!({"items": []})))
    });
    let (_key, client) = paired_client(&hub, DeviceOptions::default()).await;

    let response = bounded(client.request(get("/v1/jobs?limit=5")))
        .await
        .expect("an answer");

    assert_eq!(response.status(), 200);
    assert_eq!(
        response.headers().get("content-type").map(|v| v.as_bytes()),
        Some(&b"application/json"[..])
    );
    let body = bounded(response.bytes(1024)).await.expect("the body");
    assert_eq!(&body[..], br#"{"items":[]}"#);
    let seen = hub.requests_to("GET /v1/jobs");
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].query.as_deref(), Some("limit=5"));
    // One exchange per stream, and a host name that is nobody's.
    assert_eq!(seen[0].header("connection"), Some("close"));
    assert_eq!(seen[0].header("host"), Some("p2pc-device.invalid"));
    // The first request dialled, and the new connection asked for the server info first (§10.2).
    assert_eq!(hub.device_connections(), 1);
    assert_eq!(hub.requests_to("GET /v1/server").len(), 1);
}

#[tokio::test]
async fn a_node_id_that_is_not_a_live_device_is_told_not_paired() {
    let hub = FakeHub::start().await;
    let never_paired = DeviceKey::generate();
    let client = DeviceClient::new(
        device_endpoint(&never_paired).await,
        hub.hub_addr(),
        DeviceOptions::default(),
    );

    let error = bounded(client.connect()).await.expect_err("the hub refuses");

    assert_eq!(error, DeviceError::NotPaired);
    assert_eq!(client.status(), Status::NotPaired);
    // It is final: nothing dials again until the device pairs again.
    let error = bounded(client.request(get("/v1/jobs")))
        .await
        .expect_err("still refused");
    assert_eq!(error, DeviceError::NotPaired);
    assert_eq!(hub.device_connections(), 1);
    assert!(hub.requests().is_empty(), "no request reached the API");
}

#[tokio::test]
async fn a_revocation_closes_the_connection_and_is_final() {
    let hub = FakeHub::start().await;
    let (key, client) = paired_client(&hub, DeviceOptions::default()).await;
    bounded(client.connect()).await.expect("the device connects");

    hub.revoke_device(key.node_id());

    // The device learns it without asking: the hub closes its connection (§5.5).
    assert_eq!(
        bounded(client.status_changed(Status::Connected)).await,
        Status::NotPaired
    );
    let error = bounded(client.request(get("/v1/jobs"))).await.expect_err("refused");
    assert_eq!(error, DeviceError::NotPaired);
    assert_eq!(
        hub.device_connections(),
        1,
        "a device that is not paired does not dial again"
    );
}

#[tokio::test]
async fn a_revocation_ends_a_response_that_is_still_streaming() {
    let hub = FakeHub::start().await;
    let (lines, body) = mpsc::channel(4);
    let body = Mutex::new(Some(body));
    hub.on_request(move |request| {
        (request.route() == "GET /v1/jobs/job_1/logs").then(|| Reply::Stream {
            status: 200,
            chunks: body.lock().expect("lock").take().expect("one follow"),
        })
    });
    let (key, client) = paired_client(&hub, DeviceOptions::default()).await;
    let response = bounded(client.request(get("/v1/jobs/job_1/logs?follow=true")))
        .await
        .expect("the follow opens");
    let mut body = response.into_body();
    lines
        .send(Bytes::from_static(b"line 1\n"))
        .await
        .expect("the hub is serving");
    let line = bounded(body.chunk()).await.expect("a line");
    assert_eq!(line.as_deref(), Some(&b"line 1\n"[..]));

    hub.revoke_device(key.node_id());

    let error = bounded(body.chunk()).await.expect_err("the stream ends");
    assert_eq!(error, DeviceError::NotPaired);
}

#[tokio::test]
async fn a_lost_connection_is_dialled_again_by_the_next_request() {
    let hub = FakeHub::start().await;
    hub.on_request(no_jobs);
    let (_key, client) = paired_client(&hub, DeviceOptions::default()).await;
    bounded(client.connect()).await.expect("the device connects");

    hub.drop_device_connections();
    assert_eq!(
        bounded(client.status_changed(Status::Connected)).await,
        Status::Disconnected
    );

    let response = bounded(client.request(get("/v1/jobs")))
        .await
        .expect("an answer on a new connection");
    assert_eq!(response.status(), 200);
    assert_eq!(client.status(), Status::Connected);
    assert_eq!(hub.device_connections(), 2);
    assert_eq!(
        hub.requests_to("GET /v1/server").len(),
        2,
        "every connection asks for the server info"
    );
}

/// Options for a hub that is off: a short dial, and this wait between two attempts.
fn hub_off(reconnect: Duration) -> DeviceOptions {
    DeviceOptions {
        connect_timeout: Duration::from_millis(300),
        reconnect_base: reconnect,
        reconnect_max: reconnect,
        ..DeviceOptions::default()
    }
}

#[tokio::test]
async fn between_two_attempts_a_request_fails_at_once_with_the_last_error() {
    let hub = FakeHub::start().await;
    let addr = hub.hub_addr();
    bounded(hub.shutdown()).await;
    let endpoint = device_endpoint(&DeviceKey::generate()).await;
    let client = DeviceClient::new(endpoint, addr, hub_off(Duration::from_secs(3600)));

    let first = bounded(client.connect()).await.expect_err("nobody answers");
    assert!(
        matches!(first, DeviceError::Unreachable(_) | DeviceError::Timeout(_)),
        "{first:?}"
    );
    assert_eq!(client.dial_attempts(), 1);

    let second = bounded(client.request(get("/v1/jobs"))).await.expect_err("still off");
    assert_eq!(second, first);
    assert_eq!(client.dial_attempts(), 1, "no attempt inside the backoff window");
    assert_eq!(client.status(), Status::Disconnected);
}

#[tokio::test]
async fn after_the_wait_a_request_dials_again() {
    let hub = FakeHub::start().await;
    let addr = hub.hub_addr();
    bounded(hub.shutdown()).await;
    let endpoint = device_endpoint(&DeviceKey::generate()).await;
    let client = DeviceClient::new(endpoint, addr, hub_off(Duration::ZERO));

    bounded(client.connect()).await.expect_err("nobody answers");
    bounded(client.connect()).await.expect_err("still off");

    assert_eq!(client.dial_attempts(), 2);
}

#[tokio::test]
async fn a_hub_over_its_limits_is_tried_again_and_then_connects() {
    let hub = FakeHub::start().await;
    // The hub closes two connections with no detail, as it does over its limits (§6.3), and then has a slot.
    hub.close_next_device_connections(2);
    let options = DeviceOptions {
        reconnect_base: Duration::ZERO,
        reconnect_max: Duration::ZERO,
        ..DeviceOptions::default()
    };
    let (_key, client) = paired_client(&hub, options).await;

    for _ in 0..2 {
        let error = bounded(client.connect()).await.expect_err("no slot yet");
        assert!(matches!(error, DeviceError::Unreachable(_)), "{error:?}");
        assert_eq!(client.status(), Status::Disconnected, "no detail is not `not_paired`");
    }
    bounded(client.connect()).await.expect("a slot");

    assert_eq!(client.status(), Status::Connected);
    assert_eq!(hub.device_connections(), 3);
}

#[tokio::test]
async fn a_stream_the_hub_refuses_is_reported_as_busy_and_the_connection_stays() {
    let hub = FakeHub::start().await;
    hub.on_request(no_jobs);
    let (_key, client) = paired_client(&hub, DeviceOptions::default()).await;
    bounded(client.connect()).await.expect("the device connects");
    hub.refuse_streams(1);

    let error = bounded(client.request(get("/v1/jobs"))).await.expect_err("refused");
    assert_eq!(error, DeviceError::Busy);

    let response = bounded(client.request(get("/v1/jobs")))
        .await
        .expect("the next stream is accepted");
    assert_eq!(response.status(), 200);
    assert_eq!(client.status(), Status::Connected);
    assert_eq!(hub.device_connections(), 1, "the connection stayed");
}

#[tokio::test]
async fn a_request_with_an_authorization_header_is_never_sent() {
    let hub = FakeHub::start().await;
    let (_key, client) = paired_client(&hub, DeviceOptions::default()).await;
    let request = hyper::Request::get("/v1/jobs")
        .header("authorization", "Bearer p2pc_test_not_a_real_key") // gitleaks:allow
        .body(Empty::<Bytes>::new())
        .expect("a valid request");

    let error = bounded(client.request(request)).await.expect_err("refused");

    assert!(matches!(error, DeviceError::InvalidRequest(_)), "{error:?}");
    assert_eq!(hub.device_connections(), 0, "nothing was dialled");
}

#[tokio::test]
async fn a_request_whose_uri_is_not_a_path_is_never_sent() {
    let hub = FakeHub::start().await;
    let (_key, client) = paired_client(&hub, DeviceOptions::default()).await;

    for uri in ["https://hub.example.invalid/v1/jobs", "hub.example.invalid:443", "*"] {
        let error = bounded(client.request(get(uri))).await.expect_err("refused");
        assert!(matches!(error, DeviceError::InvalidRequest(_)), "{uri}: {error:?}");
    }
    assert_eq!(hub.device_connections(), 0, "nothing was dialled");
}

#[tokio::test]
async fn every_connection_refreshes_the_relay_list_from_the_hub() {
    let hub = FakeHub::start().await;
    let moved = vec![
        Url::parse("https://relay-b.example.invalid/").expect("a URL"),
        Url::parse("https://relay-c.example.invalid/").expect("a URL"),
    ];
    hub.set_relays(moved.clone());
    let (_key, client) = paired_client(&hub, DeviceOptions::default()).await;
    assert_eq!(client.hub().relays, vec![test_relay()], "the list of the ticket");

    bounded(client.connect()).await.expect("the device connects");

    let refreshed = client.hub();
    assert_eq!(
        refreshed.relays, moved,
        "the list to store and to dial next time (§10.2)"
    );
    assert_eq!(refreshed.node_id, hub.node_id());
    assert_eq!(
        refreshed.direct_addrs,
        hub.direct_addrs(),
        "the direct addresses are the app's own"
    );
}

#[tokio::test]
async fn an_empty_relay_list_from_the_hub_keeps_the_stored_one() {
    let hub = FakeHub::start().await;
    hub.set_relays(Vec::new());
    let (_key, client) = paired_client(&hub, DeviceOptions::default()).await;

    bounded(client.connect()).await.expect("the device connects");

    assert_eq!(client.hub().relays, vec![test_relay()]);
}

#[tokio::test]
async fn a_server_info_that_names_another_hub_fails_the_connection() {
    let hub = FakeHub::start().await;
    let other = DeviceKey::generate().node_id();
    hub.on_request(move |request| {
        (request.route() == "GET /v1/server").then(|| {
            let elsewhere = vec![Url::parse("https://elsewhere.example.invalid/").expect("a URL")];
            Reply::json(
                200,
                &ServerInfo::new(ServerAddress::new(other.to_string(), elsewhere), "0.2.0"),
            )
        })
    });
    let (_key, client) = paired_client(&hub, DeviceOptions::default()).await;

    let error = bounded(client.connect()).await.expect_err("refused");

    assert!(matches!(error, DeviceError::Protocol(_)), "{error:?}");
    assert_eq!(client.status(), Status::Disconnected);
    assert_eq!(
        client.hub().relays,
        vec![test_relay()],
        "nothing was taken from that answer"
    );
}

#[tokio::test]
async fn a_hub_that_cannot_answer_the_server_info_fails_the_connection() {
    let hub = FakeHub::start().await;
    hub.on_request(|request| (request.route() == "GET /v1/server").then(|| Reply::problem(503, "unavailable")));
    let (_key, client) = paired_client(&hub, DeviceOptions::default()).await;

    let error = bounded(client.connect()).await.expect_err("refused");

    assert_eq!(
        error,
        DeviceError::Api {
            status: 503,
            code: "unavailable".to_string(),
            detail: None,
        }
    );
    assert_eq!(client.status(), Status::Disconnected);
}

#[tokio::test]
async fn a_server_info_that_comes_a_byte_at_a_time_fails_the_connection_in_time() {
    let hub = FakeHub::start().await;
    // The body never ends, and no wait for its next piece is long: no limit of a single wait ends this answer.
    hub.on_request(|request| {
        (request.route() == "GET /v1/server").then(|| {
            let (pieces, chunks) = mpsc::channel(1);
            tokio::spawn(async move {
                // The pace is the scenario itself, not a way to wait for something.
                while pieces.send(Bytes::from_static(b" ")).await.is_ok() {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            });
            Reply::Stream { status: 200, chunks }
        })
    });
    let options = DeviceOptions {
        response_timeout: Duration::from_millis(400),
        ..DeviceOptions::default()
    };
    let (_key, client) = paired_client(&hub, options).await;

    let error = bounded(client.connect()).await.expect_err("the answer never ends");

    assert!(matches!(error, DeviceError::Timeout(_)), "{error:?}");
    assert_eq!(client.status(), Status::Disconnected);
}

#[tokio::test]
async fn an_answer_that_is_not_the_expected_json_is_reported_without_its_content() {
    let hub = FakeHub::start().await;
    hub.on_request(|request| {
        (request.route() == "GET /v1/server").then(|| {
            // A value of the wrong type: a JSON parser's own message would quote it.
            Reply::json(
                200,
                &serde_json::json!({"node_id": "x", "relays": [], "address": "x", "version": "x",
                    "api_version": "do-not-quote-this-value"}),
            )
        })
    });
    let (_key, client) = paired_client(&hub, DeviceOptions::default()).await;

    let error = bounded(client.connect()).await.expect_err("not a server info");

    assert!(matches!(error, DeviceError::Protocol(_)), "{error:?}");
    assert!(!format!("{error} {error:?}").contains("do-not-quote"), "{error}");
}

/// Makes the hub answer `GET /v1/follow` with a body that stays open, and gives the senders of those bodies.
fn open_follows(hub: &FakeHub) -> Arc<Mutex<Vec<mpsc::Sender<Bytes>>>> {
    let follows = Arc::new(Mutex::new(Vec::new()));
    let senders = Arc::clone(&follows);
    hub.on_request(move |request| {
        (request.route() == "GET /v1/follow").then(|| {
            let (lines, chunks) = mpsc::channel(4);
            senders.lock().expect("lock").push(lines);
            Reply::Stream { status: 200, chunks }
        })
    });
    follows
}

#[tokio::test]
async fn a_hub_that_never_answers_a_request_ends_at_the_response_timeout() {
    let hub = FakeHub::start().await;
    hub.on_request(|request| (request.route() == "GET /v1/jobs").then(|| Reply::Hang));
    let options = DeviceOptions {
        response_timeout: Duration::from_millis(500),
        ..DeviceOptions::default()
    };
    let (_key, client) = paired_client(&hub, options).await;
    bounded(client.connect()).await.expect("the device connects");

    let error = bounded(client.request(get("/v1/jobs"))).await.expect_err("no answer");

    assert!(matches!(error, DeviceError::Timeout(_)), "{error:?}");
    assert_eq!(client.status(), Status::Connected, "only that request failed");
}

#[tokio::test]
async fn a_response_body_that_stalls_ends_at_the_idle_timeout() {
    let hub = FakeHub::start().await;
    let follows = open_follows(&hub);
    let options = DeviceOptions {
        body_idle_timeout: Duration::from_millis(500),
        ..DeviceOptions::default()
    };
    let (_key, client) = paired_client(&hub, options).await;
    let response = bounded(client.request(get("/v1/follow")))
        .await
        .expect("the follow opens");
    let mut body = response.into_body();
    let lines = follows.lock().expect("lock")[0].clone();
    lines
        .send(Bytes::from_static(b"line 1\n"))
        .await
        .expect("the hub is serving");
    let line = bounded(body.chunk()).await.expect("a line");
    assert_eq!(line.as_deref(), Some(&b"line 1\n"[..]));

    // Then nothing more, though the stream stays open.
    let error = bounded(body.chunk()).await.expect_err("stalled");
    assert!(matches!(error, DeviceError::Timeout(_)), "{error:?}");
}

#[tokio::test]
async fn a_body_over_the_callers_limit_is_refused() {
    let hub = FakeHub::start().await;
    hub.on_request(|request| (request.route() == "GET /v1/jobs").then(|| Reply::bytes(200, vec![b'x'; 4097])));
    let (_key, client) = paired_client(&hub, DeviceOptions::default()).await;

    let response = bounded(client.request(get("/v1/jobs"))).await.expect("an answer");
    let error = bounded(response.bytes(4096))
        .await
        .expect_err("one byte over the limit");
    assert_eq!(error, DeviceError::TooLarge { limit: 4096 });

    let response = bounded(client.request(get("/v1/jobs"))).await.expect("an answer");
    let body = bounded(response.bytes(4097)).await.expect("at the limit");
    assert_eq!(body.len(), 4097);
}

#[tokio::test]
async fn an_answer_whose_headers_are_over_the_limit_is_refused() {
    let hub = FakeHub::start().await;
    hub.on_request(|request| {
        (request.route() == "GET /v1/jobs").then(|| Reply::Full {
            status: 200,
            headers: vec![("x-padding".to_string(), "p".repeat(80 * 1024))],
            body: Vec::new(),
        })
    });
    let (_key, client) = paired_client(&hub, DeviceOptions::default()).await;

    let error = bounded(client.request(get("/v1/jobs")))
        .await
        .expect_err("too large a head");

    assert!(matches!(error, DeviceError::Protocol(_)), "{error:?}");
}

#[tokio::test]
async fn a_device_uses_at_most_its_share_of_streams_at_once() {
    let hub = FakeHub::start().await;
    let follows = open_follows(&hub);
    let options = DeviceOptions {
        max_streams: 2,
        stream_timeout: Duration::from_millis(300),
        ..DeviceOptions::default()
    };
    let (_key, client) = paired_client(&hub, options).await;
    let first = bounded(client.request(get("/v1/follow")))
        .await
        .expect("the first follow");
    let _second = bounded(client.request(get("/v1/follow")))
        .await
        .expect("the second follow");

    // Both streams are held, so a third request waits for one and then gives up.
    let error = bounded(client.request(get("/v1/follow")))
        .await
        .expect_err("no free stream");
    assert_eq!(error, DeviceError::Busy);
    assert_eq!(
        follows.lock().expect("lock").len(),
        2,
        "the third request was never sent"
    );

    // A response that is dropped gives its stream back.
    drop(first);
    let third = bounded(client.request(get("/v1/follow"))).await.expect("a free stream");
    assert_eq!(third.status(), 200);
}

/// The fake hub's answer to `PUT /v1/blobs`: how many bytes it got.
fn blob_stored(request: &Recorded) -> Option<Reply> {
    (request.route() == "PUT /v1/blobs").then(|| Reply::json(201, &serde_json::json!({"size": request.body.len()})))
}

#[tokio::test]
async fn a_request_body_reaches_the_hub_whole() {
    let hub = FakeHub::start().await;
    hub.on_request(blob_stored);
    let (_key, client) = paired_client(&hub, DeviceOptions::default()).await;
    // More than a stream's flow-control window: the upload needs the hub to keep reading.
    let blob: Vec<u8> = (0..3 * 1024 * 1024usize)
        .map(|i| u8::try_from(i % 251).expect("below 251"))
        .collect();
    let request = hyper::Request::put("/v1/blobs")
        .header("content-type", "application/octet-stream")
        .body(Full::new(Bytes::from(blob.clone())))
        .expect("a valid request");

    let response = bounded(client.request(request)).await.expect("an answer");

    assert_eq!(response.status(), 201);
    let seen = hub.requests_to("PUT /v1/blobs");
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].header("content-length"), Some("3145728"));
    assert!(seen[0].body == blob, "the bytes arrived unchanged");
}

#[tokio::test]
async fn an_upload_that_keeps_moving_may_take_longer_than_the_response_timeout() {
    let hub = FakeHub::start().await;
    hub.on_request(blob_stored);
    let options = DeviceOptions {
        response_timeout: Duration::from_millis(1500),
        ..DeviceOptions::default()
    };
    let (_key, client) = paired_client(&hub, options).await;
    bounded(client.connect()).await.expect("the device connects");
    // Real time on purpose, as the pace of the upload and not to wait for anything: eight pieces, 250 ms apart. That
    // is 2 s in all, and never 1.5 s without a byte.
    let (pieces, body) = mpsc::channel(1);
    let feeder = tokio::spawn(async move {
        for _ in 0..8 {
            tokio::time::sleep(Duration::from_millis(250)).await;
            if pieces.send(Bytes::from_static(b"piece")).await.is_err() {
                return;
            }
        }
    });
    let request = hyper::Request::put("/v1/blobs")
        .body(ChannelBody(body))
        .expect("a valid request");

    let response = bounded(client.request(request)).await.expect("the upload went through");

    assert_eq!(response.status(), 201);
    assert_eq!(hub.requests_to("PUT /v1/blobs")[0].body, b"piece".repeat(8));
    bounded(feeder).await.expect("the feeder ended");
}

#[tokio::test]
async fn once_the_headers_are_in_only_the_bodys_own_limit_applies() {
    let hub = FakeHub::start().await;
    let follows = open_follows(&hub);
    let options = DeviceOptions {
        response_timeout: Duration::from_millis(300),
        ..DeviceOptions::default()
    };
    let (_key, client) = paired_client(&hub, options).await;
    let response = bounded(client.request(get("/v1/follow")))
        .await
        .expect("the follow opens");
    let mut body = response.into_body();
    let lines = follows.lock().expect("lock")[0].clone();

    // Real time on purpose: the follow is silent for longer than the response timeout, as a job with no output is.
    tokio::time::sleep(Duration::from_millis(900)).await;
    lines
        .send(Bytes::from_static(b"line 1\n"))
        .await
        .expect("the hub is serving");

    let line = bounded(body.chunk()).await.expect("the stream is still good");
    assert_eq!(line.as_deref(), Some(&b"line 1\n"[..]));
}

#[tokio::test]
async fn an_upload_that_stops_moving_ends_at_the_response_timeout() {
    let hub = FakeHub::start().await;
    hub.on_request(blob_stored);
    let options = DeviceOptions {
        response_timeout: Duration::from_millis(500),
        ..DeviceOptions::default()
    };
    let (_key, client) = paired_client(&hub, options).await;
    bounded(client.connect()).await.expect("the device connects");
    // The body never gives a piece, and never ends.
    let (_pieces, body) = mpsc::channel(1);
    let request = hyper::Request::put("/v1/blobs")
        .body(ChannelBody(body))
        .expect("a valid request");

    let error = bounded(client.request(request)).await.expect_err("stalled");

    assert!(matches!(error, DeviceError::Timeout(_)), "{error:?}");
}

/// A request body that gives one piece and then fails, as a file that can no longer be read does.
#[derive(Debug, Default)]
struct FailingBody {
    gave_a_piece: bool,
}

impl Body for FailingBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, std::io::Error>>> {
        if self.gave_a_piece {
            return Poll::Ready(Some(Err(std::io::Error::other("the file can no longer be read"))));
        }
        self.gave_a_piece = true;
        Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"piece")))))
    }
}

#[tokio::test]
async fn a_request_body_that_fails_is_reported_as_the_callers_own_failure() {
    let hub = FakeHub::start().await;
    hub.on_request(blob_stored);
    let (_key, client) = paired_client(&hub, DeviceOptions::default()).await;
    let request = hyper::Request::put("/v1/blobs")
        .body(FailingBody::default())
        .expect("a valid request");

    let error = bounded(client.request(request)).await.expect_err("the upload broke");

    assert_eq!(error, DeviceError::RequestBody);
    assert_eq!(client.status(), Status::Connected, "the connection is not to blame");
    assert!(
        hub.requests_to("PUT /v1/blobs").is_empty(),
        "the hub never took the broken upload for a whole one"
    );
}

#[tokio::test]
async fn a_hub_whose_node_id_is_not_a_key_is_refused_before_dialling() {
    let hub = FakeHub::start().await;
    // 32 bytes that are not the encoding of a curve point: about half of all byte strings are not.
    let not_a_point = (0u8..=255)
        .map(|byte| [byte; 32])
        .find(|bytes| iroh::PublicKey::from_bytes(bytes).is_err())
        .expect("some repeated byte is not a curve point");
    let mut addr = hub.hub_addr();
    addr.node_id = EndpointKey::from_bytes(not_a_point);
    let endpoint = device_endpoint(&DeviceKey::generate()).await;
    let client = DeviceClient::new(endpoint, addr, DeviceOptions::default());

    let error = bounded(client.connect()).await.expect_err("refused");

    assert_eq!(error, DeviceError::InvalidHub);
    assert_eq!(client.dial_attempts(), 0, "nothing was dialled");
    assert_eq!(hub.device_connections(), 0);
}

#[tokio::test]
async fn closing_the_client_ends_its_connection_and_refuses_what_comes_after() {
    let hub = FakeHub::start().await;
    let (_key, client) = paired_client(&hub, DeviceOptions::default()).await;
    bounded(client.connect()).await.expect("the device connects");

    client.close();

    let ends = bounded(hub.device_connections_ended()).await;
    assert_eq!(ends.len(), 1);
    assert!(
        matches!(&ends[0], ConnectionError::ApplicationClosed(close) if close.error_code.into_inner() == 0),
        "{:?}",
        ends[0]
    );
    assert_eq!(client.status(), Status::Closed);
    let error = bounded(client.request(get("/v1/jobs"))).await.expect_err("closed");
    assert_eq!(error, DeviceError::Closed);
    assert_eq!(bounded(client.connect()).await, Err(DeviceError::Closed));
    assert_eq!(hub.device_connections(), 1, "a closed client does not dial");
}

#[tokio::test]
async fn an_attempt_to_connect_outlives_the_caller_that_started_it() {
    let hub = FakeHub::start().await;
    let (open, gate) = oneshot::channel();
    let gate = Mutex::new(Some(gate));
    hub.on_request(move |request| {
        (request.route() == "GET /v1/server")
            .then(|| gate.lock().expect("lock").take().map(Reply::Wait))
            .flatten()
    });
    let (_key, client) = paired_client(&hub, DeviceOptions::default()).await;

    // The caller gives up while the hub has not answered yet.
    let gave_up = tokio::time::timeout(Duration::from_millis(200), client.connect()).await;
    assert!(gave_up.is_err(), "the hub is holding its answer");
    open.send(()).expect("the hub is waiting");

    // The attempt went on, and its outcome is there for the next caller.
    assert_eq!(
        bounded(client.status_changed(Status::Disconnected)).await,
        Status::Connected
    );
    bounded(client.connect()).await.expect("connected");
    assert_eq!(client.dial_attempts(), 1);
    assert_eq!(hub.device_connections(), 1);
}
