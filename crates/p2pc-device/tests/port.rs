// SPDX-License-Identifier: Apache-2.0

//! `open_port` (H2 §7.4): a port of a service as a duplex stream over the device connection.
//!
//! Hermetic: the fake hub and the device are in-process endpoints on loopback, with relays disabled.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code: a panic is a test failure"
)]

mod common;

use std::sync::Mutex;
use std::time::Duration;

use bytes::Bytes;
use common::{FakeHub, Reply, bounded, paired_client};
use http_body_util::Empty;
use p2pc_device::device::{DeviceError, DeviceOptions, Status};
use p2pc_proto::api::Problem;
use p2pc_proto::device::{PORT_OPEN_WAIT, PORT_READY_WAIT};
use p2pc_proto::ids::JobId;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;

/// The route that opens port 8080 of `job`.
fn connect_route(job: &JobId) -> String {
    format!("POST /v1/jobs/{job}/ports/8080/connect")
}

/// Makes the fake hub serve port 8080 of `job` as an echo.
fn echo_port(hub: &FakeHub, job: &JobId) {
    let route = connect_route(job);
    hub.on_request(move |request| (request.route() == route).then_some(Reply::UpgradeEcho));
}

/// A `101` of the hub that names `protocols`, each in an `Upgrade` header of its own.
fn switch_to(protocols: &[&str]) -> Reply {
    let mut headers = vec![("connection".to_string(), "Upgrade".to_string())];
    headers.extend(
        protocols
            .iter()
            .map(|protocol| ("upgrade".to_string(), (*protocol).to_string())),
    );
    Reply::Full {
        status: 101,
        headers,
        body: Vec::new(),
    }
}

/// The reason of a failed read or write of a port, if the device connection gave one.
fn reason(error: &std::io::Error) -> Option<&DeviceError> {
    error.get_ref()?.downcast_ref::<DeviceError>()
}

#[tokio::test]
async fn a_port_opens_as_a_duplex_stream() {
    let hub = FakeHub::start().await;
    let job = JobId::generate();
    echo_port(&hub, &job);
    let (_key, client) = paired_client(&hub, DeviceOptions::default()).await;

    let mut port = bounded(client.open_port(&job, 8080, false))
        .await
        .expect("the port opens");

    bounded(port.write_all(b"hello")).await.expect("written");
    let mut answer = [0u8; 5];
    bounded(port.read_exact(&mut answer)).await.expect("echoed");
    assert_eq!(&answer, b"hello");
    // Closing the sending side reaches the service as the end of its input; what it still says is read to the end.
    bounded(port.write_all(b" and goodbye")).await.expect("written");
    bounded(port.shutdown()).await.expect("closed in order");
    let mut rest = Vec::new();
    bounded(port.read_to_end(&mut rest))
        .await
        .expect("the end of the stream");
    assert_eq!(rest, b" and goodbye");
}

#[tokio::test]
async fn the_request_for_a_port_is_the_upgrade_of_the_spec() {
    let hub = FakeHub::start().await;
    let job = JobId::generate();
    echo_port(&hub, &job);
    let (key, client) = paired_client(&hub, DeviceOptions::default()).await;

    let _port = bounded(client.open_port(&job, 8080, false))
        .await
        .expect("the port opens");

    let seen = hub.requests_to(&connect_route(&job));
    assert_eq!(seen.len(), 1);
    let request = &seen[0];
    assert_eq!(request.node_id, key.node_id());
    assert_eq!(request.header("connection"), Some("Upgrade"));
    assert_eq!(request.header("upgrade"), Some("p2pc-port/1"));
    assert_eq!(request.header("host"), Some("p2pc-device.invalid"));
    assert_eq!(request.header("authorization"), None);
    assert_eq!(request.header("transfer-encoding"), None);
    assert_eq!(request.query, None);
    assert!(request.body.is_empty(), "the request has no body");
}

#[tokio::test]
async fn waiting_for_a_service_that_is_starting_is_asked_of_the_hub() {
    let hub = FakeHub::start().await;
    let job = JobId::generate();
    echo_port(&hub, &job);
    let (_key, client) = paired_client(&hub, DeviceOptions::default()).await;

    let _port = bounded(client.open_port(&job, 8080, true))
        .await
        .expect("the port opens");

    let seen = hub.requests_to(&connect_route(&job));
    assert_eq!(seen[0].query.as_deref(), Some("wait_ready=true"));
}

#[tokio::test]
async fn a_port_that_the_hub_refuses_is_the_hubs_error() {
    let hub = FakeHub::start().await;
    let job = JobId::generate();
    // One stream at a time: every refusal must give its stream back for the next call to get one.
    let options = DeviceOptions {
        max_streams: 1,
        ..DeviceOptions::default()
    };
    let (_key, client) = paired_client(&hub, options).await;

    for (status, code) in [
        (400, "upgrade_required"),
        (403, "route_not_allowed"),
        (404, "not_found"),
        (409, "service_not_running"),
        (409, "service_not_ready"),
        (422, "port_not_exposed"),
        (429, "too_many_connections"),
        (502, "node_unreachable"),
    ] {
        let route = connect_route(&job);
        hub.on_request(move |request| (request.route() == route).then(|| Reply::problem(status, code)));

        let error = bounded(client.open_port(&job, 8080, false)).await.expect_err("refused");

        assert_eq!(
            error,
            DeviceError::Api {
                status,
                code: code.to_string(),
                detail: None,
            }
        );
    }
    assert_eq!(
        client.status(),
        Status::Connected,
        "a refusal is not the connection's fault"
    );
}

#[tokio::test]
async fn the_reason_of_a_node_that_cannot_be_reached_is_kept() {
    let hub = FakeHub::start().await;
    let job = JobId::generate();
    let route = connect_route(&job);
    hub.on_request(move |request| {
        (request.route() == route).then(|| {
            // §7.4: the agent's reason is in `detail`.
            let mut problem = Problem::new(502, "node_unreachable", "The node could not be reached");
            problem.detail = Some("the service is not listening on that port".to_string());
            Reply::json(502, &problem)
        })
    });
    let (_key, client) = paired_client(&hub, DeviceOptions::default()).await;

    let error = bounded(client.open_port(&job, 8080, false)).await.expect_err("refused");

    assert_eq!(
        error,
        DeviceError::Api {
            status: 502,
            code: "node_unreachable".to_string(),
            detail: Some("the service is not listening on that port".to_string()),
        }
    );
}

#[tokio::test]
async fn an_answer_that_is_neither_a_refusal_nor_the_upgrade_is_never_a_stream() {
    let hub = FakeHub::start().await;
    let job = JobId::generate();
    let route = connect_route(&job);
    hub.on_request(move |request| (request.route() == route).then(|| Reply::bytes(200, b"not a port".to_vec())));
    let (_key, client) = paired_client(&hub, DeviceOptions::default()).await;

    let error = bounded(client.open_port(&job, 8080, false))
        .await
        .expect_err("not a port");

    assert!(matches!(error, DeviceError::Protocol(_)), "{error:?}");
}

#[tokio::test]
async fn a_switch_to_anything_but_the_port_protocol_is_never_a_stream() {
    let hub = FakeHub::start().await;
    let job = JobId::generate();
    // One stream at a time: every answer that is refused must give its stream back for the next call to get one.
    let options = DeviceOptions {
        max_streams: 1,
        ..DeviceOptions::default()
    };
    let (_key, client) = paired_client(&hub, options).await;

    // Another protocol, another version, no protocol at all, and the port's protocol together with another one.
    let not_the_port: [&[&str]; 5] = [
        &["websocket"],
        &["p2pc-port/2"],
        &[],
        &["p2pc-port/1", "websocket"],
        &["p2pc-port/1, websocket"],
    ];
    for protocols in not_the_port {
        let route = connect_route(&job);
        hub.on_request(move |request| (request.route() == route).then(|| switch_to(protocols)));

        let answer = bounded(client.open_port(&job, 8080, false)).await;

        assert!(
            matches!(answer, Err(DeviceError::Protocol(_))),
            "{protocols:?}: {answer:?}"
        );
    }
    assert_eq!(client.status(), Status::Connected, "the connection is not at fault");

    // The name of a protocol is matched whatever its case (RFC 9110 §7.8).
    let route = connect_route(&job);
    hub.on_request(move |request| (request.route() == route).then(|| switch_to(&["P2PC-Port/1"])));
    bounded(client.open_port(&job, 8080, false))
        .await
        .expect("the port opens");
}

#[tokio::test]
async fn what_the_service_says_first_is_not_lost() {
    let hub = FakeHub::start().await;
    let job = JobId::generate();
    let (_key, client) = paired_client(&hub, DeviceOptions::default()).await;
    bounded(client.connect()).await.expect("the device connects");
    // The service's first bytes reach the device together with the hub's `101`.
    hub.next_stream_is_a_port_that_greets(b"220 ready\r\n");

    let mut port = bounded(client.open_port(&job, 8080, false))
        .await
        .expect("the port opens");

    let mut greeting = [0u8; 11];
    bounded(port.read_exact(&mut greeting)).await.expect("the greeting");
    assert_eq!(&greeting, b"220 ready\r\n");
    bounded(port.write_all(b"HELO\r\n")).await.expect("written");
    let mut answer = [0u8; 6];
    bounded(port.read_exact(&mut answer)).await.expect("echoed");
    assert_eq!(&answer, b"HELO\r\n");
}

#[tokio::test]
async fn a_revocation_ends_a_port_stream() {
    let hub = FakeHub::start().await;
    let job = JobId::generate();
    echo_port(&hub, &job);
    let (key, client) = paired_client(&hub, DeviceOptions::default()).await;
    let mut port = bounded(client.open_port(&job, 8080, false))
        .await
        .expect("the port opens");

    hub.revoke_device(key.node_id());

    let mut buffer = [0u8; 16];
    let error = bounded(port.read(&mut buffer))
        .await
        .expect_err("the stream ended with the connection");
    assert_eq!(reason(&error), Some(&DeviceError::NotPaired), "{error:?}");
    let error = bounded(port.write_all(b"more"))
        .await
        .expect_err("nothing more is sent");
    assert_eq!(reason(&error), Some(&DeviceError::NotPaired), "{error:?}");
    assert_eq!(
        bounded(client.status_changed(Status::Connected)).await,
        Status::NotPaired
    );
}

#[tokio::test]
async fn an_open_port_holds_one_of_the_devices_streams() {
    let hub = FakeHub::start().await;
    let job = JobId::generate();
    echo_port(&hub, &job);
    let options = DeviceOptions {
        max_streams: 1,
        stream_timeout: Duration::from_millis(300),
        ..DeviceOptions::default()
    };
    let (_key, client) = paired_client(&hub, options).await;
    let port = bounded(client.open_port(&job, 8080, false))
        .await
        .expect("the port opens");
    let server_info = || {
        hyper::Request::get("/v1/server")
            .body(Empty::<Bytes>::new())
            .expect("a valid request")
    };

    let error = bounded(client.request(server_info()))
        .await
        .expect_err("the port holds the only stream");
    assert_eq!(error, DeviceError::Busy);

    drop(port);
    let response = bounded(client.request(server_info()))
        .await
        .expect("the stream is free again");
    assert_eq!(response.status(), 200);
}

#[tokio::test]
async fn an_open_port_is_under_none_of_the_limits_of_a_request() {
    let hub = FakeHub::start().await;
    let job = JobId::generate();
    echo_port(&hub, &job);
    let options = DeviceOptions {
        response_timeout: Duration::from_millis(300),
        port_open_timeout: Duration::from_millis(300),
        port_wait_ready_timeout: Duration::from_millis(300),
        body_idle_timeout: Duration::from_millis(300),
        ..DeviceOptions::default()
    };
    let (_key, client) = paired_client(&hub, options).await;
    let mut port = bounded(client.open_port(&job, 8080, false))
        .await
        .expect("the port opens");

    // Real time on purpose: the port is silent for longer than every limit, as an idle terminal is. Only the hub's
    // own `port_idle_s` ends a silent port (§7.4).
    tokio::time::sleep(Duration::from_millis(900)).await;

    bounded(port.write_all(b"still here")).await.expect("written");
    let mut answer = [0u8; 10];
    bounded(port.read_exact(&mut answer)).await.expect("echoed");
    assert_eq!(&answer, b"still here");
}

#[tokio::test]
async fn the_hub_may_take_longer_over_a_port_than_over_a_request() {
    let hub = FakeHub::start().await;
    let job = JobId::generate();
    let route = connect_route(&job);
    let (answer, gate) = oneshot::channel();
    let gate = Mutex::new(Some(gate));
    hub.on_request({
        let route = route.clone();
        move |request| {
            (request.route() == route)
                .then(|| gate.lock().expect("lock").take().map(Reply::UpgradeEchoAfter))
                .flatten()
        }
    });
    let options = DeviceOptions {
        response_timeout: Duration::from_millis(200),
        ..DeviceOptions::default()
    };
    let (_key, client) = paired_client(&hub, options).await;
    let opening = tokio::spawn({
        let client = client.clone();
        async move { client.open_port(&job, 8080, false).await }
    });
    bounded(hub.received(&route, 1)).await;

    // Real time on purpose: the hub holds its answer for longer than `response_timeout`, as it does while the
    // service's node has not answered it yet (§7.4).
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert!(!opening.is_finished(), "the device still waits for the hub's answer");
    answer.send(()).expect("the hub is holding its answer");

    let mut port = bounded(opening).await.expect("the task ran").expect("the port opens");
    bounded(port.write_all(b"hello")).await.expect("written");
    let mut echoed = [0u8; 5];
    bounded(port.read_exact(&mut echoed)).await.expect("echoed");
    assert_eq!(&echoed, b"hello");
}

#[tokio::test]
async fn a_hub_that_never_answers_the_request_for_a_port_ends_at_the_limit_of_a_port() {
    let hub = FakeHub::start().await;
    let job = JobId::generate();
    let route = connect_route(&job);
    hub.on_request(move |request| (request.route() == route).then(|| Reply::Hang));
    // In each case only the limit of that kind of request is short: no other limit ends it within the test's.
    let plain = DeviceOptions {
        port_open_timeout: Duration::from_millis(300),
        ..DeviceOptions::default()
    };
    let waiting = DeviceOptions {
        port_wait_ready_timeout: Duration::from_millis(300),
        ..DeviceOptions::default()
    };

    for (wait_ready, options) in [(false, plain), (true, waiting)] {
        let (_key, client) = paired_client(&hub, options).await;
        bounded(client.connect()).await.expect("the device connects");

        let error = bounded(client.open_port(&job, 8080, wait_ready))
            .await
            .expect_err("no answer");

        assert!(
            matches!(error, DeviceError::Timeout(_)),
            "wait_ready {wait_ready}: {error:?}"
        );
        assert_eq!(client.status(), Status::Connected, "only that request failed");
    }
}

#[test]
fn by_default_the_request_for_a_port_outwaits_the_hub() {
    let options = DeviceOptions::default();
    // The hub gives the service's node up to 45 s to answer, after it waited up to 30 s for the service if
    // `wait_ready` asks for that (§7.4). Both are the hub's own constants.
    assert!(options.port_open_timeout > PORT_OPEN_WAIT, "{options:?}");
    assert!(
        options.port_wait_ready_timeout > PORT_OPEN_WAIT + PORT_READY_WAIT,
        "{options:?}"
    );
    // A few seconds above the hub, not minutes: a hub that never answers is still noticed.
    assert_eq!(options.port_open_timeout, PORT_OPEN_WAIT + Duration::from_secs(5));
    assert_eq!(
        options.port_wait_ready_timeout,
        PORT_OPEN_WAIT + PORT_READY_WAIT + Duration::from_secs(5)
    );
}
