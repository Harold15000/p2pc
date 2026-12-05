// SPDX-License-Identifier: Apache-2.0

//! The bridge against a hub on loopback, through the app's real [`DeviceLink`]: a `p2pc/device/1` server like
//! `device::link`'s tests' (relays disabled), with a body that comes in pieces, an upload, a service port that echoes
//! what it is sent, and the join requests' route, which refuses.

use std::collections::{HashSet, VecDeque};
use std::convert::Infallible;
use std::future::poll_fn;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Frame, Incoming};
use hyper::header::{CONNECTION, CONTENT_TYPE, HeaderValue, UPGRADE};
use hyper::{Response, StatusCode};
use hyper_util::rt::TokioIo;
use iroh::endpoint::{BindOpts, Connection, PortmapperConfig, VarInt, presets};
use iroh::{Endpoint, RelayMode, SecretKey};
use p2pc_device::HubAddr;
use p2pc_device::device::DeviceOptions;
use p2pc_proto::PROTOCOL_ALPN_DEVICE;
use p2pc_proto::api::{PROBLEM_TYPE_DEFAULT, Problem, ServerInfo};
use p2pc_proto::auth::ServerAddress;
use p2pc_proto::device::{CLOSE_NOT_PAIRED, NOT_PAIRED};
use p2pc_proto::net::{IfAddr, SelectedAddr};
use p2pc_proto::pair::EndpointKey;
use serde_json::json;
use tokio::io::AsyncWriteExt;

use super::*;
use crate::device::link::{LinkOptions, LinkSource};
use crate::keystore::DeviceKey;
use crate::setup::hub::HubError;

/// The longest a test may take: everything happens on loopback.
const STEP: Duration = Duration::from_secs(60);

/// The device key of the app in these tests.
const KEY: [u8; 32] = [7; 32];

/// The job whose port 8080 the hub serves. Any other job is unknown to it.
const JOB: &str = "job_01J9Z3Y8V6X5W4T3S2R1Q0P9N8";

/// Another job, which the hub does not know.
const OTHER_JOB: &str = "job_01J9Z3Y8V6X5W4T3S2R1Q0P9N9";

/// The invite that `apps/web/src/invite/invite.test.ts` and the WebAssembly binding's tests decode: public test
/// vectors of Ed25519 for its NodeIds, fixed bytes for its code and commitment.
const INVITE: &str = "p2pc_inv_pmrhmir2gewce3bchirdgyrwmezdoytdmnswentbgqzginrsmezwcodegazgcntggbsdomzwguztemjvg43tczdfgi2dgyjwgnqwgmbuhbqtcodcgu4wiyjshercyitbei5cezbxgvqtsobqge4deyrrgbqwen3egu2geztfmqzwgojwgqydom3bgbswkmjxgjtdgzdbme3demzsgvqwmmbsgfqtmodgg4ydonjrgfqselbcoirduwzcnb2hi4dthixs64tfnrqxsltfpbqw24dmmuxgg33nf4rf2lbcmmrduitbgrshc33cpfugcndeofxwe6lime2gi4lpmj4wqyjueiwce3jchirdaojqheydsmbzga4taojqheydsmbzga4taojqheydsmbzga4taojqheydsmbzga4taojqheydsmbzga4taojqheydsmbzga4taojqhercyitfei5dcojqgaydambqgayh2"; // gitleaks:allow

fn loopback() -> Vec<SelectedAddr> {
    vec![SelectedAddr::new(IfAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8), "lo")]
}

/// The hub's endpoint, bound as `p2pc_net::bind_endpoint` binds one for `loopback()`'s address with relays disabled
/// and the library's QUIC limits: that address only, no port mapping, no address lookup. Built with iroh's builder
/// rather than a `p2pc_net::BindSpec`, whose fields follow what the real hub needs; this fake needs none of them.
async fn bind_hub() -> Endpoint {
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let opts = BindOpts::default().set_prefix_len(8).set_is_default_route(true);
    Endpoint::builder(presets::Minimal)
        .secret_key(SecretKey::generate())
        .alpns(vec![PROTOCOL_ALPN_DEVICE.to_vec()])
        .relay_mode(RelayMode::Disabled)
        .portmapper_config(PortmapperConfig::Disabled)
        .clear_address_lookup()
        .clear_ip_transports()
        .bind_addr_with_opts(addr, opts)
        .expect("a loopback socket address")
        .bind()
        .await
        .expect("bind the hub on loopback")
}

/// Runs `future` on a runtime of its own, within [`STEP`].
fn run<T>(future: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime")
        .block_on(async { tokio::time::timeout(STEP, future).await.expect("in time") })
}

/// Runs both futures together, `first` polled first each time, and gives both outputs.
async fn both<A, B>(first: impl Future<Output = A>, second: impl Future<Output = B>) -> (A, B) {
    let mut first = pin!(first);
    let mut second = pin!(second);
    let (mut a, mut b) = (None, None);
    poll_fn(|cx| {
        if a.is_none()
            && let Poll::Ready(out) = first.as_mut().poll(cx)
        {
            a = Some(out);
        }
        if b.is_none()
            && let Poll::Ready(out) = second.as_mut().poll(cx)
        {
            b = Some(out);
        }
        if a.is_some() && b.is_some() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
    (a.expect("the first ended"), b.expect("the second ended"))
}

// --- The hub ---

#[derive(Default)]
struct HubState {
    paired: Mutex<HashSet<EndpointKey>>,
    /// The method and path of each request, without the client's own `GET /v1/server`.
    seen: Mutex<Vec<String>>,
    /// The bodies of the uploads the hub took whole.
    uploads: Mutex<Vec<Vec<u8>>>,
}

/// A hub on loopback. It stops when dropped.
struct Hub {
    runtime: tokio::runtime::Runtime,
    endpoint: Endpoint,
    state: Arc<HubState>,
}

impl Hub {
    fn start() -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("a runtime");
        let endpoint = runtime.block_on(bind_hub());
        let state = Arc::new(HubState::default());
        runtime.spawn(accept_loop(endpoint.clone(), Arc::clone(&state)));
        Self {
            runtime,
            endpoint,
            state,
        }
    }

    fn node_id(&self) -> EndpointKey {
        EndpointKey::from_bytes(*self.endpoint.id().as_bytes())
    }

    /// The hub as a device dials it here: no relay, its loopback sockets.
    fn addr(&self) -> HubAddr {
        HubAddr::new(self.node_id(), Vec::new()).with_direct_addrs(self.endpoint.bound_sockets())
    }

    /// Makes the app's device one of the hub's devices.
    fn pair(&self) {
        self.state
            .paired
            .lock()
            .expect("lock")
            .insert(p2pc_device::DeviceKey::from_bytes(&KEY).node_id());
    }

    fn seen(&self) -> Vec<String> {
        self.state.seen.lock().expect("lock").clone()
    }

    fn uploads(&self) -> Vec<Vec<u8>> {
        self.state.uploads.lock().expect("lock").clone()
    }
}

impl Drop for Hub {
    fn drop(&mut self) {
        let endpoint = self.endpoint.clone();
        self.runtime.block_on(async move {
            let _ = tokio::time::timeout(Duration::from_secs(2), endpoint.close()).await;
        });
    }
}

async fn accept_loop(endpoint: Endpoint, state: Arc<HubState>) {
    let hub = EndpointKey::from_bytes(*endpoint.id().as_bytes());
    while let Some(incoming) = endpoint.accept().await {
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            let Ok(conn) = incoming.await else { return };
            if conn.alpn() == PROTOCOL_ALPN_DEVICE {
                serve_device(conn, state, hub).await;
            }
        });
    }
}

/// One `p2pc/device/1` connection: the device check right after the handshake, then one HTTP/1.1 connection per
/// stream (§6.3), which a port's `101` takes over.
async fn serve_device(conn: Connection, state: Arc<HubState>, hub: EndpointKey) {
    let device = EndpointKey::from_bytes(*conn.remote_id().as_bytes());
    if !state.paired.lock().expect("lock").contains(&device) {
        conn.close(VarInt::from_u32(CLOSE_NOT_PAIRED), NOT_PAIRED.as_bytes());
        return;
    }
    while let Ok((send, recv)) = conn.accept_bi().await {
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            let io = TokioIo::new(tokio::io::join(recv, send));
            let service = hyper::service::service_fn(move |request| {
                let state = Arc::clone(&state);
                async move { Ok::<_, Infallible>(answer(request, state, hub).await) }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .half_close(true)
                .serve_connection(io, service)
                .with_upgrades()
                .await;
        });
    }
}

type HubBody = BoxBody<Bytes, Infallible>;

/// A body that comes in the pieces it was given.
struct Pieces(VecDeque<Bytes>);

impl hyper::body::Body for Pieces {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        Poll::Ready(self.0.pop_front().map(|piece| Ok(Frame::data(piece))))
    }
}

fn status(code: u16, body: impl Into<Bytes>) -> Response<HubBody> {
    let mut response = Response::new(Full::new(body.into()).boxed());
    *response.status_mut() = StatusCode::from_u16(code).expect("a status");
    response
}

/// An error answer as the hub writes one (`application/problem+json`, H2 §7.1).
fn problem(code: u16, api_code: &str, detail: Option<&str>) -> Response<HubBody> {
    let body = Problem {
        type_: PROBLEM_TYPE_DEFAULT.to_owned(),
        title: "Refused".to_owned(),
        status: code,
        detail: detail.map(str::to_owned),
        code: api_code.to_owned(),
        errors: Vec::new(),
    };
    let mut response = status(code, serde_json::to_vec(&body).expect("json"));
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/problem+json"));
    response
}

async fn answer(mut request: hyper::Request<Incoming>, state: Arc<HubState>, hub: EndpointKey) -> Response<HubBody> {
    let method = request.method().to_string();
    let path = request
        .uri()
        .path_and_query()
        .map_or_else(|| request.uri().path().to_owned(), |p| p.as_str().to_owned());
    if path != "/v1/server" {
        state.seen.lock().expect("lock").push(format!("{method} {path}"));
    }
    match (method.as_str(), path.as_str()) {
        ("GET", "/v1/server") => {
            let mut info = ServerInfo::new(ServerAddress::new(hub.to_string(), Vec::new()), "0.2.0");
            info.api_version = 2;
            status(200, serde_json::to_vec(&info).expect("json"))
        }
        ("GET", "/v1/pieces") => {
            let pieces = Pieces(VecDeque::from([Bytes::from_static(b"ab"), Bytes::from_static(b"cd")]));
            let mut response = Response::new(pieces.boxed());
            response
                .headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
            response
        }
        ("GET", "/v1/big") => status(200, vec![b'x'; 100]),
        ("POST", "/v1/blobs") => match Limited::new(request.into_body(), 1 << 20).collect().await {
            Ok(collected) => {
                let body = collected.to_bytes();
                state.uploads.lock().expect("lock").push(body.to_vec());
                status(201, format!(r#"{{"stored":{}}}"#, body.len()))
            }
            Err(_) => problem(400, "bad_body", None),
        },
        ("POST", "/v1/nodes/join-requests") => problem(422, "invalid_join_request", Some("words of the hub")),
        ("POST", port) if port == format!("/v1/jobs/{JOB}/ports/8080/connect") => {
            let upgrade = hyper::upgrade::on(&mut request);
            // The service echoes what it reads, and finishes once its input ends.
            tokio::spawn(async move {
                if let Ok(upgraded) = upgrade.await {
                    let (mut read, mut write) = tokio::io::split(TokioIo::new(upgraded));
                    let _ = tokio::io::copy(&mut read, &mut write).await;
                    let _ = write.shutdown().await;
                }
            });
            let mut response = status(101, Bytes::new());
            response
                .headers_mut()
                .insert(UPGRADE, HeaderValue::from_static("p2pc-port/1"));
            response
                .headers_mut()
                .insert(CONNECTION, HeaderValue::from_static("upgrade"));
            response
        }
        _ => problem(404, "not_found", None),
    }
}

// --- The app's link ---

/// The app's inputs in these tests: the hub on loopback, and the key if the test gives one.
struct Source {
    hub: HubAddr,
    key: Option<[u8; 32]>,
}

impl LinkSource for Source {
    fn hub(&self) -> Result<HubAddr, HubError> {
        Ok(self.hub.clone())
    }

    fn key(&self) -> Result<DeviceKey, HubError> {
        self.key.map(DeviceKey::from_bytes).ok_or(HubError::NotAvailable)
    }
}

/// The bridge over a link to `hub`, with `key` as the app's device key.
fn bridge_to(hub: &Hub, key: Option<[u8; 32]>) -> Bridge {
    let options = LinkOptions {
        addrs: Some(loopback()),
        device: DeviceOptions::default(),
    };
    let link = DeviceLink::new(Box::new(Source { hub: hub.addr(), key }), options).expect("a link");
    Bridge::new(Some(Arc::new(link)))
}

/// The bridge of an app that is one of `hub`'s devices.
fn paired(hub: &Hub) -> Bridge {
    hub.pair();
    bridge_to(hub, Some(KEY))
}

fn get(path: &str) -> Call {
    Call {
        method: "GET".into(),
        path: path.into(),
        headers: Vec::new(),
        body: None,
    }
}

fn upload(length: &str) -> UploadStart {
    UploadStart {
        path: "/v1/blobs".into(),
        headers: vec![("x-p2pc-sha256".into(), "ab".into())],
        length: length.into(),
    }
}

fn json_of(failure: &impl serde::Serialize) -> serde_json::Value {
    serde_json::to_value(failure).expect("json")
}

/// The body of `response`, read piece by piece to its end.
async fn read_all(bridge: &Bridge, session: u64, response: u64) -> Vec<u8> {
    let mut all = Vec::new();
    loop {
        let piece = bridge.chunk(session, response).await.expect("a piece");
        if piece.is_empty() {
            return all;
        }
        all.extend(piece);
    }
}

// --- Sessions ---

#[test]
fn a_session_shows_the_hub_it_dials_and_connects_to_it() {
    let hub = Hub::start();
    let bridge = paired(&hub);
    run(async {
        let opened = bridge.open().await.expect("a session");
        assert_eq!(opened.status, "disconnected", "nothing is dialled before a call");
        assert_eq!(opened.hub.node_id, hub.node_id().to_string());
        assert_eq!(opened.hub.relays, Vec::<String>::new());
        assert_eq!(opened.relay, None, "no relay on loopback");

        let connected = bridge.connect(opened.session).await.expect("connected");
        assert_eq!(json_of(&connected.server)["version"], "0.2.0");
        assert_eq!(connected.status, "connected");
        assert_eq!(connected.hub.node_id, hub.node_id().to_string());
        assert_eq!(
            bridge.status_changed(opened.session, "disconnected").await,
            Ok("connected")
        );
    });
}

#[test]
fn a_pc_without_a_device_connection_opens_no_session() {
    run(async {
        assert_eq!(Bridge::new(None).open().await.err(), Some(Failure::new("not_paired")));
    });
    // A key that cannot be read: no session, and nothing is dialled.
    let hub = Hub::start();
    hub.pair();
    let bridge = bridge_to(&hub, None);
    run(async {
        assert_eq!(bridge.open().await.err(), Some(Failure::new("not_paired")));
    });
    assert_eq!(hub.seen(), Vec::<String>::new());
}

#[test]
fn a_device_the_hub_does_not_know_is_not_paired() {
    let hub = Hub::start();
    let bridge = bridge_to(&hub, Some(KEY));
    run(async {
        let session = bridge.open().await.expect("a session").session;
        assert_eq!(bridge.connect(session).await.err(), Some(Failure::new("not_paired")));
        assert_eq!(bridge.status_changed(session, "disconnected").await, Ok("not_paired"));
    });
}

#[test]
fn closing_a_session_lets_go_of_what_it_held_and_of_nothing_else() {
    let hub = Hub::start();
    let bridge = paired(&hub);
    run(async {
        let kept = bridge.open().await.expect("a session").session;
        let session = bridge.open().await.expect("a session").session;
        let answer = bridge.request(session, get("/v1/pieces")).await.expect("an answer");
        let port = bridge.open_port(session, JOB, 8080, false).await.expect("a port");
        let other = bridge.request(kept, get("/v1/pieces")).await.expect("an answer");
        bridge.close(session);
        assert_eq!(bridge.chunk(session, answer.response).await, Err(Failure::closed()));
        assert_eq!(
            bridge.port_write(session, port, b"x".to_vec()).await,
            Err(Failure::closed())
        );
        assert_eq!(bridge.connect(session).await.err(), Some(Failure::closed()));
        // The other session goes on.
        assert_eq!(read_all(&bridge, kept, other.response).await, b"abcd");
        // A session cannot read what another one holds.
        let mine = bridge.request(kept, get("/v1/pieces")).await.expect("an answer");
        let third = bridge.open().await.expect("a session").session;
        assert_eq!(bridge.chunk(third, mine.response).await, Err(Failure::closed()));
        assert_eq!(read_all(&bridge, kept, mine.response).await, b"abcd");
    });
}

#[test]
fn past_the_limit_the_oldest_session_is_let_go() {
    let hub = Hub::start();
    let bridge = paired(&hub);
    run(async {
        let oldest = bridge.open().await.expect("a session").session;
        let mut newer = Vec::new();
        for _ in 0..MAX_SESSIONS {
            newer.push(bridge.open().await.expect("a session").session);
        }
        assert_eq!(bridge.connect(oldest).await.err(), Some(Failure::closed()));
        for session in newer {
            assert!(bridge.connect(session).await.is_ok());
        }
    });
}

// --- Requests ---

#[test]
fn an_answer_is_read_piece_by_piece_and_its_end_stays_its_end() {
    let hub = Hub::start();
    let bridge = paired(&hub);
    run(async {
        let session = bridge.open().await.expect("a session").session;
        let answer = bridge.request(session, get("/v1/pieces")).await.expect("an answer");
        assert_eq!(answer.status, 200);
        assert!(
            answer
                .headers
                .contains(&("content-type".to_owned(), "text/plain".to_owned())),
            "{:?}",
            answer.headers
        );
        assert_eq!(read_all(&bridge, session, answer.response).await, b"abcd");
        assert_eq!(bridge.chunk(session, answer.response).await, Ok(Vec::new()));
        assert_eq!(bridge.bytes(session, answer.response, 10).await, Ok(Vec::new()));
    });
    assert_eq!(hub.seen(), ["GET /v1/pieces"]);
}

#[test]
fn a_body_read_whole_has_a_limit_and_a_failed_body_stays_failed() {
    let hub = Hub::start();
    let bridge = paired(&hub);
    run(async {
        let session = bridge.open().await.expect("a session").session;
        let answer = bridge.request(session, get("/v1/big")).await.expect("an answer");
        assert_eq!(
            bridge.bytes(session, answer.response, 10).await,
            Err(Failure::new("too_large"))
        );
        // A body cut short never reads as a whole one.
        assert_eq!(
            bridge.chunk(session, answer.response).await,
            Err(Failure::new("too_large"))
        );
        let answer = bridge.request(session, get("/v1/big")).await.expect("an answer");
        assert_eq!(bridge.bytes(session, answer.response, 100).await, Ok(vec![b'x'; 100]));
    });
}

#[test]
fn a_request_that_cannot_be_made_is_refused_before_it_is_sent() {
    let hub = Hub::start();
    let bridge = paired(&hub);
    run(async {
        let session = bridge.open().await.expect("a session").session;
        for broken in [
            get("v1/server"),
            Call {
                method: "G T".into(),
                ..get("/v1/server")
            },
            Call {
                body: Some(vec![0; wire::MAX_REQUEST_BODY + 1]),
                ..get("/v1/server")
            },
        ] {
            assert_eq!(
                bridge.request(session, broken).await.err(),
                Some(Failure::invalid_request())
            );
        }
    });
    assert_eq!(hub.seen(), Vec::<String>::new());
}

#[test]
fn past_the_limit_the_answer_read_least_recently_is_let_go() {
    let hub = Hub::start();
    let bridge = paired(&hub);
    run(async {
        let session = bridge.open().await.expect("a session").session;
        let first = bridge.request(session, get("/v1/pieces")).await.expect("an answer");
        let mut others = Vec::new();
        for _ in 1..MAX_READING {
            others.push(bridge.request(session, get("/v1/pieces")).await.expect("an answer"));
        }
        // Reading the first keeps it: the next answer lets go of the second instead.
        assert!(bridge.chunk(session, first.response).await.is_ok());
        bridge.request(session, get("/v1/pieces")).await.expect("an answer");
        assert_eq!(bridge.chunk(session, others[0].response).await, Err(Failure::closed()));
        assert!(bridge.chunk(session, first.response).await.is_ok());
        // An answer read to its end holds no stream: it does not count.
        for other in &others[1..] {
            assert_eq!(read_all(&bridge, session, other.response).await, b"abcd");
        }
        for _ in 0..MAX_READING {
            bridge.request(session, get("/v1/pieces")).await.expect("an answer");
        }
        assert_eq!(bridge.chunk(session, others[1].response).await, Ok(Vec::new()));
    });
}

// --- Uploads ---

#[test]
fn an_upload_takes_its_body_piece_by_piece_and_gives_the_hub_s_answer() {
    let hub = Hub::start();
    let bridge = paired(&hub);
    run(async {
        let session = bridge.open().await.expect("a session").session;
        let id = bridge.upload_start(session, upload("5")).await.expect("an upload");
        let (answer, ()) = both(bridge.upload_answer(session, id), async {
            assert_eq!(bridge.upload_write(session, id, b"abc".to_vec()).await, Ok(true));
            assert_eq!(bridge.upload_write(session, id, b"de".to_vec()).await, Ok(true));
        })
        .await;
        let answer = answer.expect("the hub's answer");
        assert_eq!(answer.status, 201);
        assert_eq!(
            bridge.bytes(session, answer.response, 100).await,
            Ok(br#"{"stored":5}"#.to_vec())
        );
        // Answered: the upload takes no more.
        assert_eq!(bridge.upload_write(session, id, b"f".to_vec()).await, Ok(false));
    });
    assert_eq!(hub.uploads(), [b"abcde".to_vec()]);
}

#[test]
fn an_upload_that_is_given_up_fails_its_request() {
    let hub = Hub::start();
    let bridge = paired(&hub);
    run(async {
        let session = bridge.open().await.expect("a session").session;
        let id = bridge.upload_start(session, upload("5")).await.expect("an upload");
        let (answer, ()) = both(bridge.upload_answer(session, id), async {
            assert_eq!(bridge.upload_write(session, id, b"ab".to_vec()).await, Ok(true));
            bridge.upload_abort(session, id);
            assert_eq!(bridge.upload_write(session, id, b"cde".to_vec()).await, Ok(false));
        })
        .await;
        assert_eq!(answer.err(), Some(Failure::new("request_body")));
    });
    assert_eq!(hub.uploads(), Vec::<Vec<u8>>::new());
}

#[test]
fn an_upload_that_cannot_be_made_is_refused_before_it_starts() {
    let hub = Hub::start();
    let bridge = paired(&hub);
    run(async {
        let session = bridge.open().await.expect("a session").session;
        for broken in [
            upload("-1"),
            upload(""),
            UploadStart {
                headers: vec![("content-length".into(), "5".into())],
                ..upload("5")
            },
            UploadStart {
                path: "blobs".into(),
                ..upload("5")
            },
        ] {
            assert_eq!(
                bridge.upload_start(session, broken).await.err(),
                Some(Failure::invalid_request())
            );
        }
    });
    assert_eq!(hub.seen(), Vec::<String>::new());
}

#[test]
fn the_window_holds_a_bounded_number_of_uploads() {
    let hub = Hub::start();
    let bridge = paired(&hub);
    run(async {
        let session = bridge.open().await.expect("a session").session;
        let mut uploads = Vec::new();
        for _ in 0..MAX_UPLOADS {
            uploads.push(bridge.upload_start(session, upload("5")).await.expect("an upload"));
        }
        // The limit is the window's, whatever its sessions.
        let other = bridge.open().await.expect("a session").session;
        assert_eq!(
            bridge.upload_start(other, upload("5")).await.err(),
            Some(Failure::new("busy"))
        );
        bridge.upload_abort(session, uploads[0]);
        assert!(bridge.upload_start(other, upload("5")).await.is_ok());
    });
}

// --- Service ports ---

#[test]
fn a_service_port_carries_bytes_both_ways_until_each_side_ends() {
    let hub = Hub::start();
    let bridge = paired(&hub);
    run(async {
        let session = bridge.open().await.expect("a session").session;
        let port = bridge.open_port(session, JOB, 8080, false).await.expect("a port");
        bridge
            .port_write(session, port, b"hello".to_vec())
            .await
            .expect("written");
        let mut echoed = Vec::new();
        while echoed.len() < 5 {
            let piece = bridge.port_read(session, port).await.expect("a read");
            assert!(!piece.is_empty(), "the service has not finished yet");
            echoed.extend(piece);
        }
        assert_eq!(echoed, b"hello");
        bridge.port_shutdown(session, port).await.expect("shut down");
        // The service finishes once it has read the end of its input.
        assert_eq!(bridge.port_read(session, port).await, Ok(Vec::new()));
        assert_eq!(
            bridge.port_write(session, port, b"x".to_vec()).await,
            Err(Failure::closed())
        );
        bridge.port_close(session, port);
        assert_eq!(bridge.port_read(session, port).await, Ok(Vec::new()));
        assert_eq!(
            bridge.port_write(session, port, b"x".to_vec()).await,
            Err(Failure::closed())
        );
        assert_eq!(bridge.port_shutdown(session, port).await, Ok(()));
    });
    assert_eq!(hub.seen(), [format!("POST /v1/jobs/{JOB}/ports/8080/connect")]);
}

#[test]
fn closing_a_port_ends_a_read_that_waits() {
    let hub = Hub::start();
    let bridge = paired(&hub);
    run(async {
        let session = bridge.open().await.expect("a session").session;
        let port = bridge.open_port(session, JOB, 8080, false).await.expect("a port");
        let (read, ()) = both(bridge.port_read(session, port), async {
            bridge.port_close(session, port);
        })
        .await;
        assert_eq!(read, Ok(Vec::new()));
    });
}

#[test]
fn a_port_the_hub_refuses_is_its_api_failure() {
    let hub = Hub::start();
    let bridge = paired(&hub);
    run(async {
        let session = bridge.open().await.expect("a session").session;
        let refused = bridge.open_port(session, OTHER_JOB, 8080, false).await;
        assert_eq!(
            refused.err().map(|failure| json_of(&failure)),
            Some(json!({"code": "api", "status": 404, "api_code": "not_found"}))
        );
        assert_eq!(
            bridge.open_port(session, "not-a-job", 8080, false).await.err(),
            Some(Failure::invalid_request())
        );
    });
}

#[test]
fn the_window_holds_a_bounded_number_of_ports() {
    let hub = Hub::start();
    let bridge = paired(&hub);
    run(async {
        let session = bridge.open().await.expect("a session").session;
        let mut ports = Vec::new();
        for _ in 0..MAX_PORTS {
            ports.push(bridge.open_port(session, JOB, 8080, false).await.expect("a port"));
        }
        assert_eq!(
            bridge.open_port(session, JOB, 8080, false).await.err(),
            Some(Failure::new("busy"))
        );
        bridge.port_close(session, ports[0]);
        assert!(bridge.open_port(session, JOB, 8080, false).await.is_ok());
    });
}

// --- Joins ---

#[test]
fn a_join_with_a_text_that_is_not_an_invite_sends_nothing() {
    let hub = Hub::start();
    let bridge = paired(&hub);
    run(async {
        let session = bridge.open().await.expect("a session").session;
        let failure = bridge.join(session, "p2pc_inv_broken".into()).await.err();
        assert_eq!(
            failure.map(|failure| json_of(&failure)),
            Some(json!({"code": "invalid_input", "field": "invite"}))
        );
    });
    assert_eq!(hub.seen(), Vec::<String>::new());
}

#[test]
fn a_join_the_hub_refuses_is_the_hub_s_failure_without_its_words() {
    let hub = Hub::start();
    let bridge = paired(&hub);
    run(async {
        let session = bridge.open().await.expect("a session").session;
        let failure = bridge.join(session, INVITE.into()).await.err();
        assert_eq!(
            failure.map(|failure| json_of(&failure)),
            Some(json!({"code": "hub", "hub": {"code": "api", "status": 422, "api_code": "invalid_join_request"}}))
        );
    });
    assert_eq!(hub.seen(), ["POST /v1/nodes/join-requests"]);
}

#[test]
fn a_join_the_window_does_not_hold_is_closed() {
    let hub = Hub::start();
    let bridge = paired(&hub);
    run(async {
        let session = bridge.open().await.expect("a session").session;
        for step in [
            JoinStep::Reveal,
            JoinStep::Approved,
            JoinStep::Deliver,
            JoinStep::Withdraw,
        ] {
            assert_eq!(
                bridge.join_step(session, 99, step).await.err().map(|f| json_of(&f)),
                Some(json!({"code": "closed"})),
                "{step:?}"
            );
        }
        // Closing what is not held is no failure.
        bridge.join_close(session, 99);
    });
}
