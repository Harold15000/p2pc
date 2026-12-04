// SPDX-License-Identifier: Apache-2.0

//! Test support: an in-process fake hub for this crate's integration tests.
//!
//! It is an iroh endpoint on loopback with relays disabled, so no test touches the network or a relay. It speaks just
//! enough of `p2pc/pair/1` (H2 §5.3) and of `p2pc/device/1` (§6.3) to exercise the device side, and each test scripts
//! what it answers. It also keeps join requests as the hub's routes of §7.3 do. It never depends on the server
//! crate.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code: a panic is a test failure"
)]
#![allow(
    dead_code,
    reason = "each integration test file compiles this module on its own and uses a different part of it"
)]

pub mod listener;

use std::collections::{HashSet, VecDeque};
use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Body, Frame, Incoming};
use hyper_util::rt::TokioIo;
use iroh::endpoint::{Connection, ConnectionError, PortmapperConfig, RecvStream, SendStream, VarInt, presets};
use iroh::{Endpoint, RelayMode, SecretKey};
use p2pc_device::device::{DeviceClient, DeviceOptions};
use p2pc_device::{DeviceKey, HubAddr};
use p2pc_proto::api::{
    CreateJoinRequest, JoinRequestCreated, JoinRequestInfo, JoinRequestState, JoinRequestToken, Principal, Problem,
    Scope, ServerInfo,
};
use p2pc_proto::auth::{JoinToken, ServerAddress};
use p2pc_proto::device::{CLOSE_NOT_PAIRED, NOT_PAIRED};
use p2pc_proto::ids::{AccountId, DeviceId, JoinRequestId};
use p2pc_proto::invite::{HubNonce, INVITE_TTL, ListenerCommitment, ListenerNonce};
use p2pc_proto::pair::{EndpointKey, PAIR_MAX_FRAME_LEN, PairRequest, PairResponse, PairingTicket};
use p2pc_proto::protocol::{read_frame_with_limit, write_frame};
use p2pc_proto::{PROTOCOL_ALPN_DEVICE, PROTOCOL_ALPN_PAIR};
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, watch};
use url::Url;

/// QUIC close code of a connection the hub closes with no detail (H1's "closed by the server").
pub const CLOSE_BY_SERVER: u32 = 1;
/// QUIC reset code of a stream the hub refuses because it is over its stream budget (§6.3).
pub const STREAM_REFUSED: u32 = 1;

/// The longest any single step of a test may take. A test that waits longer fails instead of hanging.
pub const STEP_LIMIT: Duration = Duration::from_secs(20);

/// Runs `future`, and fails the test if it takes longer than [`STEP_LIMIT`].
pub async fn bounded<F: Future>(future: F) -> F::Output {
    tokio::time::timeout(STEP_LIMIT, future)
        .await
        .expect("the step finished within the test's limit")
}

/// A relay URL for tickets. Nothing ever connects to it: the test endpoints have relays disabled.
pub fn test_relay() -> Url {
    Url::parse("https://relay.example.invalid/").expect("a valid constant URL")
}

/// A loopback endpoint with relays disabled, for a test device or a fake peer.
pub async fn loopback_endpoint(secret: SecretKey, alpns: Vec<Vec<u8>>) -> Endpoint {
    Endpoint::builder(presets::Minimal)
        .secret_key(secret)
        .alpns(alpns)
        .relay_mode(RelayMode::Disabled)
        .portmapper_config(PortmapperConfig::Disabled)
        .clear_address_lookup()
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0")
        .expect("a loopback address")
        .bind()
        .await
        .expect("bind a loopback endpoint")
}

/// The loopback endpoint of a test device with `key`. It serves no ALPN: a device only dials.
pub async fn device_endpoint(key: &DeviceKey) -> Endpoint {
    loopback_endpoint(SecretKey::from_bytes(&key.expose_bytes()), Vec::new()).await
}

/// A device that the fake hub knows, and its client.
pub async fn paired_client(hub: &FakeHub, options: DeviceOptions) -> (DeviceKey, DeviceClient) {
    let key = DeviceKey::generate();
    hub.pair_device(key.node_id());
    let client = DeviceClient::new(device_endpoint(&key).await, hub.hub_addr(), options);
    (key, client)
}

/// The NodeId of `endpoint` as the protocol type.
pub fn node_id(endpoint: &Endpoint) -> EndpointKey {
    EndpointKey::from_bytes(*endpoint.id().as_bytes())
}

/// 32 bytes that are not the encoding of a curve point, and so no NodeId: about half of all byte strings are not.
pub fn not_a_key() -> EndpointKey {
    let bytes = (0u8..=255)
        .map(|byte| [byte; 32])
        .find(|bytes| iroh::PublicKey::from_bytes(bytes).is_err())
        .expect("some repeated byte is not a curve point");
    EndpointKey::from_bytes(bytes)
}

/// What the fake hub does with one `p2pc/pair/1` connection.
#[derive(Debug, Clone)]
pub enum PairStep {
    /// Reads the `Pair`, makes the NodeId that sent it a live device and answers `Paired`, as the hub does with a
    /// valid ticket.
    Accept,
    /// Reads the `Pair` and answers with this message, then closes, as the hub does.
    Answer(PairResponse),
    /// Closes the connection at once with no detail, as a hub over its connection limits does.
    CloseNoDetail,
    /// Reads the `Pair` and never answers.
    Silent,
    /// Reads the `Pair` and answers with these raw bytes instead of a frame.
    Raw(Vec<u8>),
}

/// One `Pair` the fake hub received.
#[derive(Debug, Clone)]
pub struct SeenPair {
    /// The NodeId that connected.
    pub node_id: EndpointKey,
    /// The message, or `None` when the frame did not decode.
    pub request: Option<PairRequest>,
}

/// One HTTP request the fake hub received on a `p2pc/device/1` stream.
#[derive(Debug, Clone)]
pub struct Recorded {
    /// The NodeId of the device that sent it.
    pub node_id: EndpointKey,
    /// The method, for example `GET`.
    pub method: String,
    /// The path, without the query.
    pub path: String,
    /// The query, without the `?`.
    pub query: Option<String>,
    /// The headers, names in lowercase.
    pub headers: Vec<(String, String)>,
    /// The whole body.
    pub body: Vec<u8>,
}

impl Recorded {
    /// The first value of the header `name` (lowercase).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }

    /// The method and the path, for example `GET /v1/server`.
    pub fn route(&self) -> String {
        format!("{} {}", self.method, self.path)
    }
}

/// What the fake hub answers to one request.
#[derive(Debug)]
pub enum Reply {
    /// A complete response.
    Full {
        /// The status code.
        status: u16,
        /// The headers.
        headers: Vec<(String, String)>,
        /// The body.
        body: Vec<u8>,
    },
    /// A response whose body is what the test sends through the channel. It ends when the sender is dropped.
    Stream {
        /// The status code.
        status: u16,
        /// The pieces of the body.
        chunks: mpsc::Receiver<Bytes>,
    },
    /// No answer at all.
    Hang,
    /// The hub's own answer, but only once the test opens the gate.
    Wait(oneshot::Receiver<()>),
    /// `101 Switching Protocols`, and then every byte the device sends comes back.
    UpgradeEcho,
    /// The same, but only once the test opens the gate: a hub that takes its time over a port.
    UpgradeEchoAfter(oneshot::Receiver<()>),
}

impl Reply {
    /// A JSON response.
    pub fn json(status: u16, value: &impl serde::Serialize) -> Self {
        Self::Full {
            status,
            headers: vec![("content-type".to_string(), "application/json".to_string())],
            body: serde_json::to_vec(value).expect("a serializable value"),
        }
    }

    /// An error in the hub's format (`application/problem+json`) with this `code`.
    pub fn problem(status: u16, code: &str) -> Self {
        Self::Full {
            status,
            headers: vec![("content-type".to_string(), "application/problem+json".to_string())],
            body: serde_json::to_vec(&Problem::new(status, code, "A test error")).expect("a serializable value"),
        }
    }

    /// A response with these bytes as its body.
    pub fn bytes(status: u16, body: impl Into<Vec<u8>>) -> Self {
        Self::Full {
            status,
            headers: Vec::new(),
            body: body.into(),
        }
    }
}

/// Decides the answer to a request. `None` leaves it to the fake hub's own routes: `GET /v1/server`, the join
/// requests, and `404` for everything else.
type Handler = dyn Fn(&Recorded) -> Option<Reply> + Send + Sync;

/// A join request as the fake hub keeps it (§5.4 steps 3 to 6).
#[derive(Debug, Clone)]
pub struct JoinRecord {
    /// Its ID.
    pub id: JoinRequestId,
    /// The NodeId of the device that opened it.
    pub requested_by: EndpointKey,
    /// What that device sent.
    pub request: CreateJoinRequest,
    /// The nonce the hub drew for it.
    pub hub_nonce: HubNonce,
    /// Its state.
    pub state: JoinRequestState,
    /// The join token the hub minted for it, once it is delivered.
    pub join_token: Option<JoinToken>,
    device: DeviceId,
    created_at: OffsetDateTime,
}

impl JoinRecord {
    /// The request as `GET /v1/nodes/join-requests/{id}` shows it.
    fn info(&self) -> JoinRequestInfo {
        JoinRequestInfo {
            id: self.id,
            requested_by: Principal::Device(self.device),
            listener_node_id: self.request.listener_node_id.clone(),
            iroh_node_id: self.request.iroh_node_id.clone(),
            approval_phrase: None,
            state: self.state,
            created_at: self.created_at,
            expires_at: self.created_at + INVITE_TTL,
        }
    }
}

#[derive(Default)]
struct Shared {
    pair_script: Mutex<VecDeque<PairStep>>,
    pair_seen: Mutex<Vec<SeenPair>>,
    /// How many `p2pc/pair/1` connections were accepted: what a test waits on.
    pair_connections: watch::Sender<usize>,
    /// The NodeIds that are live devices.
    paired: Mutex<HashSet<EndpointKey>>,
    /// The device connections that passed the check.
    live: Mutex<Vec<(EndpointKey, Connection)>>,
    device_connections: AtomicUsize,
    /// How many of the next device connections to close with no detail.
    close_no_detail: AtomicUsize,
    /// How many of the next device streams to refuse.
    refuse_streams: AtomicUsize,
    handler: Mutex<Option<Arc<Handler>>>,
    requests: Mutex<Vec<Recorded>>,
    /// How many requests were received: what a test waits on.
    received: watch::Sender<usize>,
    /// How many of the next requests the hub handles and then never answers.
    lose_answers: AtomicUsize,
    /// The relay list that `GET /v1/server` reports.
    relays: Mutex<Vec<Url>>,
    /// The name that `GET /v1/server` reports.
    hub_name: Mutex<Option<String>>,
    /// What the service behind the next device stream says first, if that stream is to be a port that speaks first.
    greeting: Mutex<Option<Vec<u8>>>,
    join_requests: Mutex<Vec<JoinRecord>>,
    /// The join token the hub hands out instead of one of its own, if a test set one.
    forced_token: Mutex<Option<JoinToken>>,
}

impl Shared {
    /// The next scripted step. The last one repeats.
    fn next_pair_step(&self) -> PairStep {
        let mut script = self.pair_script.lock().expect("lock");
        if script.len() > 1 {
            script.pop_front().expect("not empty")
        } else {
            script.front().cloned().unwrap_or(PairStep::CloseNoDetail)
        }
    }
}

/// A running fake hub. It stops when dropped.
pub struct FakeHub {
    endpoint: Endpoint,
    shared: Arc<Shared>,
    accept: tokio::task::JoinHandle<()>,
}

impl Drop for FakeHub {
    fn drop(&mut self) {
        self.accept.abort();
    }
}

impl FakeHub {
    /// Starts a fake hub on loopback.
    pub async fn start() -> Self {
        let endpoint = loopback_endpoint(
            SecretKey::generate(),
            vec![PROTOCOL_ALPN_PAIR.to_vec(), PROTOCOL_ALPN_DEVICE.to_vec()],
        )
        .await;
        let shared = Arc::new(Shared::default());
        *shared.relays.lock().expect("lock") = vec![test_relay()];
        *shared.hub_name.lock().expect("lock") = Some("Test cloud".to_string());
        let accept = tokio::spawn(accept_loop(endpoint.clone(), Arc::clone(&shared)));
        Self {
            endpoint,
            shared,
            accept,
        }
    }

    /// The hub's NodeId.
    pub fn node_id(&self) -> EndpointKey {
        node_id(&self.endpoint)
    }

    /// Its loopback sockets: the direct addresses a test device needs, since there is no relay.
    pub fn direct_addrs(&self) -> Vec<SocketAddr> {
        self.endpoint.bound_sockets()
    }

    /// A pairing ticket for this hub that expires `ttl_s` seconds after `now`.
    pub fn ticket_at(&self, now: OffsetDateTime, ttl_s: i64) -> PairingTicket {
        PairingTicket::generate(self.node_id(), vec![test_relay()], time::Duration::seconds(ttl_s), now)
            .expect("a valid test ticket")
    }

    /// A pairing ticket for this hub, valid for 10 minutes from now.
    pub fn ticket(&self) -> PairingTicket {
        self.ticket_at(OffsetDateTime::now_utc(), 600)
    }

    /// Scripts the next `p2pc/pair/1` connections, in order. The last step repeats.
    pub fn script_pair(&self, steps: impl IntoIterator<Item = PairStep>) {
        *self.shared.pair_script.lock().expect("lock") = steps.into_iter().collect();
    }

    /// Every `Pair` received so far, oldest first.
    pub fn pair_requests(&self) -> Vec<SeenPair> {
        self.shared.pair_seen.lock().expect("lock").clone()
    }

    /// How many `p2pc/pair/1` connections were accepted.
    pub fn pair_connections(&self) -> usize {
        *self.shared.pair_connections.borrow()
    }

    /// Waits until at least `n` `p2pc/pair/1` connections were accepted.
    pub async fn pair_connected(&self, n: usize) {
        let mut connections = self.shared.pair_connections.subscribe();
        connections
            .wait_for(|count| *count >= n)
            .await
            .expect("the hub is running");
    }

    /// Stops the hub and closes its endpoint: from then on nothing answers on its addresses.
    pub async fn shutdown(self) {
        self.accept.abort();
        self.endpoint.close().await;
    }

    /// What a paired device has stored about this hub: its NodeId and the relay of its ticket, plus the loopback
    /// sockets that stand in for the relay in the tests.
    pub fn hub_addr(&self) -> HubAddr {
        HubAddr::new(self.node_id(), vec![test_relay()]).with_direct_addrs(self.direct_addrs())
    }

    /// Makes `node_id` a live device.
    pub fn pair_device(&self, node_id: EndpointKey) {
        self.shared.paired.lock().expect("lock").insert(node_id);
    }

    /// Revokes the device `node_id`: it is no longer live, and its connections are closed with `not_paired`, as the
    /// hub's liveness sweep does (§5.5).
    pub fn revoke_device(&self, node_id: EndpointKey) {
        self.shared.paired.lock().expect("lock").remove(&node_id);
        let mut live = self.shared.live.lock().expect("lock");
        for (_, conn) in live.iter().filter(|(id, _)| *id == node_id) {
            conn.close(VarInt::from_u32(CLOSE_NOT_PAIRED), NOT_PAIRED.as_bytes());
        }
        live.retain(|(id, _)| *id != node_id);
    }

    /// Closes every device connection with no detail, as a hub that restarts does.
    pub fn drop_device_connections(&self) {
        for (_, conn) in self.shared.live.lock().expect("lock").drain(..) {
            conn.close(VarInt::from_u32(CLOSE_BY_SERVER), b"");
        }
    }

    /// Closes the next `n` device connections with no detail right after the handshake, as a hub over its limits
    /// does (§6.3).
    pub fn close_next_device_connections(&self, n: usize) {
        self.shared.close_no_detail.store(n, Ordering::SeqCst);
    }

    /// Refuses the next `n` device streams, as a hub over its stream budget does (§6.3).
    pub fn refuse_streams(&self, n: usize) {
        self.shared.refuse_streams.store(n, Ordering::SeqCst);
    }

    /// Sets what the hub answers. A request for which `handler` gives `None` gets the hub's own answer:
    /// `GET /v1/server`, and `404` for everything else.
    pub fn on_request(&self, handler: impl Fn(&Recorded) -> Option<Reply> + Send + Sync + 'static) {
        *self.shared.handler.lock().expect("lock") = Some(Arc::new(handler));
    }

    /// The relay list that `GET /v1/server` reports from now on.
    pub fn set_relays(&self, relays: Vec<Url>) {
        *self.shared.relays.lock().expect("lock") = relays;
    }

    /// Every request received so far, oldest first.
    pub fn requests(&self) -> Vec<Recorded> {
        self.shared.requests.lock().expect("lock").clone()
    }

    /// The requests received so far for `route`, for example `GET /v1/server`.
    pub fn requests_to(&self, route: &str) -> Vec<Recorded> {
        self.requests().into_iter().filter(|r| r.route() == route).collect()
    }

    /// Waits until at least `n` requests for `route` were received.
    pub async fn received(&self, route: &str, n: usize) {
        let mut received = self.shared.received.subscribe();
        while self.requests_to(route).len() < n {
            received.changed().await.expect("the hub is running");
        }
    }

    /// Makes the hub handle the next `n` requests and never answer them: answers that are lost on their way.
    pub fn lose_answers(&self, n: usize) {
        self.shared.lose_answers.store(n, Ordering::SeqCst);
    }

    /// The name that `GET /v1/server` reports from now on. `None` is a hub that was never named.
    pub fn set_hub_name(&self, name: Option<&str>) {
        *self.shared.hub_name.lock().expect("lock") = name.map(str::to_string);
    }

    /// Every join request opened so far, oldest first.
    pub fn join_requests(&self) -> Vec<JoinRecord> {
        self.shared.join_requests.lock().expect("lock").clone()
    }

    /// The join request `id`.
    pub fn join_request(&self, id: JoinRequestId) -> JoinRecord {
        self.join_requests()
            .into_iter()
            .find(|record| record.id == id)
            .expect("a join request with that ID")
    }

    /// Puts the join request `id` in `state`, as an approval or a rejection on the hub PC, or the expiry sweep, does.
    pub fn set_join_request_state(&self, id: JoinRequestId, state: JoinRequestState) {
        let mut requests = self.shared.join_requests.lock().expect("lock");
        let record = requests
            .iter_mut()
            .find(|record| record.id == id)
            .expect("a join request with that ID");
        record.state = state;
    }

    /// Makes the hub hand out `token` for the next approved join request instead of one of its own.
    pub fn hand_out_join_token(&self, token: JoinToken) {
        *self.shared.forced_token.lock().expect("lock") = Some(token);
    }

    /// Makes the next device stream a port whose service speaks first: the hub answers the request on it with `101`
    /// and `greeting` in one write, as a hub does when the service's first bytes are already there, and then every
    /// byte the device sends comes back.
    pub fn next_stream_is_a_port_that_greets(&self, greeting: &[u8]) {
        *self.shared.greeting.lock().expect("lock") = Some(greeting.to_vec());
    }

    /// How many `p2pc/device/1` connections completed their handshake, whatever the hub then did with them.
    pub fn device_connections(&self) -> usize {
        self.shared.device_connections.load(Ordering::SeqCst)
    }

    /// Waits until every device connection that passed the check has ended, and gives how they ended.
    pub async fn device_connections_ended(&self) -> Vec<ConnectionError> {
        let live: Vec<Connection> = self
            .shared
            .live
            .lock()
            .expect("lock")
            .iter()
            .map(|(_, conn)| conn.clone())
            .collect();
        let mut ends = Vec::new();
        for conn in live {
            ends.push(conn.closed().await);
        }
        ends
    }
}

async fn accept_loop(endpoint: Endpoint, shared: Arc<Shared>) {
    let hub = node_id(&endpoint);
    while let Some(incoming) = endpoint.accept().await {
        let shared = Arc::clone(&shared);
        tokio::spawn(async move {
            let Ok(conn) = incoming.await else { return };
            if conn.alpn() == PROTOCOL_ALPN_PAIR {
                serve_pair(conn, &shared).await;
            } else if conn.alpn() == PROTOCOL_ALPN_DEVICE {
                serve_device(conn, shared, hub).await;
            }
        });
    }
}

/// Takes one from a counter of scripted events, if any is left.
fn take_one(counter: &AtomicUsize) -> bool {
    counter
        .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
        .is_ok()
}

/// One `p2pc/device/1` connection: the device check right after the handshake, then one HTTP/1.1 connection per
/// stream (§6.3).
async fn serve_device(conn: Connection, shared: Arc<Shared>, hub: EndpointKey) {
    shared.device_connections.fetch_add(1, Ordering::SeqCst);
    let device = EndpointKey::from_bytes(*conn.remote_id().as_bytes());
    if take_one(&shared.close_no_detail) {
        conn.close(VarInt::from_u32(CLOSE_BY_SERVER), b"");
        return;
    }
    if !shared.paired.lock().expect("lock").contains(&device) {
        conn.close(VarInt::from_u32(CLOSE_NOT_PAIRED), NOT_PAIRED.as_bytes());
        return;
    }
    shared.live.lock().expect("lock").push((device, conn.clone()));
    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
        if take_one(&shared.refuse_streams) {
            let _ = send.reset(VarInt::from_u32(STREAM_REFUSED));
            let _ = recv.stop(VarInt::from_u32(STREAM_REFUSED));
            continue;
        }
        tokio::spawn(serve_stream(send, recv, Arc::clone(&shared), device, hub));
    }
}

/// One stream: an HTTP/1.1 connection that the device may half-close, as the hub's.
async fn serve_stream(send: SendStream, recv: RecvStream, shared: Arc<Shared>, device: EndpointKey, hub: EndpointKey) {
    let greeting = shared.greeting.lock().expect("lock").take();
    if let Some(greeting) = greeting {
        return serve_greeting_port(send, recv, &greeting).await;
    }
    let io = TokioIo::new(tokio::io::join(recv, send));
    let service = hyper::service::service_fn(move |request| {
        let shared = Arc::clone(&shared);
        async move { Ok::<_, Infallible>(answer(request, &shared, device, hub).await) }
    });
    let _ = hyper::server::conn::http1::Builder::new()
        .half_close(true)
        .serve_connection(io, service)
        .with_upgrades()
        .await;
}

/// A port whose service speaks first, served without an HTTP library so that the `101` and the service's first
/// bytes leave in one write and reach the device together.
async fn serve_greeting_port(mut send: SendStream, mut recv: RecvStream, greeting: &[u8]) {
    let mut head = Vec::new();
    let mut buffer = [0u8; 4096];
    while !head.windows(4).any(|window| window == b"\r\n\r\n") {
        match recv.read(&mut buffer).await {
            Ok(Some(n)) if head.len() + n <= 16 * 1024 => head.extend_from_slice(&buffer[..n]),
            _ => return,
        }
    }
    let mut answer =
        b"HTTP/1.1 101 Switching Protocols\r\nconnection: Upgrade\r\nupgrade: p2pc-port/1\r\n\r\n".to_vec();
    answer.extend_from_slice(greeting);
    if send.write_all(&answer).await.is_err() {
        return;
    }
    while let Ok(Some(n)) = recv.read(&mut buffer).await {
        if send.write_all(&buffer[..n]).await.is_err() {
            return;
        }
    }
    let _ = send.finish();
}

type ReplyBody = http_body_util::combinators::BoxBody<Bytes, Infallible>;

async fn answer(
    mut request: hyper::Request<Incoming>,
    shared: &Shared,
    device: EndpointKey,
    hub: EndpointKey,
) -> hyper::Response<ReplyBody> {
    let on_upgrade = hyper::upgrade::on(&mut request);
    let (parts, body) = request.into_parts();
    let body = Limited::new(body, 64 * 1024 * 1024)
        .collect()
        .await
        .map(|collected| collected.to_bytes().to_vec())
        .unwrap_or_default();
    let recorded = Recorded {
        node_id: device,
        method: parts.method.to_string(),
        path: parts.uri.path().to_string(),
        query: parts.uri.query().map(str::to_string),
        headers: parts
            .headers
            .iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_string(),
                    String::from_utf8_lossy(value.as_bytes()).into_owned(),
                )
            })
            .collect(),
        body,
    };
    shared.requests.lock().expect("lock").push(recorded.clone());
    shared.received.send_modify(|count| *count += 1);
    let handler = shared.handler.lock().expect("lock").clone();
    let mut reply = handler
        .and_then(|handler| handler(&recorded))
        .unwrap_or_else(|| own_reply(&recorded, shared, hub));
    if let Reply::Wait(gate) = reply {
        let _ = gate.await;
        reply = own_reply(&recorded, shared, hub);
    }
    if let Reply::UpgradeEchoAfter(gate) = reply {
        let _ = gate.await;
        reply = Reply::UpgradeEcho;
    }
    if take_one(&shared.lose_answers) {
        // The request did what it does on the hub; its answer never reaches the device.
        reply = Reply::Hang;
    }
    match reply {
        Reply::Full { status, headers, body } => {
            let mut response = hyper::Response::builder().status(status);
            for (name, value) in headers {
                response = response.header(name, value);
            }
            response
                .body(Full::new(Bytes::from(body)).boxed())
                .expect("a valid response")
        }
        Reply::Stream { status, chunks } => hyper::Response::builder()
            .status(status)
            .body(ChannelBody(chunks).boxed())
            .expect("a valid response"),
        Reply::Hang | Reply::Wait(_) | Reply::UpgradeEchoAfter(_) => std::future::pending().await,
        Reply::UpgradeEcho => {
            tokio::spawn(async move {
                let Ok(upgraded) = on_upgrade.await else { return };
                let (mut read, mut write) = tokio::io::split(TokioIo::new(upgraded));
                let mut buffer = [0u8; 4096];
                while let Ok(n) = read.read(&mut buffer).await {
                    if n == 0 || write.write_all(&buffer[..n]).await.is_err() {
                        break;
                    }
                }
                let _ = write.shutdown().await;
            });
            hyper::Response::builder()
                .status(101)
                .header("connection", "Upgrade")
                .header("upgrade", "p2pc-port/1")
                .body(Full::new(Bytes::new()).boxed())
                .expect("a valid response")
        }
    }
}

/// The fake hub's own routes.
fn own_reply(recorded: &Recorded, shared: &Shared, hub: EndpointKey) -> Reply {
    if recorded.route() == "GET /v1/server" {
        let relays = shared.relays.lock().expect("lock").clone();
        let mut info = ServerInfo::new(ServerAddress::new(hub.to_string(), relays), "0.2.0");
        info.api_version = 2;
        info.hub_name = shared.hub_name.lock().expect("lock").clone();
        Reply::json(200, &info)
    } else {
        join_request_reply(recorded, shared, hub).unwrap_or_else(|| Reply::problem(404, "not_found"))
    }
}

/// The body of `POST /v1/nodes/join-requests/{id}/reveal`, with the nonce as the type that checks its form.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Reveal {
    listener_nonce: ListenerNonce,
}

/// The join request routes (§7.3), as the hub answers the device that opened the request.
fn join_request_reply(recorded: &Recorded, shared: &Shared, hub: EndpointKey) -> Option<Reply> {
    let rest = recorded.path.strip_prefix("/v1/nodes/join-requests")?;
    let closed = || Reply::problem(409, "join_request_closed");
    let now = OffsetDateTime::now_utc();
    let mut requests = shared.join_requests.lock().expect("lock");
    if rest.is_empty() {
        if recorded.method != "POST" {
            return None;
        }
        let Ok(request) = serde_json::from_slice::<CreateJoinRequest>(&recorded.body) else {
            return Some(Reply::problem(422, "invalid_join_request"));
        };
        let record = JoinRecord {
            id: JoinRequestId::generate(),
            requested_by: recorded.node_id,
            request,
            hub_nonce: HubNonce::generate(),
            state: JoinRequestState::AwaitingReveal,
            join_token: None,
            device: DeviceId::generate(),
            created_at: now,
        };
        let created = JoinRequestCreated {
            id: record.id,
            expires_at: now + INVITE_TTL,
            hub_nonce: record.hub_nonce.to_string(),
        };
        requests.push(record);
        return Some(Reply::json(201, &created));
    }
    let (id, action) = match rest.strip_prefix('/')?.split_once('/') {
        Some((id, action)) => (id, Some(action)),
        None => (rest.strip_prefix('/')?, None),
    };
    // Only the device that opened a request sees it.
    let Some(record) = requests
        .iter_mut()
        .find(|record| record.id.to_string() == id && record.requested_by == recorded.node_id)
    else {
        return Some(Reply::problem(404, "not_found"));
    };
    Some(match (recorded.method.as_str(), action) {
        ("GET", None) => Reply::json(200, &record.info()),
        ("DELETE", None) => match record.state {
            JoinRequestState::AwaitingReveal | JoinRequestState::Pending | JoinRequestState::Rejected => {
                record.state = JoinRequestState::Rejected;
                Reply::bytes(204, Vec::new())
            }
            _ => closed(),
        },
        ("POST", Some("reveal")) => {
            let Ok(reveal) = serde_json::from_slice::<Reveal>(&recorded.body) else {
                return Some(Reply::problem(422, "invalid_request"));
            };
            let commitment: ListenerCommitment =
                serde_json::from_value(serde_json::Value::String(record.request.listener_commitment.clone()))
                    .expect("a commitment the hub accepted");
            if record.state != JoinRequestState::AwaitingReveal {
                closed()
            } else if commitment.verify(&reveal.listener_nonce) {
                record.state = JoinRequestState::Pending;
                Reply::json(200, &record.info())
            } else {
                record.state = JoinRequestState::Rejected;
                closed()
            }
        }
        ("POST", Some("token")) => {
            if record.state != JoinRequestState::Approved {
                return Some(closed());
            }
            let join_token = shared.forced_token.lock().expect("lock").take().unwrap_or_else(|| {
                let relays = shared.relays.lock().expect("lock").clone();
                JoinToken::generate(hub.to_string(), relays, INVITE_TTL, now).expect("a valid test token")
            });
            record.state = JoinRequestState::Delivered;
            record.join_token = Some(join_token.clone());
            let expires_at = join_token.expires_at;
            Reply::json(200, &JoinRequestToken { join_token, expires_at })
        }
        _ => return None,
    })
}

/// A body fed by a channel: the fake hub's streamed responses, and a test's slow upload. It ends when the sender is
/// dropped.
pub struct ChannelBody(pub mpsc::Receiver<Bytes>);

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        self.0
            .poll_recv(cx)
            .map(|chunk| chunk.map(|bytes| Ok(Frame::data(bytes))))
    }
}

/// How long the fake hub waits for the device to take its answer before it closes, as the hub does.
const FINAL_MESSAGE_GRACE: Duration = Duration::from_secs(2);

async fn serve_pair(conn: Connection, shared: &Shared) {
    shared.pair_connections.send_modify(|count| *count += 1);
    let step = shared.next_pair_step();
    if matches!(step, PairStep::CloseNoDetail) {
        conn.close(0u32.into(), b"");
        return;
    }
    let Ok((mut send, mut recv)) = conn.accept_bi().await else {
        return;
    };
    let request = read_frame_with_limit::<PairRequest, _>(&mut recv, PAIR_MAX_FRAME_LEN)
        .await
        .ok()
        .flatten();
    shared.pair_seen.lock().expect("lock").push(SeenPair {
        node_id: EndpointKey::from_bytes(*conn.remote_id().as_bytes()),
        request,
    });
    match step {
        PairStep::Accept => {
            let device = EndpointKey::from_bytes(*conn.remote_id().as_bytes());
            shared.paired.lock().expect("lock").insert(device);
            let response = PairResponse::Paired {
                device_id: DeviceId::generate().to_string(),
                hub_name: "Test cloud".to_string(),
                account_id: AccountId::generate(),
                scopes: vec![Scope::NodesInvite],
                server_version: "0.2.0".to_string(),
                api_version: 2,
            };
            let _ = write_frame(&mut send, &response).await;
        }
        PairStep::Answer(response) => {
            let _ = write_frame(&mut send, &response).await;
        }
        PairStep::Raw(bytes) => {
            let _ = send.write_all(&bytes).await;
        }
        PairStep::Silent => {
            // Keep the stream open until the device gives up.
            conn.closed().await;
            return;
        }
        PairStep::CloseNoDetail => return,
    }
    let _ = send.finish();
    let _ = tokio::time::timeout(FINAL_MESSAGE_GRACE, send.stopped()).await;
    conn.close(0u32.into(), b"");
}
