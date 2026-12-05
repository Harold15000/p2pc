// SPDX-License-Identifier: Apache-2.0

//! Tests of the invite listener. Its exchanges run for real (iroh, one frame each way) between endpoints on loopback
//! with relays disabled, since no relay runs here; its own relay-only endpoint is bound against a "relay" on loopback
//! that accepts TCP connections and never answers, so nothing leaves the machine.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::sync::mpsc as std_mpsc;

use iroh::endpoint::ConnectionError;
use iroh::{EndpointAddr, RelayMode};
use p2pc_proto::invite::{
    HubNonce, INVITE_FAILURES_PER_NODE_PER_MINUTE, INVITE_TTL, Invite, InviteCode, InviteErrorCode, InviteRequest,
    InviteResponse, ListenerNonce,
};
use p2pc_proto::net::{IfAddr, SelectedAddr};
use p2pc_proto::protocol::{read_frame_with_limit, write_frame};
use time::OffsetDateTime;
use url::Url;

use super::*;

/// The longest one step may take: on loopback a dial and an exchange take milliseconds.
const STEP: Duration = Duration::from_secs(20);

/// The hub the phone's join request went to.
const HUB: u8 = 0x11;

fn key(byte: u8) -> EndpointKey {
    EndpointKey::from_bytes([byte; 32])
}

fn relay() -> Url {
    Url::parse("https://relay.example.invalid/").unwrap()
}

fn token_for(hub: EndpointKey) -> JoinToken {
    JoinToken::generate(hub.to_string(), vec![relay()], INVITE_TTL, OffsetDateTime::now_utc()).unwrap()
}

fn refused(code: InviteErrorCode) -> Option<InviteResponse> {
    Some(InviteResponse::InviteError { code })
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

/// An endpoint on loopback with relays disabled.
async fn loopback_endpoint(alpns: Vec<Vec<u8>>, limits: Option<PeerLimits>) -> Endpoint {
    let spec = BindSpec {
        relay_mode: RelayMode::Disabled,
        addrs: vec![SelectedAddr::new(IfAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8), "lo")],
        port: 0,
        alpns,
        limits,
    };
    p2pc_net::bind_endpoint(SecretKey::generate(), &spec).await.unwrap()
}

/// A listener on loopback, with the invite it serves.
struct Bench {
    listener: Listener,
    /// The listener's endpoint, to see that it closed.
    endpoint: Endpoint,
    addr: EndpointAddr,
    code: InviteCode,
    nonce: ListenerNonce,
    runtime: tokio::runtime::Runtime,
}

fn bench_with(limits: Limits, lifetime: Duration) -> Bench {
    let runtime = runtime();
    let endpoint = runtime.block_on(loopback_endpoint(
        vec![PROTOCOL_ALPN_INVITE.to_vec()],
        Some(PEER_LIMITS),
    ));
    let nonce = ListenerNonce::generate();
    let listener_key = EndpointKey::from_bytes(*endpoint.id().as_bytes());
    let invite = Invite::generate(
        listener_key,
        key(0x32),
        vec![relay()],
        &nonce,
        OffsetDateTime::now_utc(),
    )
    .unwrap();
    let addr = endpoint
        .bound_sockets()
        .into_iter()
        .fold(EndpointAddr::new(endpoint.id()), EndpointAddr::with_ip_addr);
    let rules = Rules::new(invite.clone(), nonce.clone());
    let listener = Listener::serve(runtime.handle(), endpoint.clone(), rules, limits, lifetime);
    assert_eq!(listener.node_id(), listener_key);
    Bench {
        listener,
        endpoint,
        addr,
        code: invite.code,
        nonce,
        runtime,
    }
}

fn bench() -> Bench {
    bench_with(Limits::SPEC, INVITE_TTL.unsigned_abs())
}

/// A phone: an endpoint of its own on loopback.
struct Phone {
    endpoint: Endpoint,
}

impl Phone {
    fn node_id(&self) -> EndpointKey {
        EndpointKey::from_bytes(*self.endpoint.id().as_bytes())
    }

    /// One exchange on a new connection, as the phone makes them: `None` when the listener closes with no answer.
    async fn ask(&self, to: &EndpointAddr, request: &InviteRequest) -> Option<InviteResponse> {
        let mut frame = Vec::new();
        write_frame(&mut frame, request).await.unwrap();
        self.ask_raw(to, &frame).await
    }

    /// `bytes` as the one message of a new connection.
    async fn ask_raw(&self, to: &EndpointAddr, bytes: &[u8]) -> Option<InviteResponse> {
        let conn = self.hold(to).await?;
        let answer = async {
            let (mut send, mut recv) = conn.open_bi().await.ok()?;
            send.write_all(bytes).await.ok()?;
            send.finish().ok()?;
            read_frame_with_limit::<InviteResponse, _>(&mut recv, INVITE_MAX_FRAME_LEN)
                .await
                .ok()?
        }
        .await;
        conn.close(0u32.into(), b"");
        answer
    }

    /// A connection that sends nothing.
    async fn hold(&self, to: &EndpointAddr) -> Option<Connection> {
        self.endpoint.connect(to.clone(), PROTOCOL_ALPN_INVITE).await.ok()
    }
}

impl Bench {
    fn run<F: Future>(&self, future: F) -> F::Output {
        self.runtime
            .block_on(async { tokio::time::timeout(STEP, future).await.expect("in time") })
    }

    fn phone(&self) -> Phone {
        Phone {
            endpoint: self.runtime.block_on(loopback_endpoint(Vec::new(), None)),
        }
    }

    fn ask(&self, phone: &Phone, request: &InviteRequest) -> Option<InviteResponse> {
        self.run(phone.ask(&self.addr, request))
    }

    fn open(&self) -> InviteRequest {
        InviteRequest::InviteOpen {
            code: self.code.clone(),
            hub_node_id: key(HUB),
            hub_nonce: HubNonce::from_bytes([1; 32]),
        }
    }

    fn invite_with(&self, join_token: JoinToken) -> InviteRequest {
        InviteRequest::Invite {
            code: self.code.clone(),
            join_token,
            hub_name: "My cloud".to_owned(),
        }
    }

    fn reveal(&self) -> Option<InviteResponse> {
        Some(InviteResponse::InviteReveal {
            listener_nonce: self.nonce.clone(),
        })
    }

    fn closed(&self) -> Closed {
        self.run(self.listener.closed())
    }
}

#[test]
fn the_bound_phone_opens_the_invite_then_hands_over_its_token_and_the_listener_closes() {
    let b = bench();
    let phone = b.phone();
    assert_eq!(b.listener.heard(), Heard::default());
    assert_eq!(b.ask(&phone, &b.open()), b.reveal());
    let opened = b.listener.heard().opened.expect("opened");
    assert_eq!((opened.phone, opened.hub), (phone.node_id(), key(HUB)));
    assert_eq!(b.listener.take_join_token(), None);

    let token = token_for(key(HUB));
    assert_eq!(
        b.ask(&phone, &b.invite_with(token.clone())),
        Some(InviteResponse::InviteAck {})
    );
    assert_eq!(b.listener.heard().hub_name.as_deref(), Some("My cloud"));
    // §6.2: no new connection after the accepted `Invite`: the endpoint closes.
    assert_eq!(b.closed(), Closed::Used);
    assert!(b.endpoint.is_closed());
    assert_eq!(b.listener.heard().closed, Some(Closed::Used));
    // The token is taken once.
    assert_eq!(b.listener.take_join_token(), Some(token));
    assert_eq!(b.listener.take_join_token(), None);
}

#[test]
fn a_second_phone_gets_already_open_once_the_first_opened_the_invite() {
    let b = bench();
    let (phone, other) = (b.phone(), b.phone());
    assert_eq!(b.ask(&phone, &b.open()), b.reveal());
    assert_eq!(b.ask(&other, &b.open()), refused(InviteErrorCode::AlreadyOpen));
    assert_eq!(
        b.ask(&other, &b.invite_with(token_for(key(HUB)))),
        refused(InviteErrorCode::AlreadyOpen)
    );
    assert_eq!(b.listener.heard().opened.map(|o| o.phone), Some(phone.node_id()));
    assert_eq!(b.listener.heard().hub_name, None);
    assert_eq!(b.listener.take_join_token(), None);
}

#[test]
fn a_join_token_for_another_hub_gets_hub_mismatch_and_closes_the_listener() {
    let b = bench();
    let phone = b.phone();
    assert_eq!(b.ask(&phone, &b.open()), b.reveal());
    assert_eq!(
        b.ask(&phone, &b.invite_with(token_for(key(0x12)))),
        refused(InviteErrorCode::HubMismatch)
    );
    assert_eq!(b.closed(), Closed::HubMismatch);
    assert!(b.endpoint.is_closed());
    assert_eq!(b.listener.heard().hub_name, None);
    assert_eq!(b.listener.take_join_token(), None);
}

/// §6.2: at most 8 connections at once; beyond, a new connection closes with no detail.
#[test]
fn beyond_eight_connections_a_new_one_closes_with_no_detail() {
    let b = bench();
    let holders: Vec<(Phone, Connection)> = (0..Limits::SPEC.connections)
        .map(|_| {
            let phone = b.phone();
            let conn = b.run(phone.hold(&b.addr)).expect("a connection within the limit");
            (phone, conn)
        })
        .collect();
    let phone = b.phone();
    assert_eq!(b.ask(&phone, &b.open()), None);
    assert_eq!(b.listener.heard().opened, None);
    assert_eq!(holders.len(), 8);
}

/// §6.2: one message per connection within 10 s (here 1 s); a connection that sends nothing is closed, and its slot
/// is free again.
#[test]
fn a_connection_that_sends_nothing_is_closed_at_the_deadline() {
    let limits = Limits {
        connections: 1,
        deadline: Duration::from_secs(1),
        ..Limits::SPEC
    };
    let b = bench_with(limits, INVITE_TTL.unsigned_abs());
    let phone = b.phone();
    let conn = b.run(phone.hold(&b.addr)).expect("connected");
    let reason = b.run(conn.closed());
    assert!(matches!(reason, ConnectionError::ApplicationClosed(_)), "{reason:?}");
    assert_eq!(b.ask(&phone, &b.open()), b.reveal());
}

/// §6.2: frames of at most 4 KiB.
#[test]
fn a_frame_over_4_kib_is_closed_with_no_answer_and_one_of_4_kib_is_read() {
    let b = bench();
    let phone = b.phone();
    let mut message = serde_json::to_vec(&b.open()).unwrap();
    let limit = usize::try_from(INVITE_MAX_FRAME_LEN).unwrap();
    // JSON allows trailing white space: the same message, made exactly as long as the limit, then one byte more.
    message.resize(limit, b' ');
    let frame = |body: &[u8]| {
        let mut frame = u32::try_from(body.len()).unwrap().to_be_bytes().to_vec();
        frame.extend_from_slice(body);
        frame
    };
    let mut over = message.clone();
    over.push(b' ');
    assert_eq!(b.run(phone.ask_raw(&b.addr, &frame(&over))), None);
    assert_eq!(b.listener.heard().opened, None);
    assert_eq!(b.run(phone.ask_raw(&b.addr, &frame(&message))), b.reveal());
}

/// §6.2: a NodeId over its own failure limit (5 `invalid_code` a minute) is refused when it connects, whatever it
/// sends then; other NodeIds are not concerned.
#[test]
fn a_node_id_over_its_failure_limit_is_refused_when_it_connects() {
    let b = bench();
    let phone = b.phone();
    let wrong = InviteRequest::InviteOpen {
        code: InviteCode::from_bytes([0xee; 16]),
        hub_node_id: key(HUB),
        hub_nonce: HubNonce::from_bytes([1; 32]),
    };
    for _ in 0..INVITE_FAILURES_PER_NODE_PER_MINUTE {
        assert_eq!(b.ask(&phone, &wrong), refused(InviteErrorCode::InvalidCode));
    }
    assert_eq!(b.ask(&phone, &b.open()), None);
    assert_eq!(b.listener.heard().opened, None);
    let other = b.phone();
    assert_eq!(b.ask(&other, &b.open()), b.reveal());
}

/// §6.2: 2 pending exchanges at once; beyond, a message closes with no detail and changes nothing.
#[test]
fn beyond_two_pending_exchanges_a_message_closes_with_no_detail() {
    let b = bench();
    let phone = b.phone();
    let pending = u32::try_from(Limits::SPEC.pending).unwrap();
    let held = Arc::clone(&b.listener.shared.pending)
        .try_acquire_many_owned(pending)
        .unwrap();
    assert_eq!(b.ask(&phone, &b.open()), None);
    assert_eq!(b.listener.heard().opened, None);
    drop(held);
    assert_eq!(b.ask(&phone, &b.open()), b.reveal());
}

#[test]
fn the_listener_closes_at_the_invite_s_expiry() {
    let b = bench_with(Limits::SPEC, Duration::from_millis(200));
    assert_eq!(b.closed(), Closed::Expired);
    assert!(b.endpoint.is_closed());
}

#[test]
fn closing_the_listener_closes_its_endpoint() {
    let b = bench();
    let phone = b.phone();
    assert_eq!(b.ask(&phone, &b.open()), b.reveal());
    b.listener.close();
    assert_eq!(b.closed(), Closed::Cancelled);
    assert!(b.endpoint.is_closed());
}

#[test]
fn dropping_the_listener_closes_its_endpoint() {
    let Bench {
        listener,
        endpoint,
        runtime,
        ..
    } = bench();
    let mut heard = listener.shared.heard.subscribe();
    drop(listener);
    let closed = runtime.block_on(async {
        let heard = tokio::time::timeout(STEP, heard.wait_for(|h| h.closed.is_some()))
            .await
            .expect("in time")
            .expect("the listener says why it closed");
        heard.closed
    });
    assert_eq!(closed, Some(Closed::Cancelled));
    assert!(endpoint.is_closed());
}

/// A "relay" on loopback: it accepts TCP connections and never answers. The listener's endpoint dials it, which shows
/// that the endpoint is up, and nothing leaves the machine.
struct BlackHole {
    url: RelayUrl,
    accepted: std_mpsc::Receiver<()>,
}

impl BlackHole {
    fn start() -> Self {
        let socket = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let url = format!("http://{}/", socket.local_addr().unwrap()).parse().unwrap();
        let (accepted_tx, accepted) = std_mpsc::channel();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = socket.accept() {
                let _ = accepted_tx.send(());
                // Held, unanswered, until the endpoint lets go of it.
                let _ = std::io::copy(&mut stream, &mut std::io::sink());
            }
        });
        Self { url, accepted }
    }

    fn dialled(&self) {
        self.accepted.recv_timeout(STEP).expect("the endpoint dials its relay");
    }
}

/// The hard rule of §5.4: the invite listener never has an IP transport. Bound relay-only, its endpoint has no IP
/// socket and reports no direct address, also once it is up and dialling its relay.
#[test]
fn the_listener_endpoint_is_relay_only_and_reports_no_direct_address() {
    let runtime = runtime();
    let relay = BlackHole::start();
    let endpoint = runtime
        .block_on(bind(SecretKey::generate(), vec![relay.url.clone()]))
        .expect("bound");
    assert_eq!(endpoint.bound_sockets(), Vec::<SocketAddr>::new());
    assert_eq!(endpoint.addr().ip_addrs().count(), 0);
    relay.dialled();
    assert_eq!(endpoint.bound_sockets(), Vec::<SocketAddr>::new());
    assert_eq!(endpoint.addr().ip_addrs().count(), 0);
    runtime.block_on(async {
        tokio::time::timeout(STEP, endpoint.close())
            .await
            .expect("closed in time")
    });
}

#[test]
fn without_a_relay_the_listener_is_not_bound() {
    let runtime = runtime();
    let bound = runtime.block_on(bind(SecretKey::generate(), Vec::new()));
    assert!(matches!(bound, Err(BindError::Unreachable)), "{bound:?}");
}
