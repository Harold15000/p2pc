// SPDX-License-Identifier: Apache-2.0

//! Test support: an in-process fake hub for this crate's integration tests.
//!
//! It is an iroh endpoint on loopback with relays disabled, so no test touches the network or a relay. It speaks just
//! enough of `p2pc/pair/1` (H2 §5.3) to exercise the device side, and each test scripts what it answers. It never
//! depends on the server crate.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code: a panic is a test failure"
)]
#![allow(
    dead_code,
    reason = "each integration test file compiles this module on its own and uses a different part of it"
)]

use std::collections::VecDeque;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use iroh::endpoint::{Connection, PortmapperConfig, presets};
use iroh::{Endpoint, RelayMode, SecretKey};
use p2pc_device::DeviceKey;
use p2pc_proto::pair::{EndpointKey, PAIR_MAX_FRAME_LEN, PairRequest, PairResponse, PairingTicket};
use p2pc_proto::protocol::{read_frame_with_limit, write_frame};
use p2pc_proto::{PROTOCOL_ALPN_DEVICE, PROTOCOL_ALPN_PAIR};
use time::OffsetDateTime;
use url::Url;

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

/// The NodeId of `endpoint` as the protocol type.
pub fn node_id(endpoint: &Endpoint) -> EndpointKey {
    EndpointKey::from_bytes(*endpoint.id().as_bytes())
}

/// What the fake hub does with one `p2pc/pair/1` connection.
#[derive(Debug, Clone)]
pub enum PairStep {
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

#[derive(Default)]
struct Shared {
    pair_script: Mutex<VecDeque<PairStep>>,
    pair_seen: Mutex<Vec<SeenPair>>,
    pair_connections: AtomicUsize,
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
        self.shared.pair_connections.load(Ordering::SeqCst)
    }

    /// Stops the hub and closes its endpoint: from then on nothing answers on its addresses.
    pub async fn shutdown(self) {
        self.accept.abort();
        self.endpoint.close().await;
    }
}

async fn accept_loop(endpoint: Endpoint, shared: Arc<Shared>) {
    while let Some(incoming) = endpoint.accept().await {
        let shared = Arc::clone(&shared);
        tokio::spawn(async move {
            let Ok(conn) = incoming.await else { return };
            if conn.alpn() == PROTOCOL_ALPN_PAIR {
                serve_pair(conn, &shared).await;
            }
        });
    }
}

/// How long the fake hub waits for the device to take its answer before it closes, as the hub does.
const FINAL_MESSAGE_GRACE: Duration = Duration::from_secs(2);

async fn serve_pair(conn: Connection, shared: &Shared) {
    shared.pair_connections.fetch_add(1, Ordering::SeqCst);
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
