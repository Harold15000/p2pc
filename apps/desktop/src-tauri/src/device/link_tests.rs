// SPDX-License-Identifier: Apache-2.0

//! Tests of the device link against a hub on loopback: `p2pc/device/1` for real (iroh, one HTTP/1.1 exchange per
//! stream), with relays disabled and no address outside 127.0.0.1. The fake hub does what the real one does at this
//! layer: it checks the device's NodeId right after the handshake and closes an unknown one with `not_paired`.

use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use iroh::endpoint::{Connection, VarInt};
use iroh::{Endpoint, RelayMode, SecretKey};
use p2pc_net::BindSpec;
use p2pc_proto::PROTOCOL_ALPN_DEVICE;
use p2pc_proto::api::ServerInfo;
use p2pc_proto::auth::ServerAddress;
use p2pc_proto::device::{CLOSE_NOT_PAIRED, NOT_PAIRED};
use p2pc_proto::net::IfAddr;
use p2pc_proto::pair::EndpointKey;
use url::Url;

use super::*;
use crate::device::transport::Method;
use crate::keystore::KeyError;
use crate::setup::record::{HubRecord, SetupRecord};

/// The longest a request of these tests may take: the dial and the exchange on loopback take milliseconds.
const STEP: Duration = Duration::from_secs(20);

fn loopback() -> Vec<SelectedAddr> {
    vec![SelectedAddr::new(IfAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8), "lo")]
}

/// What the fake hub saw of one request.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Seen {
    method: String,
    path: String,
    content_type: Option<String>,
    authorization: bool,
    body: Vec<u8>,
}

#[derive(Default)]
struct HubState {
    paired: Mutex<HashSet<EndpointKey>>,
    seen: Mutex<Vec<Seen>>,
    routes: Mutex<HashMap<String, (u16, Vec<u8>)>>,
    connections: AtomicUsize,
}

/// A hub on loopback. It stops when dropped.
struct FakeHub {
    runtime: tokio::runtime::Runtime,
    endpoint: Endpoint,
    state: Arc<HubState>,
}

impl FakeHub {
    fn start() -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("a runtime");
        let endpoint = runtime
            .block_on(p2pc_net::bind_endpoint(
                SecretKey::generate(),
                &BindSpec {
                    relay_mode: RelayMode::Disabled,
                    addrs: loopback(),
                    port: 0,
                    alpns: vec![PROTOCOL_ALPN_DEVICE.to_vec()],
                    limits: None,
                },
            ))
            .expect("bind the hub on loopback");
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

    /// Makes the device with `key` one of the hub's devices.
    fn pair(&self, key: &DeviceKey) {
        self.state
            .paired
            .lock()
            .expect("lock")
            .insert(p2pc_device::DeviceKey::from_bytes(key.as_bytes()).node_id());
    }

    /// The answer to `path` (path and query, exactly).
    fn route(&self, path: &str, status: u16, body: &[u8]) {
        self.state
            .routes
            .lock()
            .expect("lock")
            .insert(path.to_owned(), (status, body.to_vec()));
    }

    /// The requests the hub saw, without the client's own `GET /v1/server`.
    fn seen(&self) -> Vec<Seen> {
        self.state
            .seen
            .lock()
            .expect("lock")
            .iter()
            .filter(|s| s.path != "/v1/server")
            .cloned()
            .collect()
    }

    fn connections(&self) -> usize {
        self.state.connections.load(Ordering::SeqCst)
    }
}

impl Drop for FakeHub {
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
/// stream (§6.3).
async fn serve_device(conn: Connection, state: Arc<HubState>, hub: EndpointKey) {
    state.connections.fetch_add(1, Ordering::SeqCst);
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
                async move { Ok::<_, Infallible>(answer(request, &state, hub).await) }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .half_close(true)
                .serve_connection(io, service)
                .await;
        });
    }
}

async fn answer(request: hyper::Request<Incoming>, state: &HubState, hub: EndpointKey) -> hyper::Response<Full<Bytes>> {
    let (parts, body) = request.into_parts();
    let body = Limited::new(body, 1024 * 1024)
        .collect()
        .await
        .map(|collected| collected.to_bytes().to_vec())
        .unwrap_or_default();
    let path = parts
        .uri
        .path_and_query()
        .map_or_else(|| parts.uri.path().to_owned(), |p| p.as_str().to_owned());
    state.seen.lock().expect("lock").push(Seen {
        method: parts.method.to_string(),
        path: path.clone(),
        content_type: parts
            .headers
            .get(hyper::header::CONTENT_TYPE)
            .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned()),
        authorization: parts.headers.contains_key(hyper::header::AUTHORIZATION),
        body,
    });
    let (status, body) = if path == "/v1/server" {
        let mut info = ServerInfo::new(ServerAddress::new(hub.to_string(), Vec::new()), "0.2.0");
        info.api_version = 2;
        (200, serde_json::to_vec(&info).expect("json"))
    } else {
        state
            .routes
            .lock()
            .expect("lock")
            .get(&path)
            .cloned()
            .unwrap_or((404, br#"{"status":404,"code":"not_found"}"#.to_vec()))
    };
    let mut response = hyper::Response::new(Full::new(Bytes::from(body)));
    *response.status_mut() = hyper::StatusCode::from_u16(status).expect("a status");
    response
}

/// A source a test sets: the hub may change, the key may be missing.
struct TestSource {
    hub: Mutex<Result<HubAddr, HubError>>,
    key: Option<[u8; 32]>,
    key_reads: AtomicUsize,
}

impl TestSource {
    fn new(hub: HubAddr, key: Option<[u8; 32]>) -> Arc<Self> {
        Arc::new(Self {
            hub: Mutex::new(Ok(hub)),
            key,
            key_reads: AtomicUsize::new(0),
        })
    }
}

impl LinkSource for Arc<TestSource> {
    fn hub(&self) -> Result<HubAddr, HubError> {
        self.hub.lock().expect("lock").clone()
    }
    fn key(&self) -> Result<DeviceKey, HubError> {
        self.key_reads.fetch_add(1, Ordering::SeqCst);
        self.key.map(DeviceKey::from_bytes).ok_or(HubError::NotAvailable)
    }
}

/// The options of a link on loopback: no relay at all.
fn options() -> LinkOptions {
    LinkOptions {
        addrs: Some(loopback()),
        device: DeviceOptions::default(),
    }
}

fn link(source: &Arc<TestSource>) -> DeviceLink {
    DeviceLink::new(Box::new(Arc::clone(source)), options()).expect("a link")
}

fn request(method: Method, path: &str, body: Option<&[u8]>) -> HubRequest {
    HubRequest {
        method,
        path: path.to_owned(),
        body: body.map(<[u8]>::to_vec),
        timeout: STEP,
        limit: 64 * 1024,
    }
}

const KEY: [u8; 32] = [7; 32];

// --- The hub's address ---

#[test]
fn a_server_address_names_the_hub_to_dial() {
    let node_id = p2pc_device::DeviceKey::from_bytes(&[3; 32]).node_id();
    let relay: Url = "https://relay.example.invalid/".parse().expect("url");
    let text = ServerAddress::new(node_id.to_string(), vec![relay.clone()])
        .encode()
        .expect("an address");
    assert!(text.starts_with("p2pc_srv_"), "{text}");
    assert_eq!(hub_addr(&text), Some(HubAddr::new(node_id, vec![relay])));
    assert_eq!(hub_addr(&format!("  {text}\r\n")), Some(hub_addr(&text).expect("hub")));

    assert_eq!(hub_addr(""), None);
    assert_eq!(hub_addr("p2pc_srv_"), None);
    assert_eq!(hub_addr("p2pc_srv_notbase32!"), None);
    assert_eq!(hub_addr(&node_id.to_string()), None, "a bare NodeId is not an address");
}

/// A key store in memory that counts what it is asked.
#[derive(Debug, Default)]
struct MemStore {
    key: Mutex<Option<[u8; 32]>>,
    unreadable: bool,
    stored: AtomicUsize,
}

impl DeviceKeyStore for MemStore {
    fn load(&self) -> Result<Option<DeviceKey>, KeyError> {
        if self.unreadable {
            return Err(KeyError::Corrupt);
        }
        Ok(self.key.lock().expect("lock").map(DeviceKey::from_bytes))
    }
    fn store_new(&self, key: &DeviceKey) -> Result<(), KeyError> {
        self.stored.fetch_add(1, Ordering::SeqCst);
        *self.key.lock().expect("lock") = Some(*key.as_bytes());
        Ok(())
    }
}

fn record_with_hub(dir: &tempfile::TempDir, address: Option<String>) -> RecordFile {
    let file = RecordFile::in_dir(dir.path());
    file.save(&SetupRecord {
        hub: Some(HubRecord {
            server_address: address,
            ..HubRecord::default()
        }),
        ..SetupRecord::default()
    })
    .expect("save");
    file
}

#[test]
fn the_app_s_inputs_are_setup_json_and_the_key_store() {
    let dir = tempfile::tempdir().expect("dir");
    let node_id = p2pc_device::DeviceKey::from_bytes(&[3; 32]).node_id();
    let text = ServerAddress::new(node_id.to_string(), Vec::new())
        .encode()
        .expect("an address");
    let source = StoredSource::new(
        record_with_hub(&dir, Some(text)),
        MemStore {
            key: Mutex::new(Some(KEY)),
            ..MemStore::default()
        },
    );
    assert_eq!(source.hub(), Ok(HubAddr::new(node_id, Vec::new())));
    assert_eq!(source.key().expect("the key").as_bytes(), &KEY);
}

#[test]
fn a_pc_without_a_hub_or_a_key_has_no_device_connection() {
    let dir = tempfile::tempdir().expect("dir");
    // No `setup.json` at all, then one without a hub (a joined PC), then a hub without an address yet.
    let none = StoredSource::new(RecordFile::in_dir(dir.path()), MemStore::default());
    assert_eq!(none.hub(), Err(HubError::NotAvailable));
    RecordFile::in_dir(dir.path())
        .save(&SetupRecord::default())
        .expect("save");
    assert_eq!(none.hub(), Err(HubError::NotAvailable));
    let no_address = StoredSource::new(record_with_hub(&dir, None), MemStore::default());
    assert_eq!(no_address.hub(), Err(HubError::NotAvailable));
    let garbage = StoredSource::new(
        record_with_hub(&dir, Some("not an address".into())),
        MemStore::default(),
    );
    assert_eq!(garbage.hub(), Err(HubError::NotAvailable));

    // A missing key is never made here: only first run creates it, when it registers it with the hub.
    let no_key = StoredSource::new(RecordFile::in_dir(dir.path()), MemStore::default());
    assert!(matches!(no_key.key(), Err(HubError::NotAvailable)));
    assert_eq!(no_key.store.stored.load(Ordering::SeqCst), 0);
    assert_eq!(*no_key.store.key.lock().expect("lock"), None);
    // A key that cannot be read is an error, never a reason to make a new one.
    let unreadable = StoredSource::new(
        RecordFile::in_dir(dir.path()),
        MemStore {
            unreadable: true,
            ..MemStore::default()
        },
    );
    assert!(matches!(unreadable.key(), Err(HubError::NotAvailable)));
    assert_eq!(unreadable.store.stored.load(Ordering::SeqCst), 0);
}

// --- The connection ---

#[test]
fn a_paired_app_exchanges_requests_with_its_hub() {
    let hub = FakeHub::start();
    hub.pair(&DeviceKey::from_bytes(KEY));
    hub.route("/v1/devices?limit=100", 200, br#"{"items":[]}"#);
    hub.route("/v1/server/name", 201, br#"{"ok":true}"#);
    let source = TestSource::new(hub.addr(), Some(KEY));
    let link = link(&source);

    let listed = link
        .send(&request(Method::Get, "/v1/devices?limit=100", None))
        .expect("an answer");
    assert_eq!((listed.status, listed.body.as_slice()), (200, &br#"{"items":[]}"#[..]));

    let posted = link
        .send(&request(
            Method::Post,
            "/v1/server/name",
            Some(br#"{"hub_name":"My cloud"}"#),
        ))
        .expect("an answer");
    assert_eq!((posted.status, posted.body.as_slice()), (201, &br#"{"ok":true}"#[..]));

    // An error status is an answer: the caller decides what it means.
    let missing = link
        .send(&request(Method::Delete, "/v1/nodes/node_X", None))
        .expect("an answer");
    assert_eq!(missing.status, 404);

    assert_eq!(
        hub.seen(),
        [
            Seen {
                method: "GET".into(),
                path: "/v1/devices?limit=100".into(),
                content_type: None,
                authorization: false,
                body: Vec::new(),
            },
            Seen {
                method: "POST".into(),
                path: "/v1/server/name".into(),
                content_type: Some("application/json".into()),
                authorization: false,
                body: br#"{"hub_name":"My cloud"}"#.to_vec(),
            },
            Seen {
                method: "DELETE".into(),
                path: "/v1/nodes/node_X".into(),
                content_type: None,
                authorization: false,
                body: Vec::new(),
            },
        ]
    );
    assert_eq!(hub.connections(), 1, "one connection carries every request");
    assert_eq!(
        source.key_reads.load(Ordering::SeqCst),
        1,
        "the key is read once per connection"
    );
}

#[test]
fn an_app_the_hub_does_not_know_is_not_paired() {
    let hub = FakeHub::start();
    let source = TestSource::new(hub.addr(), Some(KEY));
    let link = link(&source);
    assert_eq!(
        link.send(&request(Method::Get, "/v1/devices?limit=100", None)),
        Err(HubError::NotPaired)
    );
    // It is final for the connection (§5.5): nothing dials again.
    assert_eq!(
        link.send(&request(Method::Get, "/v1/devices?limit=100", None)),
        Err(HubError::NotPaired)
    );
    assert_eq!(hub.connections(), 1);
    assert_eq!(hub.seen(), []);
}

#[test]
fn without_a_hub_or_a_key_nothing_is_dialled() {
    let hub = FakeHub::start();
    let no_key = TestSource::new(hub.addr(), None);
    assert_eq!(
        link(&no_key).send(&request(Method::Get, "/v1/devices", None)),
        Err(HubError::NotAvailable)
    );
    let no_hub = TestSource::new(hub.addr(), Some(KEY));
    *no_hub.hub.lock().expect("lock") = Err(HubError::NotAvailable);
    assert_eq!(
        link(&no_hub).send(&request(Method::Get, "/v1/devices", None)),
        Err(HubError::NotAvailable)
    );
    assert_eq!(
        no_hub.key_reads.load(Ordering::SeqCst),
        0,
        "no hub: the key is not even read"
    );
    assert_eq!(hub.connections(), 0);
}

#[test]
fn a_hub_that_is_not_there_is_unreachable_within_the_request_s_deadline() {
    // A loopback port nothing listens on: bound once, so that it is free, then released.
    let free = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .and_then(|s| s.local_addr())
        .expect("a loopback port");
    let nobody = p2pc_device::DeviceKey::from_bytes(&[9; 32]).node_id();
    let source = TestSource::new(HubAddr::new(nobody, Vec::new()).with_direct_addrs([free]), Some(KEY));
    let link = link(&source);
    let start = Instant::now();
    let mut probe = request(Method::Get, "/v1/devices", None);
    probe.timeout = Duration::from_millis(400);
    assert_eq!(link.send(&probe), Err(HubError::Unreachable));
    assert!(
        start.elapsed() < STEP,
        "the deadline is the request's, not the dial's: {:?}",
        start.elapsed()
    );
}

#[test]
fn a_new_hub_address_makes_a_new_connection() {
    let first = FakeHub::start();
    let second = FakeHub::start();
    for hub in [&first, &second] {
        hub.pair(&DeviceKey::from_bytes(KEY));
        hub.route("/v1/templates", 200, br#"{"bundle_version":1}"#);
    }
    let source = TestSource::new(first.addr(), Some(KEY));
    let link = link(&source);
    assert_eq!(
        link.send(&request(Method::Get, "/v1/templates", None))
            .map(|a| a.status),
        Ok(200)
    );
    *source.hub.lock().expect("lock") = Ok(second.addr());
    assert_eq!(
        link.send(&request(Method::Get, "/v1/templates", None))
            .map(|a| a.status),
        Ok(200)
    );
    assert_eq!((first.seen().len(), second.seen().len()), (1, 1));
    assert_eq!(source.key_reads.load(Ordering::SeqCst), 2);
}

#[test]
fn an_answer_over_the_limit_is_refused() {
    let hub = FakeHub::start();
    hub.pair(&DeviceKey::from_bytes(KEY));
    hub.route("/v1/nodes", 200, &[b'x'; 4096]);
    let source = TestSource::new(hub.addr(), Some(KEY));
    let link = link(&source);
    let mut small = request(Method::Get, "/v1/nodes", None);
    small.limit = 1024;
    assert_eq!(link.send(&small), Err(HubError::BadAnswer));
}

#[test]
fn a_closed_link_connects_again_at_the_next_request() {
    let hub = FakeHub::start();
    hub.pair(&DeviceKey::from_bytes(KEY));
    hub.route("/v1/templates", 200, br#"{}"#);
    let source = TestSource::new(hub.addr(), Some(KEY));
    let link = link(&source);
    assert_eq!(
        link.send(&request(Method::Get, "/v1/templates", None))
            .map(|a| a.status),
        Ok(200)
    );
    link.close();
    assert_eq!(
        link.send(&request(Method::Get, "/v1/templates", None))
            .map(|a| a.status),
        Ok(200)
    );
    assert_eq!(hub.connections(), 2);
}

/// The names of the packages in a `Cargo.lock`.
fn locked_packages(lock: &str) -> HashSet<&str> {
    lock.lines()
        .filter_map(|line| line.strip_prefix("name = \"")?.strip_suffix('"'))
        .collect()
}

/// H1 §10: nothing in P2PC asks the owner's router to open a port. The endpoint turns port mapping off when it is
/// bound (`p2pc-net`), and iroh's `portmapper` feature, which brings the crate of that name, stays off at compile
/// time too. The lock file is resolved with every feature of this crate, so the crate's absence there covers every
/// feature combination, as `scripts/check-iroh-features.sh` does for the root workspace.
#[test]
fn iroh_is_built_without_port_mapping() {
    let packages = locked_packages(include_str!("../../Cargo.lock"));
    // Not a vacuous check: this is the lock file of this crate, and iroh is in it.
    assert!(packages.contains("p2pc-desktop") && packages.contains("iroh"));
    assert!(!packages.contains("portmapper"));
    // What the lock file holds with the feature on.
    let with_the_feature = "[[package]]\nname = \"iroh\"\nversion = \"1.0.0\"\n\n[[package]]\nname = \"portmapper\"\n";
    assert!(locked_packages(with_the_feature).contains("portmapper"));
}
