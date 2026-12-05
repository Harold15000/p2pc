// SPDX-License-Identifier: Apache-2.0

//! The real [`HubTransport`]: the app's device connection, over `p2pc-device` (H2 §6.3).
//!
//! [`DeviceLink`] owns a small tokio runtime (iroh and `p2pc-device` are async; the app's seams are blocking), the
//! app's iroh endpoint and one [`DeviceClient`]. Nothing is bound or dialled before the first request.
//!
//! Its two inputs come from a [`LinkSource`] at the time of each request, so a link made before first run works once
//! "Create my cloud" has made a hub:
//!
//! - the **device key**, loaded from the key store and never created here: a key that is missing or cannot be read
//!   means there is no device connection, never a reason to make a new key (`keystore`);
//! - the **hub's address**, the `p2pc_srv_…` text that first run wrote into `setup.json` (the hub's NodeId, which the
//!   connection pins, and its relays). When the address changes, the old connection ends and a new one is made.
//!
//! The endpoint follows H1 §10 as the agent's does (`p2pc-net`: no port mapping, the default route's addresses only, no
//! address lookup) and accepts no connection (§10.4). Its relays are exactly its hub's: the list the app itself wrote
//! into the hub's config (§10.2), so the app talks to no relay its cloud does not use.
//!
//! Every request has a hard deadline, its `timeout`: the dial, the request and the answer's body all fit in it.

use std::future::Future;
use std::io;
use std::sync::{Mutex, MutexGuard, PoisonError, mpsc};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::Full;
use iroh::{Endpoint, RelayUrl, SecretKey};
use p2pc_device::HubAddr;
use p2pc_device::device::{DeviceClient, DeviceError, DeviceOptions, Status};
use p2pc_net::BindSpec;
use p2pc_proto::auth::ServerAddress;
use p2pc_proto::net::{DirectAddresses, SelectedAddr};
use p2pc_proto::pair::EndpointKey;
use zeroize::Zeroizing;

use crate::keystore::{DeviceKey, DeviceKeyStore};
use crate::setup::hub::HubError;
use crate::setup::record::RecordFile;

use super::transport::{HubRequest, HubResponse, HubTransport};

/// How long the end of a connection may take: its endpoint tells the hub and its relay that it leaves.
const CLOSE_WAIT: Duration = Duration::from_secs(2);

/// Where the device connection's inputs come from.
pub trait LinkSource: Send + Sync {
    /// The hub of this PC's cloud. [`HubError::NotAvailable`] when this PC made none.
    fn hub(&self) -> Result<HubAddr, HubError>;
    /// The app's device key. Loaded, never created. [`HubError::NotAvailable`] when there is none to read.
    fn key(&self) -> Result<DeviceKey, HubError>;
}

/// The hub that a `p2pc_srv_…` address names, or `None` when the text is not one.
pub fn hub_addr(server_address: &str) -> Option<HubAddr> {
    let address = ServerAddress::parse(server_address.trim()).ok()?;
    let node_id: EndpointKey = address.server.parse().ok()?;
    Some(HubAddr::new(node_id, address.relays))
}

/// The app's own inputs: the hub's address from `setup.json`, the key from the key store.
#[derive(Debug)]
pub struct StoredSource<S> {
    record: RecordFile,
    store: S,
}

impl<S> StoredSource<S> {
    /// The source over `setup.json` and the key store.
    pub fn new(record: RecordFile, store: S) -> Self {
        Self { record, store }
    }
}

impl<S: DeviceKeyStore + Send + Sync> LinkSource for StoredSource<S> {
    fn hub(&self) -> Result<HubAddr, HubError> {
        let record = self.record.load().map_err(|_| HubError::NotAvailable)?;
        record
            .hub
            .and_then(|hub| hub.server_address)
            .as_deref()
            .and_then(hub_addr)
            .ok_or(HubError::NotAvailable)
    }

    fn key(&self) -> Result<DeviceKey, HubError> {
        match self.store.load() {
            Ok(Some(key)) => Ok(key),
            // Missing or unreadable: there is no device connection. Never a reason to make a new key, which the hub
            // would not know.
            Ok(None) | Err(_) => Err(HubError::NotAvailable),
        }
    }
}

/// How the app's endpoint is bound and how its connection behaves.
#[derive(Debug, Clone, Default)]
pub struct LinkOptions {
    /// The addresses to bind, or `None` for the default route's addresses at the time of the bind (H1 §10).
    pub addrs: Option<Vec<SelectedAddr>>,
    /// The limits of the device connection.
    pub device: DeviceOptions,
}

/// A bound endpoint and its client.
struct Live {
    /// The hub as the source named it, to notice when it names another.
    named: HubAddr,
    endpoint: Endpoint,
    client: DeviceClient,
}

/// The app's connection as the window's transport uses it (`crate::bridge`, H2 §9.1).
#[derive(Clone)]
pub struct LinkDevice {
    /// The client of the hub that the source names.
    pub client: DeviceClient,
    /// The endpoint it dials from: its home relay is the one the window shows.
    pub endpoint: Endpoint,
    /// The link's runtime: what the window waits for runs on it, as the link's own requests do.
    pub runtime: tokio::runtime::Handle,
}

impl std::fmt::Debug for LinkDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkDevice")
            .field("client", &self.client)
            .finish_non_exhaustive()
    }
}

/// The app's device connection.
pub struct DeviceLink {
    source: Box<dyn LinkSource>,
    options: LinkOptions,
    /// `None` only while the link is dropped.
    runtime: Option<tokio::runtime::Runtime>,
    live: Mutex<Option<Live>>,
}

impl std::fmt::Debug for DeviceLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceLink").finish_non_exhaustive()
    }
}

impl DeviceLink {
    /// A link that takes its key and its hub from `source`. Fails only when its runtime cannot be started.
    pub fn new(source: Box<dyn LinkSource>, options: LinkOptions) -> io::Result<Self> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("p2pc-device-link")
            .enable_all()
            .build()?;
        Ok(Self {
            source,
            options,
            runtime: Some(runtime),
            live: Mutex::new(None),
        })
    }

    /// The client of the hub that the source names now, as a request of the app gets it: the live one, or a new
    /// endpoint and client made within `timeout` (nothing is dialled yet). It blocks while it binds: call it from a
    /// thread that may block.
    pub fn device(&self, timeout: Duration) -> Result<LinkDevice, HubError> {
        let deadline = Instant::now() + timeout;
        let hub = self.source.hub()?;
        let (client, endpoint) = self.client(&hub, deadline)?;
        // `None` only while the link is dropped.
        let runtime = self
            .runtime
            .as_ref()
            .map(|runtime| runtime.handle().clone())
            .ok_or(HubError::Unreachable)?;
        Ok(LinkDevice {
            client,
            endpoint,
            runtime,
        })
    }

    /// Ends the connection and closes the endpoint, within a bound. The next request makes new ones.
    pub fn close(&self) {
        let old = self.live().take();
        if let Some(old) = old {
            self.end(old);
        }
    }

    fn live(&self) -> MutexGuard<'_, Option<Live>> {
        // The slot holds no half-made state: a thread that panicked while it held the lock left it usable.
        self.live.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs `future` on the link's runtime and waits for it until `deadline`. `None` when it did not end in time (it
    /// is then stopped) or could not run.
    fn wait<O: Send + 'static>(
        &self,
        deadline: Instant,
        future: impl Future<Output = O> + Send + 'static,
    ) -> Option<O> {
        let runtime = self.runtime.as_ref()?;
        let (done, result) = mpsc::sync_channel(1);
        let task = runtime.spawn(async move {
            // The receiver is gone when the deadline passed: nobody waits for this any more.
            let _ = done.send(future.await);
        });
        let out = result
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .ok();
        if out.is_none() {
            task.abort();
        }
        out
    }

    fn end(&self, old: Live) {
        old.client.close();
        let endpoint = old.endpoint;
        let _ = self.wait(Instant::now() + CLOSE_WAIT, async move { endpoint.close().await });
    }

    /// The client for `hub` and its endpoint: the live ones, or a new endpoint and a new client when there is none,
    /// when the hub's address changed, or when the last one was closed.
    fn client(&self, hub: &HubAddr, deadline: Instant) -> Result<(DeviceClient, Endpoint), HubError> {
        let mut live = self.live();
        if let Some(current) = live.as_ref()
            // A client the hub answered `not_paired` is kept: that answer is final for this hub (§5.5), and the
            // client gives it again without a dial.
            && current.named == *hub
            && current.client.status() != Status::Closed
        {
            return Ok((current.client.clone(), current.endpoint.clone()));
        }
        if let Some(old) = live.take() {
            self.end(old);
        }
        let key = self.source.key()?;
        let secret = SecretKey::from_bytes(key.as_bytes());
        let made = self
            .wait(deadline, bind(secret, hub.clone(), self.options.clone()))
            .ok_or(HubError::Unreachable)??;
        let made_now = (made.client.clone(), made.endpoint.clone());
        *live = Some(made);
        Ok(made_now)
    }
}

impl Drop for DeviceLink {
    fn drop(&mut self) {
        self.close();
        if let Some(runtime) = self.runtime.take() {
            // Never a blocking shutdown: the link may be dropped from a thread that must not block.
            runtime.shutdown_background();
        }
    }
}

impl HubTransport for DeviceLink {
    fn send(&self, request: &HubRequest) -> Result<HubResponse, HubError> {
        let deadline = Instant::now() + request.timeout;
        let hub = self.source.hub()?;
        let (client, _) = self.client(&hub, deadline)?;
        self.wait(deadline, exchange(client, request.clone()))
            .unwrap_or(Err(HubError::Unreachable))
    }

    fn close(&self) {
        DeviceLink::close(self);
    }
}

/// Binds the app's endpoint with its device key and makes the client for `hub`. Nothing is dialled yet.
async fn bind(secret: SecretKey, hub: HubAddr, options: LinkOptions) -> Result<Live, HubError> {
    let addrs = match options.addrs {
        Some(addrs) => addrs,
        None => p2pc_net::current_selection(&DirectAddresses::DefaultRoute).await,
    };
    let spec = BindSpec {
        relay_mode: p2pc_net::relay_mode(hub.relays.iter().cloned().map(RelayUrl::from)),
        addrs,
        port: 0,
        // The app accepts no connection (§10.4).
        alpns: Vec::new(),
        limits: None,
    };
    // No address and no relay, or an address that went away between its selection and the bind: the hub cannot be
    // reached now.
    let endpoint = p2pc_net::bind_endpoint(secret, &spec)
        .await
        .map_err(|_| HubError::Unreachable)?;
    let client = DeviceClient::new(endpoint.clone(), hub.clone(), options.device);
    Ok(Live {
        named: hub,
        endpoint,
        client,
    })
}

/// One exchange on a stream of the device connection: the status and the whole body, at most `request.limit` bytes.
async fn exchange(client: DeviceClient, request: HubRequest) -> Result<HubResponse, HubError> {
    let mut builder = hyper::Request::builder()
        .method(request.method.as_str())
        .uri(request.path.as_str());
    if request.body.is_some() {
        builder = builder.header(hyper::header::CONTENT_TYPE, "application/json");
    }
    let body = Full::new(Bytes::from(request.body.unwrap_or_default()));
    // A path that is not one. The calls of `api` check every id they put in a path, so this is a hub's cursor or id
    // that is not what its API promises.
    let outgoing = builder.body(body).map_err(|_| HubError::BadAnswer)?;
    let answer = client.request(outgoing).await.map_err(hub_error)?;
    let status = answer.status().as_u16();
    let body = answer.bytes(request.limit).await.map_err(hub_error)?;
    // The app's copy of the body is wiped when dropped: it can hold a join token or a pairing ticket.
    Ok(HubResponse {
        status,
        body: Zeroizing::new(Vec::from(body)),
    })
}

/// What a failure of the device connection means to the app. No text of the failure is kept.
fn hub_error(error: DeviceError) -> HubError {
    match error {
        DeviceError::NotPaired => HubError::NotPaired,
        DeviceError::Protocol(_) | DeviceError::TooLarge { .. } | DeviceError::InvalidRequest(_) => HubError::BadAnswer,
        DeviceError::InvalidHub => HubError::NotAvailable,
        DeviceError::Api { status, .. } => HubError::Refused(status),
        // No answer: the hub was not reached, was busy or took too long, or the link was closed under the request.
        _ => HubError::Unreachable,
    }
}

#[cfg(test)]
#[path = "link_tests.rs"]
mod tests;
