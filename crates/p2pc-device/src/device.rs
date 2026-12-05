// SPDX-License-Identifier: Apache-2.0

//! The device connection: the client side of `p2pc/device/1` (H2 §6.3).
//!
//! A paired device holds one connection to its hub. Every request runs on a stream of its own, as one HTTP/1.1
//! exchange with the hub's REST API; the device's NodeId is its credential, so a request carries no `Authorization`.
//!
//! - **Connecting.** The first request dials. The hub checks the NodeId right after the handshake and closes a NodeId
//!   that is not a live device with `not_paired` (§5.5): that answer is final here, and nothing dials again. Every new
//!   connection first asks `GET /v1/server`, which proves that the device passed the check and refreshes the hub's
//!   relay list (§10.2). The attempt runs in a task of its own, shared by every request that waits for it: a caller
//!   that gives up does not end it.
//! - **Losing the connection.** The next request dials again. After a failed attempt, requests fail at once with the
//!   last error until a wait has passed (250 ms, doubling to 10 s), so that an unreachable hub is not dialled by
//!   every request and a hub over its limits is not hammered.
//! - **Limits.** A request waits for the response's headers only while bytes move on its stream, and the request
//!   for a port waits longer, as the hub may take longer over it; the reader of a body waits a bounded time for
//!   each piece; the first request of a connection, which the others wait for, has a limit as a whole; a device
//!   runs a bounded number of exchanges at once, under the hub's own cap.

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper::body::{Body, Incoming};
use hyper::header::{AUTHORIZATION, CONNECTION, HOST, HeaderValue, UPGRADE};
use hyper::{HeaderMap, Method, Request, StatusCode, Uri, Version};
use iroh::endpoint::{Connection, ConnectionError};
use iroh::{Endpoint, EndpointAddr};
use n0_future::task::{AbortOnDropHandle, spawn};
use n0_future::time::{Instant, timeout};
use p2pc_proto::PROTOCOL_ALPN_DEVICE;
use p2pc_proto::api::ServerInfo;
use p2pc_proto::device::{
    CLOSE_NOT_PAIRED, DEFAULT_STREAMS_PER_DEVICE, PORT_OPEN_WAIT, PORT_READY_WAIT, STREAM_REFUSED,
};
use p2pc_proto::ids::JobId;
use p2pc_proto::pair::EndpointKey;
use tokio::sync::{Semaphore, watch};

use crate::backoff::retry_delay;
use crate::hub::HubAddr;
use crate::io::{Fault, FaultSlot, StallLimit, StreamIo};
pub use crate::port::PortStream;
use crate::response::Exchange;
pub use crate::response::{Response, ResponseBody};

/// The `Host` of every request: a name that is nobody's. The hub serves the stream in-process and does not use it.
pub const DEVICE_HOST: &str = "p2pc-device.invalid";

/// How long a dial may take. A relayed handshake takes well under a second (E9); this bounds a hub that is off.
pub const DEVICE_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// How long a request may wait for a stream.
pub const DEVICE_STREAM_TIMEOUT: Duration = Duration::from_secs(15);

/// How long a request may wait for the response's headers while no byte moves on its stream. The hub answers a
/// request within 30 s (H1 §10): this is above it. The request for a port is not under that limit of the hub, and
/// has the two limits below instead.
pub const DEVICE_RESPONSE_TIMEOUT: Duration = Duration::from_secs(40);

/// How much longer than the hub a device waits for an answer whose time the hub bounds itself: enough for the answer
/// to cross a relay, short enough that a hub that never answers is noticed.
const HUB_ANSWER_MARGIN: Duration = Duration::from_secs(5);

/// How long the request for a port may wait for the hub's answer while no byte moves on its stream. For a raw port
/// the hub answers only once the service's node has answered it, and gives that node up to [`PORT_OPEN_WAIT`] (45 s,
/// §7.4): this is a margin above it (50 s).
pub const DEVICE_PORT_OPEN_TIMEOUT: Duration = PORT_OPEN_WAIT.saturating_add(HUB_ANSWER_MARGIN);

/// The same for a port that is opened with `wait_ready`: the hub first waits up to [`PORT_READY_WAIT`] (30 s, §7.4)
/// for a service that is still starting, then up to [`PORT_OPEN_WAIT`] for its node. This is a margin above both
/// (80 s).
pub const DEVICE_PORT_WAIT_READY_TIMEOUT: Duration = PORT_READY_WAIT
    .saturating_add(PORT_OPEN_WAIT)
    .saturating_add(HUB_ANSWER_MARGIN);

/// How long the reader of a response body waits for its next piece. The hub ends a streaming answer that has
/// nothing to send after 60 s (H1 §10): this is above it.
pub const DEVICE_BODY_IDLE_TIMEOUT: Duration = Duration::from_secs(75);

/// How many exchanges a device runs at once: the hub's cap on the streams of one device (§6.3).
pub const DEVICE_MAX_STREAMS: usize = DEFAULT_STREAMS_PER_DEVICE;

/// The wait after a first failed attempt to connect. It doubles after each further failure.
pub const DEVICE_RECONNECT_BASE: Duration = Duration::from_millis(250);

/// The longest wait between two attempts to connect.
pub const DEVICE_RECONNECT_MAX: Duration = Duration::from_secs(10);

/// The protocol that the stream of a port request switches to (§7.4).
pub const PORT_UPGRADE_PROTOCOL: &str = "p2pc-port/1";

/// The most that `GET /v1/server` may answer.
const SERVER_INFO_LIMIT: usize = 64 * 1024;

/// The most that the status line and the headers of a response may take.
const RESPONSE_HEAD_LIMIT: usize = 64 * 1024;

/// The limits of a device connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceOptions {
    /// How long a dial may take.
    pub connect_timeout: Duration,
    /// How long a request may wait for a stream: first for one of the device's own `max_streams` to be free, then
    /// for the hub to accept it.
    pub stream_timeout: Duration,
    /// How long a request may wait for the response's headers while no byte moves on its stream in either
    /// direction. An upload that keeps moving is not cut. It is also the limit of the whole first request of a
    /// connection (`GET /v1/server`), which every other request waits for.
    pub response_timeout: Duration,
    /// How long the request for a port ([`DeviceClient::open_port`]) may wait for the hub's answer while no byte
    /// moves on its stream. It stands in for `response_timeout` there, because the hub may take longer over a port
    /// than over a request: see [`DEVICE_PORT_OPEN_TIMEOUT`].
    pub port_open_timeout: Duration,
    /// The same for a port that is opened with `wait_ready`, where the hub first waits for the service to start.
    pub port_wait_ready_timeout: Duration,
    /// How long the reader of a response body waits for its next piece.
    pub body_idle_timeout: Duration,
    /// How many exchanges run at once on the connection. A request beyond that waits for one to end.
    pub max_streams: usize,
    /// The wait after a first failed attempt to connect. It doubles after each further failure.
    pub reconnect_base: Duration,
    /// The longest wait between two attempts to connect.
    pub reconnect_max: Duration,
}

impl Default for DeviceOptions {
    fn default() -> Self {
        Self {
            connect_timeout: DEVICE_CONNECT_TIMEOUT,
            stream_timeout: DEVICE_STREAM_TIMEOUT,
            response_timeout: DEVICE_RESPONSE_TIMEOUT,
            port_open_timeout: DEVICE_PORT_OPEN_TIMEOUT,
            port_wait_ready_timeout: DEVICE_PORT_WAIT_READY_TIMEOUT,
            body_idle_timeout: DEVICE_BODY_IDLE_TIMEOUT,
            max_streams: DEVICE_MAX_STREAMS,
            reconnect_base: DEVICE_RECONNECT_BASE,
            reconnect_max: DEVICE_RECONNECT_MAX,
        }
    }
}

/// Where a device stands with its hub.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// No connection: none was made yet, or the last one was lost. The next request dials.
    Disconnected,
    /// A connection that passed the hub's device check.
    Connected,
    /// The hub answered `not_paired`: this device was never paired, was revoked or has expired (§5.5). It is final:
    /// nothing dials again, and the device must pair again.
    NotPaired,
    /// The client was closed with [`DeviceClient::close`]. It is final.
    Closed,
}

/// Why a request over the device connection failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DeviceError {
    /// The hub closed the connection with `not_paired` (§5.5): the device was never paired, was revoked or has
    /// expired. One answer for all three.
    #[error("this device is not paired with the hub")]
    NotPaired,
    /// The client was closed.
    #[error("the device client is closed")]
    Closed,
    /// The request must not be sent as it is. Nothing was sent.
    #[error("invalid request: {0}")]
    InvalidRequest(&'static str),
    /// The body of the request failed while it was sent. The hub was told that the request is not whole.
    #[error("the body of the request failed while it was sent")]
    RequestBody,
    /// The hub's NodeId is not a valid public key.
    #[error("the hub's NodeId is not a valid public key")]
    InvalidHub,
    /// The hub could not be reached, or the connection was lost.
    #[error("the hub could not be reached: {0}")]
    Unreachable(String),
    /// Too many streams at once: the hub refused the stream because it is over its stream budget (§6.3), or the
    /// device's own exchanges did not leave one in time. The connection stays, and the request can be made again
    /// later.
    #[error("the hub is busy and refused the request")]
    Busy,
    /// A time limit passed.
    #[error("timed out: {0}")]
    Timeout(&'static str),
    /// The hub's answer was not valid HTTP, or not what the API promises.
    #[error("the hub's answer was not valid: {0}")]
    Protocol(String),
    /// The hub answered with an error status.
    #[error("the hub answered {status} {code}")]
    Api {
        /// The HTTP status.
        status: u16,
        /// The `code` of the hub's error body. Empty when the body is not in the hub's error format.
        code: String,
        /// The `detail` of the hub's error body, for a person to read: with `502 node_unreachable`, the agent's
        /// reason (§7.4).
        detail: Option<String>,
    },
    /// The answer is over the caller's limit.
    #[error("the hub's answer is over {limit} bytes")]
    TooLarge {
        /// The limit, in bytes.
        limit: usize,
    },
}

/// The client of a paired device. Clones share one connection.
#[derive(Clone)]
pub struct DeviceClient {
    inner: Arc<Inner>,
}

struct Inner {
    endpoint: Endpoint,
    options: DeviceOptions,
    state: Mutex<State>,
    status: watch::Sender<Status>,
}

struct State {
    /// The hub to dial: the app's address, with the hub's latest relay list.
    hub: HubAddr,
    /// The connection, once it passed the device check. A connection that ended stays here until the next request.
    live: Option<Live>,
    /// The attempt to connect that is running, or the last one.
    attempt: Option<Attempt>,
    dial_attempts: u32,
    /// Failed attempts to connect in a row.
    failures: u32,
    /// No new attempt before this instant: until then a request fails at once with `last_error`.
    retry_at: Option<Instant>,
    last_error: Option<DeviceError>,
}

/// A connection that passed the device check, and what its exchanges share.
#[derive(Clone)]
struct Link {
    conn: Connection,
    /// The device's streams on this connection: one permit per exchange in flight.
    streams: Arc<Semaphore>,
    /// The hub's answer to `GET /v1/server` on this connection.
    info: Arc<ServerInfo>,
}

struct Live {
    link: Link,
    /// Records the end of the connection. It stops when the connection is replaced or the client is dropped.
    _monitor: AbortOnDropHandle<()>,
}

/// How an attempt to connect ended. `None` while it runs.
type Outcome = Option<Result<Link, DeviceError>>;

struct Attempt {
    outcome: watch::Receiver<Outcome>,
    /// The attempt ends with the client. Nothing inside the task may drop this handle: in a browser a task cannot
    /// end itself.
    task: AbortOnDropHandle<()>,
}

/// What a request does next.
enum Next {
    /// It uses the live connection.
    Live(Link),
    /// It waits for the attempt to connect.
    Attempt(watch::Receiver<Outcome>),
}

impl Inner {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn status(&self) -> Status {
        *self.status.borrow()
    }

    /// Records the status. `Closed` is final, and only `Closed` replaces `NotPaired`.
    fn set_status(&self, status: Status) {
        self.status.send_if_modified(|current| {
            let stays = match *current {
                Status::Closed => true,
                Status::NotPaired => status != Status::Closed,
                Status::Disconnected | Status::Connected => *current == status,
            };
            if !stays {
                *current = status;
            }
            !stays
        });
    }

    /// Records the end of `conn`, if it is still the connection of this client.
    fn connection_ended(&self, conn: &Connection, reason: &ConnectionError) {
        // The status is set under the lock, so that it cannot overwrite the status of a newer connection. The dead
        // connection itself stays until the next request: this may run in the task that watches it.
        let state = self.state();
        if state
            .live
            .as_ref()
            .is_some_and(|live| live.link.conn.stable_id() == conn.stable_id())
        {
            self.set_status(status_after(reason));
        }
    }

    /// Records how an attempt to connect ended, and gives its outcome for the requests that wait for it.
    fn settle(self: &Arc<Self>, result: Result<Link, DeviceError>) -> Result<Link, DeviceError> {
        let mut state = self.state();
        if self.status() == Status::Closed {
            if let Ok(link) = &result {
                link.conn.close(0u32.into(), b"");
            }
            return Err(DeviceError::Closed);
        }
        match result {
            Ok(link) => {
                state.failures = 0;
                state.retry_at = None;
                state.last_error = None;
                // The address was validated when it was parsed. An empty list would leave a device that is
                // relay-only with no way back to its hub, so the stored list stays.
                if !link.info.address.relays.is_empty() {
                    state.hub.relays.clone_from(&link.info.address.relays);
                }
                state.live = Some(Live {
                    link: link.clone(),
                    _monitor: monitor(self, link.conn.clone()),
                });
                self.set_status(Status::Connected);
                Ok(link)
            }
            Err(DeviceError::NotPaired) => {
                self.set_status(Status::NotPaired);
                Err(DeviceError::NotPaired)
            }
            Err(error) => {
                state.failures = state.failures.saturating_add(1);
                let wait = retry_delay(self.options.reconnect_base, self.options.reconnect_max, state.failures);
                state.retry_at = Instant::now().checked_add(wait);
                state.last_error = Some(error.clone());
                Err(error)
            }
        }
    }
}

impl fmt::Debug for DeviceClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceClient")
            .field("hub", &self.inner.state().hub.node_id)
            .field("status", &self.status())
            .finish_non_exhaustive()
    }
}

impl DeviceClient {
    /// A client that reaches `hub` through `endpoint`, which was bound with the device's key. Nothing is dialled
    /// until the first [`DeviceClient::connect`] or request.
    #[must_use]
    pub fn new(endpoint: Endpoint, hub: HubAddr, options: DeviceOptions) -> Self {
        Self {
            inner: Arc::new(Inner {
                endpoint,
                options,
                state: Mutex::new(State {
                    hub,
                    live: None,
                    attempt: None,
                    dial_attempts: 0,
                    failures: 0,
                    retry_at: None,
                    last_error: None,
                }),
                status: watch::Sender::new(Status::Disconnected),
            }),
        }
    }

    /// Where the device stands with its hub.
    #[must_use]
    pub fn status(&self) -> Status {
        self.inner.status()
    }

    /// Waits until the status is no longer `current`, and gives the new one. A device that is connected learns of
    /// its revocation this way: the hub closes its connection within 5 s (§5.5).
    pub async fn status_changed(&self, current: Status) -> Status {
        let mut status = self.inner.status.subscribe();
        // The sender lives in this client, so the wait cannot end without a change.
        status.wait_for(|now| *now != current).await.map_or(current, |now| *now)
    }

    /// The hub this client dials: what the app stores. Its relay list is the hub's latest, from the last connection
    /// (§10.2).
    #[must_use]
    pub fn hub(&self) -> HubAddr {
        self.inner.state().hub.clone()
    }

    /// How many times this client dialled. For diagnostics and tests.
    #[must_use]
    pub fn dial_attempts(&self) -> u32 {
        self.inner.state().dial_attempts
    }

    /// The device's endpoint: what it dials an invite listener with (§5.4 step 4).
    pub(crate) fn endpoint(&self) -> &Endpoint {
        &self.inner.endpoint
    }

    /// Connects, if there is no live connection, and gives the hub's answer to `GET /v1/server` on that connection.
    pub async fn connect(&self) -> Result<ServerInfo, DeviceError> {
        self.live().await.map(|link| ServerInfo::clone(&link.info))
    }

    /// Sends `request` on a stream of its own and gives the response once its headers are in.
    ///
    /// The URI is a path with an optional query. The `Host` and `Connection` headers are set here. A request with
    /// an `Authorization` header is refused: the hub would answer `400 unexpected_authorization` (§6.3), and a
    /// credential of another principal has no business on a device connection.
    pub async fn request<B>(&self, request: Request<B>) -> Result<Response, DeviceError>
    where
        B: Body + Send + 'static,
        B::Data: Send,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        check_request(&request)?;
        let link = self.live().await?;
        let result = exchange(&link.conn, &link.streams, request, &self.inner.options).await;
        if matches!(result, Err(DeviceError::NotPaired)) {
            self.inner.set_status(Status::NotPaired);
        }
        result
    }

    /// Opens a connection to `port` of the service `job` (§7.4).
    ///
    /// The stream is raw bytes both ways to the port inside the service's container. For a template service and a
    /// device that is not `admin`, the hub instead reads one HTTP/1.1 request from it, forwards that request only if
    /// the template allows its route, and relays the answer until the service closes.
    ///
    /// `wait_ready` asks the hub to wait up to [`PORT_READY_WAIT`] (30 s) for a service that is still starting,
    /// instead of answering `409 service_not_ready`. A refusal is [`DeviceError::Api`] with the hub's status and
    /// code: `404`, `409 service_not_running`, `409 service_not_ready`, `422 port_not_exposed`,
    /// `429 too_many_connections`, `502 node_unreachable` or, for a template service, `403 route_not_allowed`. An
    /// answer that is neither a refusal nor the switch to `p2pc-port/1` is never a stream: it is
    /// [`DeviceError::Protocol`].
    ///
    /// The hub may take longer to answer this request than the 30 s it has for others: for a raw port it gives the
    /// service's node up to [`PORT_OPEN_WAIT`] (45 s) to answer, after the wait of `wait_ready`. The wait for its
    /// answer therefore has limits of its own, [`DeviceOptions::port_open_timeout`] and, with `wait_ready`,
    /// [`DeviceOptions::port_wait_ready_timeout`]. Past them the call fails with [`DeviceError::Timeout`].
    ///
    /// An open port is one of the device's streams (§6.3) and is under none of the time limits of a request: the
    /// hub closes a port after `port_idle_s` (600 s by default) with no byte in either direction.
    pub async fn open_port(&self, job: &JobId, port: u16, wait_ready: bool) -> Result<PortStream, DeviceError> {
        let wait = if wait_ready { "?wait_ready=true" } else { "" };
        let uri = Uri::try_from(format!("/v1/jobs/{job}/ports/{port}/connect{wait}"))
            .map_err(|_| DeviceError::InvalidRequest("the job id does not make a path"))?;
        let mut request = Request::new(Empty::<Bytes>::new());
        *request.method_mut() = Method::POST;
        *request.uri_mut() = uri;
        let headers = request.headers_mut();
        headers.insert(CONNECTION, HeaderValue::from_static("Upgrade"));
        headers.insert(UPGRADE, HeaderValue::from_static(PORT_UPGRADE_PROTOCOL));
        let link = self.live().await?;
        let options = &self.inner.options;
        let answer_timeout = if wait_ready {
            options.port_wait_ready_timeout
        } else {
            options.port_open_timeout
        };
        let result = switch_to_port(&link, request, answer_timeout, options).await;
        if matches!(result, Err(DeviceError::NotPaired)) {
            self.inner.set_status(Status::NotPaired);
        }
        result
    }

    /// Closes the client: its connection ends, what waits on it fails, and nothing dials again. It is final.
    pub fn close(&self) {
        let (live, attempt) = {
            let mut state = self.inner.state();
            self.inner.set_status(Status::Closed);
            (state.live.take(), state.attempt.take())
        };
        drop(attempt);
        if let Some(live) = live {
            live.link.streams.close();
            live.link.conn.close(0u32.into(), b"");
        }
    }

    /// The live connection, or the one that an attempt to connect gives.
    async fn live(&self) -> Result<Link, DeviceError> {
        let mut outcome = match next(&self.inner)? {
            Next::Live(link) => return Ok(link),
            Next::Attempt(outcome) => outcome,
        };
        match outcome.wait_for(Option::is_some).await {
            Ok(outcome) => outcome.clone().unwrap_or(Err(DeviceError::Closed)),
            // The attempt ended with no outcome: the client was closed.
            Err(_) => Err(DeviceError::Closed),
        }
    }
}

/// What a request does next: use the live connection, wait for the attempt that is running, or start one.
fn next(inner: &Arc<Inner>) -> Result<Next, DeviceError> {
    let mut state = inner.state();
    match inner.status() {
        Status::Closed => return Err(DeviceError::Closed),
        Status::NotPaired => return Err(DeviceError::NotPaired),
        Status::Disconnected | Status::Connected => {}
    }
    if let Some(live) = &state.live {
        let Some(reason) = live.link.conn.close_reason() else {
            return Ok(Next::Live(live.link.clone()));
        };
        let status = status_after(&reason);
        inner.set_status(status);
        state.live = None;
        if status == Status::NotPaired {
            return Err(DeviceError::NotPaired);
        }
    }
    if let Some(attempt) = &state.attempt
        && attempt.outcome.borrow().is_none()
        && !attempt.task.is_finished()
    {
        return Ok(Next::Attempt(attempt.outcome.clone()));
    }
    if let (Some(retry_at), Some(error)) = (state.retry_at, &state.last_error)
        && Instant::now() < retry_at
    {
        return Err(error.clone());
    }
    let addr = state.hub.endpoint_addr().map_err(|_| DeviceError::InvalidHub)?;
    state.dial_attempts = state.dial_attempts.saturating_add(1);
    let (outcome, waiters) = watch::channel(None);
    let endpoint = inner.endpoint.clone();
    let options = inner.options.clone();
    let hub = state.hub.node_id;
    let client = Arc::downgrade(inner);
    // A task of its own, so that a caller that gives up does not end the attempt. It holds no client: when the last
    // one is dropped, the attempt ends with it.
    let task = spawn(async move {
        let result = attempt(&endpoint, addr, hub, &options).await;
        if let Some(inner) = client.upgrade() {
            outcome.send_replace(Some(inner.settle(result)));
        }
    });
    state.attempt = Some(Attempt {
        outcome: waiters.clone(),
        task: AbortOnDropHandle::new(task),
    });
    Ok(Next::Attempt(waiters))
}

/// One attempt to connect: the dial, and `GET /v1/server` on the new connection.
///
/// The hub checks the NodeId right after the handshake (§6.3), so its answer to that request is also the proof that
/// this device passed.
async fn attempt(
    endpoint: &Endpoint,
    addr: EndpointAddr,
    hub: EndpointKey,
    options: &DeviceOptions,
) -> Result<Link, DeviceError> {
    let conn = match timeout(options.connect_timeout, endpoint.connect(addr, PROTOCOL_ALPN_DEVICE)).await {
        Ok(Ok(conn)) => conn,
        Ok(Err(error)) => return Err(DeviceError::Unreachable(error.to_string())),
        Err(_) => return Err(DeviceError::Timeout("the hub did not answer the dial in time")),
    };
    let streams = Arc::new(Semaphore::new(options.max_streams.min(Semaphore::MAX_PERMITS)));
    // Every request of the client waits for this one, and its answer is small: the whole of it has one limit, so
    // that an answer that comes a byte at a time, each within the limit of a single wait, cannot hold them all.
    let info = match timeout(options.response_timeout, server_info(&conn, &streams, hub, options)).await {
        Ok(info) => info,
        Err(_) => Err(DeviceError::Timeout("the hub did not answer the first request in time")),
    };
    match info {
        Ok(info) => Ok(Link {
            conn,
            streams,
            info: Arc::new(info),
        }),
        Err(error) => {
            conn.close(0u32.into(), b"");
            Err(error)
        }
    }
}

/// `GET /v1/server` on a new connection: the hub's version, name and relay list (§10.2).
async fn server_info(
    conn: &Connection,
    streams: &Arc<Semaphore>,
    hub: EndpointKey,
    options: &DeviceOptions,
) -> Result<ServerInfo, DeviceError> {
    let mut request = Request::new(Empty::<Bytes>::new());
    *request.uri_mut() = Uri::from_static("/v1/server");
    let response = exchange(conn, streams, request, options).await?;
    let info: ServerInfo = response.error_for_status().await?.json(SERVER_INFO_LIMIT).await?;
    // The connection is to the hub of the pairing: an answer about another hub is not to be believed, and its
    // relay list is not to be stored.
    let names_this_hub = |node_id: &str| node_id.parse::<EndpointKey>().is_ok_and(|key| key == hub);
    if !names_this_hub(&info.node_id) || !names_this_hub(&info.address.server) {
        return Err(DeviceError::Protocol("GET /v1/server names another hub".to_string()));
    }
    Ok(info)
}

/// Watches a live connection and records its end, so that the status is right without a request: a revocation
/// closes the connection with `not_paired`.
fn monitor(inner: &Arc<Inner>, conn: Connection) -> AbortOnDropHandle<()> {
    let client = Arc::downgrade(inner);
    AbortOnDropHandle::new(spawn(async move {
        let reason = conn.closed().await;
        if let Some(inner) = client.upgrade() {
            inner.connection_ended(&conn, &reason);
        }
    }))
}

/// Refuses a request that must not go out on a device connection.
fn check_request<B>(request: &Request<B>) -> Result<(), DeviceError> {
    if request.headers().contains_key(AUTHORIZATION) {
        return Err(DeviceError::InvalidRequest(
            "a request on a device connection carries no Authorization header",
        ));
    }
    let uri = request.uri();
    if uri.scheme().is_some() || uri.authority().is_some() || !uri.path().starts_with('/') {
        return Err(DeviceError::InvalidRequest(
            "the URI must be a path with an optional query",
        ));
    }
    Ok(())
}

/// Asks the hub to switch the stream of `request` to a port connection (§7.4). The stream may be still for
/// `answer_timeout` while the hub has not answered.
async fn switch_to_port(
    link: &Link,
    request: Request<Empty<Bytes>>,
    answer_timeout: Duration,
    options: &DeviceOptions,
) -> Result<PortStream, DeviceError> {
    let (response, exchange) = send(
        &link.conn,
        &link.streams,
        request,
        options,
        Mode::Upgrade,
        answer_timeout,
    )
    .await?;
    let status = response.status();
    if status != StatusCode::SWITCHING_PROTOCOLS {
        // A refusal is in the hub's error format.
        Response::new(response, exchange).error_for_status().await?;
        return Err(DeviceError::Protocol(format!(
            "the hub answered {status} to the request for a port"
        )));
    }
    // After a switch to anything else, the bytes of the stream are not those of the port.
    if !is_port_upgrade(response.headers()) {
        return Err(DeviceError::Protocol(format!(
            "the hub's 101 does not switch the stream to {PORT_UPGRADE_PROTOCOL}"
        )));
    }
    let upgraded = hyper::upgrade::on(response)
        .await
        .map_err(|error| stream_failure(&exchange.conn, &exchange.fault, &error))?;
    match upgraded.downcast::<StreamIo>() {
        Ok(parts) => Ok(PortStream::new(parts.io, parts.read_buf)),
        // hyper hands over the stream that it was given.
        Err(_) => Err(DeviceError::Protocol(
            "the stream of the port is not the stream of its request".to_string(),
        )),
    }
}

/// Whether a `101` of the hub switches the stream to the port protocol and to nothing else: it has one `Upgrade`
/// header, which names that protocol. The name is matched whatever its case (RFC 9110 §7.8).
fn is_port_upgrade(headers: &HeaderMap) -> bool {
    let mut protocols = headers.get_all(UPGRADE).iter();
    let first = protocols.next();
    protocols.next().is_none()
        && first.is_some_and(|protocol| {
            protocol
                .as_bytes()
                .eq_ignore_ascii_case(PORT_UPGRADE_PROTOCOL.as_bytes())
        })
}

/// What the stream of an exchange is for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// One request and its response. The stream is then closed in order.
    Request,
    /// A request that asks the hub to switch protocols: on `101` the stream is handed over open.
    Upgrade,
}

/// One exchange on a stream of its own.
async fn exchange<B>(
    conn: &Connection,
    streams: &Arc<Semaphore>,
    request: Request<B>,
    options: &DeviceOptions,
) -> Result<Response, DeviceError>
where
    B: Body + Send + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let (response, exchange) = send(conn, streams, request, options, Mode::Request, options.response_timeout).await?;
    Ok(Response::new(response, exchange))
}

/// Sends `request` on a stream of its own, and gives the hub's answer once its headers are in. Until then the
/// stream may be still for `answer_timeout`.
async fn send<B>(
    conn: &Connection,
    streams: &Arc<Semaphore>,
    mut request: Request<B>,
    options: &DeviceOptions,
    mode: Mode,
    answer_timeout: Duration,
) -> Result<(hyper::Response<Incoming>, Exchange), DeviceError>
where
    B: Body + Send + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    *request.version_mut() = Version::HTTP_11;
    let headers = request.headers_mut();
    headers.insert(HOST, HeaderValue::from_static(DEVICE_HOST));
    if mode == Mode::Request {
        // One exchange per stream: the hub ends the stream when the response is out.
        headers.insert(CONNECTION, HeaderValue::from_static("close"));
    }
    let permit = match timeout(options.stream_timeout, Arc::clone(streams).acquire_owned()).await {
        Ok(Ok(permit)) => permit,
        // Only a closed client closes its streams.
        Ok(Err(_)) => return Err(DeviceError::Closed),
        Err(_) => return Err(DeviceError::Busy),
    };
    let stream = match timeout(options.stream_timeout, conn.open_bi()).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(reason)) => return Err(connection_failure(&reason)),
        Err(_) => return Err(DeviceError::Timeout("the hub accepted no new stream in time")),
    };
    let fault = Arc::new(FaultSlot::default());
    let limit = StallLimit::new(answer_timeout);
    let io = StreamIo::new(stream, Arc::clone(&fault), Arc::clone(&limit), permit);
    // hyper reports a body that fails only as "an error of the user": the stream keeps the reason.
    let request = request.map(|body| {
        let fault = Arc::clone(&fault);
        body.map_err(move |error| {
            fault.record(Fault::RequestBody);
            error
        })
    });
    let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
        .max_header_size(RESPONSE_HEAD_LIMIT)
        .handshake(io)
        .await
        .map_err(|error| stream_failure(conn, &fault, &error))?;
    // A failure reaches the request through its own future: the task only moves the bytes.
    let driver = AbortOnDropHandle::new(match mode {
        Mode::Request => spawn(async move {
            let _ = connection.await;
        }),
        Mode::Upgrade => spawn(async move {
            let _ = connection.with_upgrades().await;
        }),
    });
    let response = sender
        .send_request(request)
        .await
        .map_err(|error| stream_failure(conn, &fault, &error))?;
    // From here on the reader of the body, or of the port, sets the pace.
    limit.lift();
    let exchange = Exchange {
        conn: conn.clone(),
        fault,
        idle: options.body_idle_timeout,
        _driver: driver,
    };
    Ok((response, exchange))
}

/// Why an exchange failed: its own request body if that failed, else the end of its connection if it ended, else
/// what its stream recorded, else HTTP itself.
pub(crate) fn stream_failure(conn: &Connection, fault: &FaultSlot, error: &hyper::Error) -> DeviceError {
    let fault = fault.get();
    let lost = match &fault {
        Some(Fault::RequestBody) => return DeviceError::RequestBody,
        Some(Fault::ConnectionLost(reason)) => Some(reason.clone()),
        _ => conn.close_reason(),
    };
    if let Some(reason) = lost {
        return connection_failure(&reason);
    }
    match fault {
        Some(Fault::Stalled) => DeviceError::Timeout("the hub did not answer in time"),
        // The hub's refusal of a stream over its caps (§6.3): the connection stays.
        Some(Fault::Reset(code)) if code == u64::from(STREAM_REFUSED) => DeviceError::Busy,
        Some(Fault::Reset(code)) => DeviceError::Unreachable(format!("the hub reset the stream (code {code})")),
        _ => DeviceError::Protocol(error.to_string()),
    }
}

/// Whether a connection ended with the hub's `not_paired`.
fn is_not_paired(reason: &ConnectionError) -> bool {
    matches!(
        reason,
        ConnectionError::ApplicationClosed(close) if close.error_code.into_inner() == u64::from(CLOSE_NOT_PAIRED)
    )
}

/// Where the end of its connection leaves a device.
fn status_after(reason: &ConnectionError) -> Status {
    if is_not_paired(reason) {
        Status::NotPaired
    } else {
        Status::Disconnected
    }
}

/// Why a connection ended, as the error of a request.
pub(crate) fn connection_failure(reason: &ConnectionError) -> DeviceError {
    match reason {
        reason if is_not_paired(reason) => DeviceError::NotPaired,
        // Only closing the client ends its connection from this side.
        ConnectionError::LocallyClosed => DeviceError::Closed,
        other => DeviceError::Unreachable(other.to_string()),
    }
}
