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
//! - **Limits.** A request waits for the response's headers only while bytes move on its stream; the reader of a
//!   body waits a bounded time for each piece; a device runs a bounded number of exchanges at once, under the hub's
//!   own cap.

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper::body::Body;
use hyper::header::{AUTHORIZATION, CONNECTION, HOST, HeaderValue};
use hyper::{Request, Uri, Version};
use iroh::endpoint::{Connection, ConnectionError};
use iroh::{Endpoint, EndpointAddr};
use n0_future::task::{AbortOnDropHandle, spawn};
use n0_future::time::{Instant, timeout};
use p2pc_proto::PROTOCOL_ALPN_DEVICE;
use p2pc_proto::api::ServerInfo;
use p2pc_proto::device::{CLOSE_NOT_PAIRED, DEFAULT_STREAMS_PER_DEVICE};
use p2pc_proto::pair::EndpointKey;
use tokio::sync::{Semaphore, watch};

use crate::backoff::retry_delay;
use crate::hub::HubAddr;
use crate::io::{Fault, FaultSlot, StallLimit, StreamIo};
use crate::response::Exchange;
pub use crate::response::{Response, ResponseBody};

/// The `Host` of every request: a name that is nobody's. The hub serves the stream in-process and does not use it.
pub const DEVICE_HOST: &str = "p2pc-device.invalid";

/// How long a dial may take. A relayed handshake takes well under a second (E9); this bounds a hub that is off.
pub const DEVICE_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// How long a request may wait for a stream.
pub const DEVICE_STREAM_TIMEOUT: Duration = Duration::from_secs(15);

/// How long a request may wait for the response's headers while no byte moves on its stream. The hub answers a
/// request within 30 s, and `wait_ready` (§7.4) holds one for up to 30 s more than its own work: this is above both.
pub const DEVICE_RESPONSE_TIMEOUT: Duration = Duration::from_secs(40);

/// How long the reader of a response body waits for its next piece. The hub ends a streaming answer that has
/// nothing to send after 60 s (H1 §10): this is above it.
pub const DEVICE_BODY_IDLE_TIMEOUT: Duration = Duration::from_secs(75);

/// How many exchanges a device runs at once: the hub's cap on the streams of one device (§6.3).
pub const DEVICE_MAX_STREAMS: usize = DEFAULT_STREAMS_PER_DEVICE;

/// The wait after a first failed attempt to connect. It doubles after each further failure.
pub const DEVICE_RECONNECT_BASE: Duration = Duration::from_millis(250);

/// The longest wait between two attempts to connect.
pub const DEVICE_RECONNECT_MAX: Duration = Duration::from_secs(10);

/// QUIC reset code of a stream that the hub refuses because it is over its stream budget (§6.3). The connection
/// stays.
pub const STREAM_REFUSED: u64 = 1;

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
    /// direction. An upload that keeps moving is not cut.
    pub response_timeout: Duration,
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
    match server_info(&conn, &streams, hub, options).await {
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

/// One exchange on a stream of its own.
async fn exchange<B>(
    conn: &Connection,
    streams: &Arc<Semaphore>,
    mut request: Request<B>,
    options: &DeviceOptions,
) -> Result<Response, DeviceError>
where
    B: Body + Send + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    *request.version_mut() = Version::HTTP_11;
    let headers = request.headers_mut();
    headers.insert(HOST, HeaderValue::from_static(DEVICE_HOST));
    // One exchange per stream: the hub ends the stream when the response is out.
    headers.insert(CONNECTION, HeaderValue::from_static("close"));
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
    let limit = StallLimit::new(options.response_timeout);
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
    let driver = AbortOnDropHandle::new(spawn(async move {
        // A failure reaches the request through its own future: this task only moves the bytes.
        let _ = connection.await;
    }));
    let response = sender
        .send_request(request)
        .await
        .map_err(|error| stream_failure(conn, &fault, &error))?;
    // From here on the reader of the body sets the pace.
    limit.lift();
    let (parts, incoming) = response.into_parts();
    Ok(Response {
        status: parts.status,
        headers: parts.headers,
        body: ResponseBody {
            incoming,
            exchange: Exchange {
                conn: conn.clone(),
                fault,
                idle: options.body_idle_timeout,
                _driver: driver,
            },
        },
    })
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
        Some(Fault::Reset(STREAM_REFUSED)) => DeviceError::Busy,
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
fn connection_failure(reason: &ConnectionError) -> DeviceError {
    match reason {
        reason if is_not_paired(reason) => DeviceError::NotPaired,
        // Only closing the client ends its connection from this side.
        ConnectionError::LocallyClosed => DeviceError::Closed,
        other => DeviceError::Unreachable(other.to_string()),
    }
}
