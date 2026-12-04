// SPDX-License-Identifier: Apache-2.0

//! The device connection: the client side of `p2pc/device/1` (H2 §6.3).
//!
//! A paired device holds one connection to its hub. Every request runs on a stream of its own, as one HTTP/1.1
//! exchange with the hub's REST API; the device's NodeId is its credential, so a request carries no `Authorization`.
//!
//! - **Connecting.** The first request dials. The hub checks the NodeId right after the handshake and closes a NodeId
//!   that is not a live device with `not_paired` (§5.5): that answer is final here, and nothing dials again. Every new
//!   connection first asks `GET /v1/server`, which proves that the device passed the check and refreshes the hub's
//!   relay list (§10.2).
//! - **Losing the connection.** The next request dials again. After a failed attempt, requests fail at once with the
//!   last error until a wait has passed (250 ms, doubling to 10 s), so that an unreachable hub is not dialled by
//!   every request and a hub over its limits is not hammered.

use std::fmt;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Empty;
use hyper::body::Body;
use hyper::header::{AUTHORIZATION, CONNECTION, HOST, HeaderValue};
use hyper::{Request, Uri, Version};
use iroh::Endpoint;
use iroh::endpoint::{Connection, ConnectionError};
use n0_future::task::{AbortOnDropHandle, spawn};
use n0_future::time::{Instant, timeout};
use p2pc_proto::PROTOCOL_ALPN_DEVICE;
use p2pc_proto::api::ServerInfo;
use p2pc_proto::device::CLOSE_NOT_PAIRED;
use tokio::sync::watch;

use crate::backoff::retry_delay;
use crate::hub::HubAddr;
use crate::io::{Fault, FaultSlot, StreamIo};
use crate::response::Exchange;
pub use crate::response::{Response, ResponseBody};

/// The `Host` of every request: a name that is nobody's. The hub serves the stream in-process and does not use it.
pub const DEVICE_HOST: &str = "p2pc-device.invalid";

/// How long a dial may take. A relayed handshake takes well under a second (E9); this bounds a hub that is off.
pub const DEVICE_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// How long the hub may take to accept a new stream.
pub const DEVICE_STREAM_TIMEOUT: Duration = Duration::from_secs(15);

/// The wait after a first failed attempt to connect. It doubles after each further failure.
pub const DEVICE_RECONNECT_BASE: Duration = Duration::from_millis(250);

/// The longest wait between two attempts to connect.
pub const DEVICE_RECONNECT_MAX: Duration = Duration::from_secs(10);

/// QUIC reset code of a stream that the hub refuses because it is over its stream budget (§6.3). The connection
/// stays.
pub const STREAM_REFUSED: u64 = 1;

/// The most that `GET /v1/server` may answer.
const SERVER_INFO_LIMIT: usize = 64 * 1024;

/// The time limits of a device connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceOptions {
    /// How long a dial may take.
    pub connect_timeout: Duration,
    /// How long the hub may take to accept a new stream.
    pub stream_timeout: Duration,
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
}

/// Why a request over the device connection failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DeviceError {
    /// The hub closed the connection with `not_paired` (§5.5): the device was never paired, was revoked or has
    /// expired. One answer for all three.
    #[error("this device is not paired with the hub")]
    NotPaired,
    /// The request must not be sent as it is. Nothing was sent.
    #[error("invalid request: {0}")]
    InvalidRequest(&'static str),
    /// The hub's NodeId is not a valid public key.
    #[error("the hub's NodeId is not a valid public key")]
    InvalidHub,
    /// The hub could not be reached, or the connection was lost.
    #[error("the hub could not be reached: {0}")]
    Unreachable(String),
    /// The hub refused the stream: it is over its stream budget (§6.3). The connection stays, and the request can
    /// be made again later.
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
    /// The connection. Held across an attempt to connect, so that only one runs at a time.
    live: tokio::sync::Mutex<Option<Live>>,
    /// What is read without waiting for an attempt in flight.
    shared: Mutex<Shared>,
    status: watch::Sender<Status>,
}

/// A connection that passed the device check.
struct Live {
    conn: Connection,
    info: ServerInfo,
    /// Records the end of the connection. It stops when the connection is replaced or the client is dropped.
    _monitor: AbortOnDropHandle<()>,
}

struct Shared {
    hub: HubAddr,
    dial_attempts: u32,
    /// Failed attempts to connect in a row.
    failures: u32,
    /// No new attempt before this instant: until then a request fails at once with `last_error`.
    retry_at: Option<Instant>,
    last_error: Option<DeviceError>,
}

impl Inner {
    fn shared(&self) -> std::sync::MutexGuard<'_, Shared> {
        self.shared.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Records the status. `not_paired` is final: nothing replaces it.
    fn set_status(&self, status: Status) {
        self.status.send_if_modified(|current| {
            if *current == Status::NotPaired || *current == status {
                return false;
            }
            *current = status;
            true
        });
    }

    /// Records what the end of a connection, or a failed request, says about the device.
    fn note(&self, error: &DeviceError) {
        if *error == DeviceError::NotPaired {
            self.set_status(Status::NotPaired);
        }
    }
}

impl fmt::Debug for DeviceClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceClient")
            .field("hub", &self.inner.shared().hub.node_id)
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
                live: tokio::sync::Mutex::new(None),
                shared: Mutex::new(Shared {
                    hub,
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
        *self.inner.status.borrow()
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
        self.inner.shared().hub.clone()
    }

    /// How many times this client dialled. For diagnostics and tests.
    #[must_use]
    pub fn dial_attempts(&self) -> u32 {
        self.inner.shared().dial_attempts
    }

    /// Connects, if there is no live connection, and gives the hub's answer to `GET /v1/server` on that connection.
    pub async fn connect(&self) -> Result<ServerInfo, DeviceError> {
        self.live().await.map(|(_, info)| info)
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
        let (conn, _) = self.live().await?;
        let result = exchange(&conn, request, &self.inner.options).await;
        if let Err(error) = &result {
            self.inner.note(error);
        }
        result
    }

    /// The live connection, or a new one.
    async fn live(&self) -> Result<(Connection, ServerInfo), DeviceError> {
        let inner = &self.inner;
        let mut live = inner.live.lock().await;
        if self.status() == Status::NotPaired {
            return Err(DeviceError::NotPaired);
        }
        if let Some(current) = live.as_ref() {
            let Some(reason) = current.conn.close_reason() else {
                return Ok((current.conn.clone(), current.info.clone()));
            };
            *live = None;
            let error = connection_failure(&reason);
            inner.note(&error);
            inner.set_status(Status::Disconnected);
            if error == DeviceError::NotPaired {
                return Err(error);
            }
        }
        if let Some(error) = self.backing_off() {
            return Err(error);
        }
        match self.attempt().await {
            Ok((conn, info)) => {
                {
                    let mut shared = inner.shared();
                    shared.failures = 0;
                    shared.retry_at = None;
                    shared.last_error = None;
                }
                *live = Some(Live {
                    conn: conn.clone(),
                    info: info.clone(),
                    _monitor: monitor(inner, conn.clone()),
                });
                inner.set_status(Status::Connected);
                Ok((conn, info))
            }
            Err(error) => {
                inner.note(&error);
                if error != DeviceError::NotPaired {
                    let mut shared = inner.shared();
                    shared.failures = shared.failures.saturating_add(1);
                    let wait = retry_delay(
                        inner.options.reconnect_base,
                        inner.options.reconnect_max,
                        shared.failures,
                    );
                    shared.retry_at = Instant::now().checked_add(wait);
                    shared.last_error = Some(error.clone());
                }
                Err(error)
            }
        }
    }

    /// The last error, while the wait after a failed attempt lasts.
    fn backing_off(&self) -> Option<DeviceError> {
        let shared = self.inner.shared();
        match (shared.retry_at, &shared.last_error) {
            (Some(retry_at), Some(error)) if Instant::now() < retry_at => Some(error.clone()),
            _ => None,
        }
    }

    /// One attempt to connect: the dial, and `GET /v1/server` on the new connection.
    async fn attempt(&self) -> Result<(Connection, ServerInfo), DeviceError> {
        let conn = self.dial().await?;
        let info = match self.server_info(&conn).await {
            Ok(info) => info,
            Err(error) => {
                conn.close(0u32.into(), b"");
                return Err(error);
            }
        };
        Ok((conn, info))
    }

    async fn dial(&self) -> Result<Connection, DeviceError> {
        let addr = {
            let mut shared = self.inner.shared();
            shared.dial_attempts = shared.dial_attempts.saturating_add(1);
            shared.hub.endpoint_addr().map_err(|_| DeviceError::InvalidHub)?
        };
        let dial = self.inner.endpoint.connect(addr, PROTOCOL_ALPN_DEVICE);
        match timeout(self.inner.options.connect_timeout, dial).await {
            Ok(Ok(conn)) => Ok(conn),
            Ok(Err(error)) => Err(DeviceError::Unreachable(error.to_string())),
            Err(_) => Err(DeviceError::Timeout("the hub did not answer the dial in time")),
        }
    }

    /// `GET /v1/server` on a new connection. The hub checks the NodeId right after the handshake (§6.3), so its
    /// answer is also the proof that this device passed. The answer refreshes the relay list (§10.2).
    async fn server_info(&self, conn: &Connection) -> Result<ServerInfo, DeviceError> {
        let mut request = Request::new(Empty::<Bytes>::new());
        *request.uri_mut() = Uri::from_static("/v1/server");
        let response = exchange(conn, request, &self.inner.options).await?;
        let info: ServerInfo = response.error_for_status().await?.json(SERVER_INFO_LIMIT).await?;
        let mut shared = self.inner.shared();
        let hub = shared.hub.node_id.to_string();
        if info.node_id != hub || info.address.server != hub {
            return Err(DeviceError::Protocol("GET /v1/server names another hub".to_string()));
        }
        // The address was validated when it was parsed. An empty list would leave a device that is relay-only with
        // no way back to its hub, so the stored list stays.
        if !info.address.relays.is_empty() {
            shared.hub.relays.clone_from(&info.address.relays);
        }
        drop(shared);
        Ok(info)
    }
}

/// Watches a live connection and records its end, so that the status is right without a request: a revocation
/// closes the connection with `not_paired`.
fn monitor(inner: &Arc<Inner>, conn: Connection) -> AbortOnDropHandle<()> {
    let inner: Weak<Inner> = Arc::downgrade(inner);
    AbortOnDropHandle::new(spawn(async move {
        let reason = conn.closed().await;
        let Some(inner) = inner.upgrade() else { return };
        let mut live = inner.live.lock().await;
        // A newer connection has its own monitor.
        if live
            .as_ref()
            .is_some_and(|current| current.conn.stable_id() == conn.stable_id())
        {
            inner.note(&connection_failure(&reason));
            inner.set_status(Status::Disconnected);
            *live = None;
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
    let (send, recv) = match timeout(options.stream_timeout, conn.open_bi()).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(reason)) => return Err(connection_failure(&reason)),
        Err(_) => return Err(DeviceError::Timeout("the hub accepted no new stream in time")),
    };
    let fault = Arc::new(FaultSlot::default());
    let io = StreamIo::new(send, recv, Arc::clone(&fault));
    let (mut sender, connection) = hyper::client::conn::http1::handshake(io)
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
    let (parts, incoming) = response.into_parts();
    Ok(Response {
        status: parts.status,
        headers: parts.headers,
        body: ResponseBody {
            incoming,
            exchange: Exchange {
                conn: conn.clone(),
                fault,
                _driver: driver,
            },
        },
    })
}

/// Why an exchange failed: the end of its connection if it ended, else what its stream recorded, else HTTP itself.
pub(crate) fn stream_failure(conn: &Connection, fault: &FaultSlot, error: &dyn fmt::Display) -> DeviceError {
    let fault = fault.get();
    let lost = match &fault {
        Some(Fault::ConnectionLost(reason)) => Some(reason.clone()),
        _ => conn.close_reason(),
    };
    if let Some(reason) = lost {
        return connection_failure(&reason);
    }
    match fault {
        Some(Fault::Reset(STREAM_REFUSED)) => DeviceError::Busy,
        Some(Fault::Reset(code)) => DeviceError::Unreachable(format!("the hub reset the stream (code {code})")),
        _ => DeviceError::Protocol(error.to_string()),
    }
}

/// Why a connection ended.
fn connection_failure(reason: &ConnectionError) -> DeviceError {
    match reason {
        ConnectionError::ApplicationClosed(close) if close.error_code.into_inner() == u64::from(CLOSE_NOT_PAIRED) => {
            DeviceError::NotPaired
        }
        other => DeviceError::Unreachable(other.to_string()),
    }
}
