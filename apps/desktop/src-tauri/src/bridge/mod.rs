// SPDX-License-Identifier: Apache-2.0

//! The window's transport into the app's own device connection (H2 §9.1, D3).
//!
//! The web app talks to the hub through a `DeviceTransport`: in a browser, `p2pc-device` compiled to WebAssembly; in
//! this app, the `device_*` commands (`glue`), which `apps/web/src/transport/tauri.ts` calls. They run on the app's
//! own [`DeviceLink`], the client its own hub calls use, so the window never holds a device key (§8.9). What crosses is
//! the WebAssembly binding's values and failures ([`wire`]), so the web app reads both transports the same way.
//!
//! What the window holds is kept here under ids, which are never reused:
//!
//! - a **session** for each device connection the window opened. A page that is reloaded cannot close its sessions,
//!   so past [`MAX_SESSIONS`] the oldest is let go, with everything it held;
//! - the **answers** whose bodies it reads, its **service ports**, its **uploads** and its **joins**, each tied to the
//!   session that made it. A call that names one of another session, or one that was let go, gets `closed`.
//!
//! The device connection has [`DEFAULT_STREAMS_PER_DEVICE`] streams, shared with the app's own calls, and an answer
//! that is not read to its end, an open port and an upload each hold one. So the window's are bounded across its
//! sessions: past [`MAX_READING`] answers being read the one read least recently is let go, and past [`MAX_PORTS`]
//! ports or [`MAX_UPLOADS`] uploads a new one is refused with `busy`.
//!
//! Everything that waits on the connection runs on the link's runtime, as the link's own requests do, and stops when
//! the call that waits for it is dropped.

mod body;
#[cfg(feature = "app")]
pub mod glue;
pub mod wire;

use std::collections::{HashMap, VecDeque};
use std::future::{Future, poll_fn};
use std::pin::pin;
use std::str::FromStr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::Poll;
use std::time::Duration;

use bytes::Bytes;
use p2pc_device::device::{DeviceError, PortStream, Response, ResponseBody};
use p2pc_device::invite::{AssistedJoin, JoinError, JoinOptions, JoinParams};
use p2pc_proto::device::DEFAULT_STREAMS_PER_DEVICE;
use p2pc_proto::ids::JobId;
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::runtime::Handle;
use tokio::sync::{Mutex as AsyncMutex, RwLock, mpsc, watch};
use tokio::task::JoinHandle;

use crate::device::DeviceLink;
use crate::device::link::LinkDevice;
pub use wire::{Answer, Call, Connected, Failure, JoinFailure, JoinStep, Joined, Opened, UploadStart};
use wire::{
    HubJson, decode_invite, header_pairs, http_request, phrase_words, relay_of, status_name, status_of, upload_request,
};

/// The sessions the window may hold. Past it, the oldest is let go.
pub const MAX_SESSIONS: usize = 4;

/// The answers the window may read at once, across its sessions: each holds a stream until it is read to its end. Past
/// it, the one read least recently is let go.
pub const MAX_READING: usize = 6;

/// The answers the window may hold, read to their end or not. Past it, the one read least recently is let go.
pub const MAX_RESPONSES: usize = 64;

/// The service ports the window may hold open, across its sessions (the chat opens one per question).
pub const MAX_PORTS: usize = 4;

/// The uploads the window may have under way, across its sessions.
pub const MAX_UPLOADS: usize = 2;

/// The joins the window may hold, across its sessions. A closed one gives way to a new one.
pub const MAX_JOINS: usize = 4;

// The window's streams leave some of the device's to the app's own calls.
const _: () = assert!(MAX_READING + MAX_PORTS + MAX_UPLOADS < DEFAULT_STREAMS_PER_DEVICE);

/// How long the link may take to bind its endpoint for a call. Nothing is dialled then.
const LINK_TIMEOUT: Duration = Duration::from_secs(10);

/// The most one read of a service port gives, as in the WebAssembly binding.
const READ_CHUNK: usize = 64 * 1024;

/// Runs `op` until it finishes (`Some`) or `closed` turns true (`None`); the WebAssembly binding's rule
/// (`crates/p2pc-device-wasm/src/closing.rs`). What is already closed runs nothing, and so does what has lost its
/// sender.
async fn unless_closed<T>(closed: &watch::Receiver<bool>, op: impl Future<Output = T>) -> Option<T> {
    let mut closed = closed.clone();
    let mut ended = pin!(async move {
        // An error means the sender is gone, and what it closes with it.
        let _ = closed.wait_for(|&flag| flag).await;
    });
    let mut op = pin!(op);
    poll_fn(|cx| {
        if ended.as_mut().poll(cx).is_ready() {
            return Poll::Ready(None);
        }
        op.as_mut().poll(cx).map(Some)
    })
    .await
}

/// A task on the link's runtime, stopped when dropped: nobody waits for it any more.
struct Stopping<T>(JoinHandle<T>);

impl<T> Stopping<T> {
    /// Its output; `closed` when it could not run to its end (the runtime is shutting down).
    async fn wait(mut self) -> Result<T, Failure> {
        (&mut self.0).await.map_err(|_| Failure::closed())
    }
}

impl<T> Drop for Stopping<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Runs `future` on the link's runtime and waits for it.
async fn on<T: Send + 'static>(
    runtime: &Handle,
    future: impl Future<Output = T> + Send + 'static,
) -> Result<T, Failure> {
    Stopping(runtime.spawn(future)).wait().await
}

/// `op`, unless the session is let go first: then `closed`.
async fn in_session<T>(
    session: &watch::Receiver<bool>,
    op: impl Future<Output = Result<T, Failure>>,
) -> Result<T, Failure> {
    unless_closed(session, op).await.unwrap_or(Err(Failure::closed()))
}

/// One device connection of the window.
struct Session {
    id: u64,
    /// Turns true when the session is let go: what waits in it ends.
    closed: watch::Sender<bool>,
}

/// An answer's body as the window reads it.
enum Body {
    Reading(ResponseBody),
    /// Read to its end.
    Done,
    /// A read failed. Every later read fails the same way, so a body cut short never reads as a whole one.
    Failed(Failure),
}

impl Body {
    /// Keeps the failure for later reads, and gives it.
    fn fail(&mut self, error: &DeviceError) -> Failure {
        let failure = Failure::from(error);
        *self = Self::Failed(failure.clone());
        failure
    }
}

/// A body that a session holds, as one read takes it: the body, the runtime it is read on, and the session's end.
struct ReadBody {
    body: Arc<AsyncMutex<Body>>,
    runtime: Handle,
    closed: watch::Receiver<bool>,
}

struct HeldResponse {
    session: u64,
    /// When it was last read, or made: on the bridge's clock.
    used: u64,
    /// Whether it may still hold a stream: neither read to its end nor failed.
    reading: bool,
    body: Arc<AsyncMutex<Body>>,
    runtime: Handle,
}

/// A connection to a service port (§7.4).
struct Port {
    /// `None` once the service finished sending, or the port was closed.
    reader: AsyncMutex<Option<ReadHalf<PortStream>>>,
    /// `None` once the sending side was finished, or the port was closed.
    writer: AsyncMutex<Option<WriteHalf<PortStream>>>,
    closed: watch::Sender<bool>,
    runtime: Handle,
}

impl Port {
    fn new(stream: PortStream, runtime: Handle) -> Self {
        let (reader, writer) = tokio::io::split(stream);
        Self {
            reader: AsyncMutex::new(Some(reader)),
            writer: AsyncMutex::new(Some(writer)),
            closed: watch::Sender::new(false),
            runtime,
        }
    }

    /// Both directions end, and what waits on the port ends too.
    fn close(&self) {
        self.closed.send_replace(true);
        if let Ok(mut reader) = self.reader.try_lock() {
            *reader = None;
        }
        if let Ok(mut writer) = self.writer.try_lock() {
            *writer = None;
        }
    }
}

/// An upload under way (§7.5).
struct Upload {
    session: u64,
    /// The way into the request's body.
    pieces: mpsc::Sender<Bytes>,
    /// The request on its way; taken by the call that waits for its answer.
    answer: Option<Stopping<Result<Response, DeviceError>>>,
    /// Turns true when the upload is given up: a piece that waits for room is not sent.
    closed: watch::Sender<bool>,
    runtime: Handle,
}

/// A phone-assisted join of one PC (§5.4), from its join request on.
struct Join {
    /// `reveal` and `deliver` change the join, so each has it to itself; `approved` and `withdraw` only read it, so a
    /// request can be withdrawn while its approval is waited for.
    join: Arc<RwLock<AssistedJoin>>,
    closed: watch::Sender<bool>,
    runtime: Handle,
}

/// What a session holds, with the session.
struct Owned<T> {
    session: u64,
    item: Arc<T>,
}

/// Everything the window holds.
#[derive(Default)]
struct Held {
    /// The last id given: sessions and what they hold share one count, never reused.
    last_id: u64,
    /// One tick per answer made or read.
    clock: u64,
    sessions: VecDeque<Session>,
    responses: HashMap<u64, HeldResponse>,
    ports: HashMap<u64, Owned<Port>>,
    uploads: HashMap<u64, Upload>,
    joins: HashMap<u64, Owned<Join>>,
}

impl Held {
    fn next_id(&mut self) -> u64 {
        self.last_id += 1;
        self.last_id
    }

    fn tick(&mut self) -> u64 {
        self.clock += 1;
        self.clock
    }

    /// The session's end, as what waits in it watches it; `None` when the window does not hold the session.
    fn session(&self, id: u64) -> Option<watch::Receiver<bool>> {
        self.sessions
            .iter()
            .find(|session| session.id == id)
            .map(|session| session.closed.subscribe())
    }

    fn holds_session(&self, id: u64) -> bool {
        self.sessions.iter().any(|session| session.id == id)
    }

    /// Lets the session go, with what it held: its ports close, its uploads are given up, its joins close.
    fn let_go(&mut self, id: u64) {
        let Some(at) = self.sessions.iter().position(|session| session.id == id) else {
            return;
        };
        if let Some(session) = self.sessions.remove(at) {
            session.closed.send_replace(true);
        }
        self.responses.retain(|_, response| response.session != id);
        self.ports.retain(|_, port| {
            let mine = port.session == id;
            if mine {
                port.item.close();
            }
            !mine
        });
        self.uploads.retain(|_, upload| {
            let mine = upload.session == id;
            if mine {
                upload.closed.send_replace(true);
            }
            !mine
        });
        self.joins.retain(|_, join| {
            let mine = join.session == id;
            if mine {
                join.item.closed.send_replace(true);
            }
            !mine
        });
    }

    /// Keeps `response` for the window to read, and gives its head.
    fn add_response(&mut self, session: u64, response: Response, runtime: Handle) -> Answer {
        let id = self.next_id();
        let used = self.tick();
        let answer = Answer {
            response: id,
            status: response.status().as_u16(),
            headers: header_pairs(response.headers()),
        };
        self.responses.insert(
            id,
            HeldResponse {
                session,
                used,
                reading: true,
                body: Arc::new(AsyncMutex::new(Body::Reading(response.into_body()))),
                runtime,
            },
        );
        self.trim_responses();
        answer
    }

    /// Lets go of the answers read least recently: past [`MAX_READING`] among those that hold a stream, and past
    /// [`MAX_RESPONSES`] in all.
    fn trim_responses(&mut self) {
        while self.responses.values().filter(|response| response.reading).count() > MAX_READING {
            let oldest = self
                .responses
                .iter()
                .filter(|(_, response)| response.reading)
                .min_by_key(|(_, response)| response.used)
                .map(|(id, _)| *id);
            let Some(id) = oldest else { break };
            self.responses.remove(&id);
        }
        while self.responses.len() > MAX_RESPONSES {
            let oldest = self
                .responses
                .iter()
                .min_by_key(|(_, response)| response.used)
                .map(|(id, _)| *id);
            let Some(id) = oldest else { break };
            self.responses.remove(&id);
        }
    }

    /// Room for a join: below [`MAX_JOINS`], or once a closed one is let go.
    fn room_for_join(&mut self) -> bool {
        if self.joins.len() < MAX_JOINS {
            return true;
        }
        let closed = self
            .joins
            .iter()
            .filter(|(_, join)| *join.item.closed.borrow())
            .map(|(id, _)| *id)
            .min();
        closed.is_some_and(|id| self.joins.remove(&id).is_some())
    }
}

/// The window's transport: its sessions, and what they hold, over the app's link.
pub struct Bridge {
    /// The app's device connection; `None` on a PC whose app has none.
    link: Option<Arc<DeviceLink>>,
    held: Mutex<Held>,
}

impl std::fmt::Debug for Bridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Bridge").finish_non_exhaustive()
    }
}

impl Bridge {
    /// The bridge over the app's `link`.
    pub fn new(link: Option<Arc<DeviceLink>>) -> Self {
        Self {
            link,
            held: Mutex::new(Held::default()),
        }
    }

    fn held(&self) -> MutexGuard<'_, Held> {
        // Nothing in here is half made when a thread panics with the lock: what it holds stays usable.
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The app's client of its hub, as its own calls get it. The link binds its endpoint the first time, which blocks.
    async fn device(&self) -> Result<LinkDevice, Failure> {
        // A PC that made no cloud has no device connection: there is no device to speak as.
        let link = self.link.clone().ok_or(Failure::new("not_paired"))?;
        tokio::task::spawn_blocking(move || link.device(LINK_TIMEOUT))
            .await
            .map_err(|_| Failure::new("other"))?
            .map_err(Failure::from)
    }

    /// The session's end, or `closed` when the window does not hold it.
    fn live(&self, session: u64) -> Result<watch::Receiver<bool>, Failure> {
        self.held().session(session).ok_or(Failure::closed())
    }

    // --- Sessions ---

    /// A new session over the app's connection, and the connection as it is now. Nothing is dialled.
    pub async fn open(&self) -> Result<Opened, Failure> {
        let device = self.device().await?;
        let mut held = self.held();
        let id = held.next_id();
        held.sessions.push_back(Session {
            id,
            closed: watch::Sender::new(false),
        });
        while held.sessions.len() > MAX_SESSIONS {
            let Some(oldest) = held.sessions.front().map(|session| session.id) else {
                break;
            };
            held.let_go(oldest);
        }
        Ok(Opened {
            session: id,
            status: status_name(device.client.status()),
            hub: HubJson::from(&device.client.hub()),
            relay: relay_of(&device.endpoint),
        })
    }

    /// Lets the session go, with what it held. The app's connection stays: its own calls use it.
    pub fn close(&self, session: u64) {
        self.held().let_go(session);
    }

    /// Connects if needed, and gives the hub's answer to `GET /v1/server` on the live connection.
    pub async fn connect(&self, session: u64) -> Result<Connected, Failure> {
        let closed = self.live(session)?;
        let device = self.device().await?;
        let client = device.client.clone();
        let server = in_session(&closed, async {
            on(&device.runtime, async move { client.connect().await })
                .await?
                .map_err(|error| Failure::from(&error))
        })
        .await?;
        Ok(Connected {
            server,
            status: status_name(device.client.status()),
            hub: HubJson::from(&device.client.hub()),
            relay: relay_of(&device.endpoint),
        })
    }

    /// The status once it is no longer `current`; `closed` once the session is let go.
    pub async fn status_changed(&self, session: u64, current: &str) -> Result<&'static str, Failure> {
        let closed = self.live(session)?;
        let device = self.device().await?;
        let client = device.client.clone();
        let current = status_of(current);
        let changed = on(&device.runtime, async move { client.status_changed(current).await });
        match unless_closed(&closed, changed).await {
            Some(status) => status.map(status_name),
            None => Ok("closed"),
        }
    }

    // --- Requests ---

    /// Sends one request on its own stream, and gives the answer's head once it is in. Its body is read with
    /// [`Bridge::chunk`] or [`Bridge::bytes`].
    pub async fn request(&self, session: u64, call: Call) -> Result<Answer, Failure> {
        // Checked before anything is dialled.
        let request = http_request(call)?;
        let closed = self.live(session)?;
        let device = self.device().await?;
        let client = device.client.clone();
        let response = in_session(&closed, async {
            on(&device.runtime, async move { client.request(request).await })
                .await?
                .map_err(|error| Failure::from(&error))
        })
        .await?;
        let mut held = self.held();
        if !held.holds_session(session) {
            return Err(Failure::closed());
        }
        Ok(held.add_response(session, response, device.runtime))
    }

    /// The body of `response` that the session holds, made the one read most recently.
    fn body(&self, session: u64, response: u64) -> Result<ReadBody, Failure> {
        let mut held = self.held();
        let closed = held.session(session).ok_or(Failure::closed())?;
        let used = held.tick();
        let entry = held
            .responses
            .get_mut(&response)
            .filter(|entry| entry.session == session)
            .ok_or(Failure::closed())?;
        entry.used = used;
        Ok(ReadBody {
            body: Arc::clone(&entry.body),
            runtime: entry.runtime.clone(),
            closed,
        })
    }

    /// The body no longer holds a stream: it no longer counts among those being read.
    fn read_out(&self, response: u64) {
        if let Some(entry) = self.held().responses.get_mut(&response) {
            entry.reading = false;
        }
    }

    /// The next piece of the body, or nothing at its end.
    pub async fn chunk(&self, session: u64, response: u64) -> Result<Vec<u8>, Failure> {
        let ReadBody { body, runtime, closed } = self.body(session, response)?;
        let read = in_session(&closed, async {
            on(&runtime, async move {
                let mut body = body.lock().await;
                let read = match &mut *body {
                    Body::Reading(reader) => reader.chunk().await,
                    Body::Done => return Ok(None),
                    Body::Failed(failure) => return Err(failure.clone()),
                };
                match read {
                    Ok(Some(piece)) => Ok(Some(piece.to_vec())),
                    Ok(None) => {
                        *body = Body::Done;
                        Ok(None)
                    }
                    Err(error) => Err(body.fail(&error)),
                }
            })
            .await?
        })
        .await;
        match read {
            Ok(Some(piece)) => Ok(piece),
            Ok(None) => {
                self.read_out(response);
                Ok(Vec::new())
            }
            Err(failure) => {
                self.read_out(response);
                Err(failure)
            }
        }
    }

    /// The rest of the body (nothing once it was read to its end); `too_large` past `limit` bytes.
    pub async fn bytes(&self, session: u64, response: u64, limit: usize) -> Result<Vec<u8>, Failure> {
        let ReadBody { body, runtime, closed } = self.body(session, response)?;
        let read = in_session(&closed, async {
            on(&runtime, async move {
                let mut body = body.lock().await;
                let reader = match std::mem::replace(&mut *body, Body::Done) {
                    Body::Reading(reader) => reader,
                    Body::Done => return Ok(Vec::new()),
                    Body::Failed(failure) => {
                        *body = Body::Failed(failure.clone());
                        return Err(failure);
                    }
                };
                match reader.collect(limit).await {
                    Ok(bytes) => Ok(bytes.to_vec()),
                    Err(error) => Err(body.fail(&error)),
                }
            })
            .await?
        })
        .await;
        self.read_out(response);
        read
    }

    // --- Service ports ---

    /// Opens a connection to `port` of the service `job` (§7.4).
    pub async fn open_port(&self, session: u64, job: &str, port: u16, wait_ready: bool) -> Result<u64, Failure> {
        let job = JobId::from_str(job).map_err(|_| Failure::invalid_request())?;
        let closed = self.live(session)?;
        if self.held().ports.len() >= MAX_PORTS {
            return Err(Failure::new("busy"));
        }
        let device = self.device().await?;
        let client = device.client.clone();
        let stream = in_session(&closed, async {
            on(&device.runtime, async move {
                client.open_port(&job, port, wait_ready).await
            })
            .await?
            .map_err(|error| Failure::from(&error))
        })
        .await?;
        let mut held = self.held();
        if !held.holds_session(session) {
            return Err(Failure::closed());
        }
        // Another call took the room meanwhile: this stream is dropped, which ends it.
        if held.ports.len() >= MAX_PORTS {
            return Err(Failure::new("busy"));
        }
        let id = held.next_id();
        held.ports.insert(
            id,
            Owned {
                session,
                item: Arc::new(Port::new(stream, device.runtime)),
            },
        );
        Ok(id)
    }

    /// The session's port, and the session's end; `None` when the session does not hold it.
    fn port(&self, session: u64, port: u64) -> Option<(Arc<Port>, watch::Receiver<bool>)> {
        let held = self.held();
        let closed = held.session(session)?;
        let port = held.ports.get(&port).filter(|owned| owned.session == session)?;
        Some((Arc::clone(&port.item), closed))
    }

    /// The next bytes the service sent, or nothing once it finished sending or the port was closed.
    pub async fn port_read(&self, session: u64, port: u64) -> Result<Vec<u8>, Failure> {
        let Some((port, session_closed)) = self.port(session, port) else {
            return Ok(Vec::new());
        };
        let runtime = port.runtime.clone();
        let closed = port.closed.subscribe();
        let read = on(&runtime, async move {
            let mut reader = port.reader.lock().await;
            let Some(half) = reader.as_mut() else {
                return Ok(Vec::new());
            };
            let mut buffer = vec![0; READ_CHUNK];
            match unless_closed(&closed, half.read(&mut buffer)).await {
                Some(Ok(read)) if read > 0 => {
                    buffer.truncate(read);
                    Ok(buffer)
                }
                Some(Ok(_)) | None => {
                    *reader = None;
                    Ok(Vec::new())
                }
                Some(Err(_)) => {
                    *reader = None;
                    Err(Failure::new("unreachable"))
                }
            }
        });
        // A session that is let go closes its ports: the read ends as a closed port's does.
        unless_closed(&session_closed, read)
            .await
            .unwrap_or(Ok(Ok(Vec::new())))?
    }

    /// Sends `data` to the service.
    pub async fn port_write(&self, session: u64, port: u64, data: Vec<u8>) -> Result<(), Failure> {
        let (port, session_closed) = self.port(session, port).ok_or(Failure::closed())?;
        let runtime = port.runtime.clone();
        let closed = port.closed.subscribe();
        let written = on(&runtime, async move {
            let mut writer = port.writer.lock().await;
            let Some(half) = writer.as_mut() else {
                return Err(Failure::closed());
            };
            match unless_closed(&closed, half.write_all(&data)).await {
                Some(Ok(())) => Ok(()),
                None => {
                    *writer = None;
                    Err(Failure::closed())
                }
                Some(Err(_)) => {
                    *writer = None;
                    Err(Failure::new("unreachable"))
                }
            }
        });
        in_session(&session_closed, async { written.await? }).await
    }

    /// Finishes the sending side: the service reads the end of its input.
    pub async fn port_shutdown(&self, session: u64, port: u64) -> Result<(), Failure> {
        let Some((port, session_closed)) = self.port(session, port) else {
            return Ok(());
        };
        let runtime = port.runtime.clone();
        let closed = port.closed.subscribe();
        let finished = on(&runtime, async move {
            let mut writer = port.writer.lock().await;
            let Some(half) = writer.as_mut() else {
                return Ok(());
            };
            let result = unless_closed(&closed, half.shutdown()).await;
            *writer = None;
            match result {
                Some(Ok(())) => Ok(()),
                None => Err(Failure::closed()),
                Some(Err(_)) => Err(Failure::new("unreachable")),
            }
        });
        in_session(&session_closed, async { finished.await? }).await
    }

    /// Closes the port: both directions end, and what waits on it ends too.
    pub fn port_close(&self, session: u64, port: u64) {
        let mut held = self.held();
        if held.ports.get(&port).is_some_and(|owned| owned.session == session)
            && let Some(owned) = held.ports.remove(&port)
        {
            owned.item.close();
        }
    }

    // --- Uploads ---

    /// Starts an upload (§7.5): its request is on its way when this returns, and takes its body piece by piece.
    pub async fn upload_start(&self, session: u64, start: UploadStart) -> Result<u64, Failure> {
        // Checked before anything is dialled.
        let (pieces, request) = upload_request(&start)?;
        let closed = self.live(session)?;
        if self.held().uploads.len() >= MAX_UPLOADS {
            return Err(Failure::new("busy"));
        }
        let device = self.device().await?;
        // Connected first: a hub out of reach fails this call, not the answer of an upload that never started.
        let client = device.client.clone();
        in_session(&closed, async {
            on(&device.runtime, async move { client.connect().await })
                .await?
                .map_err(|error| Failure::from(&error))
        })
        .await?;
        let client = device.client.clone();
        let answer = Stopping(device.runtime.spawn(async move { client.request(request).await }));
        let mut held = self.held();
        if !held.holds_session(session) {
            return Err(Failure::closed());
        }
        if held.uploads.len() >= MAX_UPLOADS {
            return Err(Failure::new("busy"));
        }
        let id = held.next_id();
        held.uploads.insert(
            id,
            Upload {
                session,
                pieces,
                answer: Some(answer),
                closed: watch::Sender::new(false),
                runtime: device.runtime,
            },
        );
        Ok(id)
    }

    /// Hands over the next piece. `true` once the request has room for another; `false` when it takes no more of the
    /// body: the body is out, the request has failed, or the upload was given up.
    pub async fn upload_write(&self, session: u64, upload: u64, piece: Vec<u8>) -> Result<bool, Failure> {
        let (pieces, closed, session_closed) = {
            let held = self.held();
            let Some(session_closed) = held.session(session) else {
                return Ok(false);
            };
            let Some(entry) = held.uploads.get(&upload).filter(|entry| entry.session == session) else {
                return Ok(false);
            };
            (entry.pieces.clone(), entry.closed.subscribe(), session_closed)
        };
        let sent = unless_closed(&session_closed, unless_closed(&closed, pieces.send(Bytes::from(piece)))).await;
        Ok(matches!(sent, Some(Some(Ok(())))))
    }

    /// The hub's answer: once the whole body is out, or earlier when the hub refuses the upload. The upload is then
    /// done, and its answer is read as a request's.
    pub async fn upload_answer(&self, session: u64, upload: u64) -> Result<Answer, Failure> {
        let (answer, runtime, closed) = {
            let mut held = self.held();
            let closed = held.session(session).ok_or(Failure::closed())?;
            let entry = held
                .uploads
                .get_mut(&upload)
                .filter(|entry| entry.session == session)
                .ok_or(Failure::closed())?;
            // Asked once: the transport keeps the answer.
            let answer = entry.answer.take().ok_or(Failure::closed())?;
            (answer, entry.runtime.clone(), closed)
        };
        let answered = in_session(&closed, answer.wait()).await;
        let mut held = self.held();
        held.uploads.remove(&upload);
        let response = answered?.map_err(|error| Failure::from(&error))?;
        if !held.holds_session(session) {
            return Err(Failure::closed());
        }
        Ok(held.add_response(session, response, runtime))
    }

    /// Gives the upload up: a body that is not out yet fails its request (`request_body`).
    pub fn upload_abort(&self, session: u64, upload: u64) {
        let mut held = self.held();
        if held.uploads.get(&upload).is_some_and(|entry| entry.session == session)
            && let Some(entry) = held.uploads.remove(&upload)
        {
            entry.closed.send_replace(true);
        }
    }

    // --- Joins ---

    /// Relays the invite of a new PC's QR code to the hub as a join request (§5.4 step 3). Nothing is sent to the new
    /// PC yet.
    pub async fn join(&self, session: u64, invite: String) -> Result<Joined, JoinFailure> {
        // Checked before anything is dialled.
        let invite = decode_invite(invite)?;
        let closed = self.live(session).map_err(|_| JoinFailure::new("closed"))?;
        if !self.held().room_for_join() {
            return Err(JoinFailure::hub(Failure::new("busy")));
        }
        let device = self.device().await.map_err(JoinFailure::hub)?;
        let client = device.client.clone();
        let made = on(&device.runtime, async move {
            AssistedJoin::request(&client, JoinParams::new(invite), JoinOptions::default()).await
        });
        let join = match unless_closed(&closed, made).await {
            Some(Ok(Ok(join))) => join,
            Some(Ok(Err(error))) => return Err(JoinFailure::from(&error)),
            Some(Err(_)) | None => return Err(JoinFailure::new("closed")),
        };
        let mut held = self.held();
        if !held.holds_session(session) {
            return Err(JoinFailure::new("closed"));
        }
        if !held.room_for_join() {
            return Err(JoinFailure::hub(Failure::new("busy")));
        }
        let id = held.next_id();
        let joined = Joined {
            join: id,
            id: join.id().to_string(),
            hub_phrase: phrase_words(&join.hub_phrase()),
        };
        held.joins.insert(
            id,
            Owned {
                session,
                item: Arc::new(Join {
                    join: Arc::new(RwLock::new(join)),
                    closed: watch::Sender::new(false),
                    runtime: device.runtime,
                }),
            },
        );
        Ok(joined)
    }

    /// Runs a step of the join. A step that the closing of the join, or of its session, cut short is `closed`.
    pub async fn join_step(&self, session: u64, join: u64, step: JoinStep) -> Result<(), JoinFailure> {
        let (join, session_closed) = {
            let held = self.held();
            let Some(session_closed) = held.session(session) else {
                return Err(JoinFailure::new("closed"));
            };
            let Some(owned) = held.joins.get(&join).filter(|owned| owned.session == session) else {
                return Err(JoinFailure::new("closed"));
            };
            (Arc::clone(&owned.item), session_closed)
        };
        let closed = join.closed.subscribe();
        let assisted = Arc::clone(&join.join);
        let ran = on(&join.runtime, async move {
            match step {
                JoinStep::Reveal => unless_closed(&closed, async { assisted.write().await.reveal().await }).await,
                JoinStep::Approved => unless_closed(&closed, async { assisted.read().await.approved().await }).await,
                JoinStep::Deliver => unless_closed(&closed, async { assisted.write().await.deliver().await }).await,
                // It works on a closed join too, and that is its use: closing first ends a step under way, which
                // this would otherwise wait for.
                JoinStep::Withdraw => Some(assisted.read().await.withdraw().await),
            }
        });
        let ended: Option<Result<(), JoinError>> = match unless_closed(&session_closed, ran).await {
            Some(Ok(ended)) => ended,
            Some(Err(_)) | None => None,
        };
        if step == JoinStep::Withdraw {
            // The request is gone from the hub: the join's other steps are over, and its place may go to another.
            join.closed.send_replace(true);
        }
        match ended {
            Some(result) => result.map_err(|error| JoinFailure::from(&error)),
            None => Err(JoinFailure::new("closed")),
        }
    }

    /// Closes the join: every step that waits ends with `closed`, and so does a later one, but its withdrawal. The
    /// request stays on the hub until it is withdrawn or expires.
    pub fn join_close(&self, session: u64, join: u64) {
        let held = self.held();
        if let Some(owned) = held.joins.get(&join).filter(|owned| owned.session == session) {
            owned.item.closed.send_replace(true);
        }
    }
}

#[cfg(test)]
mod tests;
