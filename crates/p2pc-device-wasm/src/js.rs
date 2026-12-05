// SPDX-License-Identifier: Apache-2.0

//! The exports that `apps/web/src/transport/wasm.ts` calls (its `WasmExports`): `pair`, and the classes
//! `Connection`, `HttpResponse`, `Upload`, `ServicePort` and `Join`. Each call that waits returns a `Promise`; a
//! rejection is a [`Failure`] as JSON, or a [`JoinFailure`] for a phone-assisted join. The class names avoid the
//! browser's own (`Response`, `Request`), which the glue uses.

use std::cell::RefCell;
use std::fmt;
use std::rc::Rc;
use std::str::FromStr;
use std::time::Duration;

use bytes::Bytes;
use iroh::endpoint::presets;
use iroh::{Endpoint, SecretKey};
use js_sys::{Promise, Uint8Array};
use n0_future::time::timeout;
use p2pc_device::SystemClock;
use p2pc_device::device::{DeviceClient, DeviceError, DeviceOptions, PortStream, Response, ResponseBody};
use p2pc_device::invite::{AssistedJoin, JoinError, JoinOptions, JoinParams};
use p2pc_device::pair::{PairOptions, PairParams, pair as pair_with_hub};
use p2pc_proto::ids::JobId;
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::{Mutex, RwLock, mpsc, watch};
use url::Url;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::{future_to_promise, spawn_local};
use zeroize::Zeroizing;

use crate::closing::unless_closed;
use crate::convert::{
    Failure, JoinFailure, decode_invite, decode_ticket, header_list, http_request, hub_addr, hub_json, join_step,
    key_bytes, paired_json, phrase_words, relay_mode, server_info_json, status_name, status_of, upload_request,
};

/// How long closing an endpoint may take; iroh waits about 3 s at most for its peers, and a drop ends it too.
const CLOSE_LIMIT: Duration = Duration::from_secs(5);

/// The most one read of a service port gives.
const READ_CHUNK: usize = 64 * 1024;

fn rejection(failure: &Failure) -> JsValue {
    JsValue::from_str(&failure.to_json())
}

fn device_rejection(error: &DeviceError) -> JsValue {
    rejection(&Failure::from(error))
}

fn join_rejection(failure: &JoinFailure) -> JsValue {
    JsValue::from_str(&failure.to_json())
}

/// How a step of a join ended, as its `Promise` settles. `None` is a step that the closing of the join cut short.
fn join_settled(ended: Option<Result<(), JoinError>>) -> Result<JsValue, JsValue> {
    join_step(ended)
        .map(|()| JsValue::UNDEFINED)
        .map_err(|failure| join_rejection(&failure))
}

/// Binds the device's endpoint: its key, and exactly the hub's relays.
async fn bind(key: &Zeroizing<[u8; 32]>, relays: &[Url]) -> Result<Endpoint, Failure> {
    let builder = Endpoint::builder(presets::Minimal)
        .secret_key(SecretKey::from_bytes(key))
        .relay_mode(relay_mode(relays));
    // A browser has no IP transport. Natively (the workspace's checks) the endpoint is relay-only too, like a phone.
    #[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
    let builder = builder.clear_ip_transports();
    builder.bind().await.map_err(|_| Failure::new("unreachable"))
}

async fn close_endpoint(endpoint: Endpoint) {
    // Cut short past the limit: dropping the endpoint closes it as well, only less politely.
    let _ = timeout(CLOSE_LIMIT, endpoint.close()).await;
}

/// Pairs this device with the hub of `ticket` (§5.3), with `device_key` as its identity. Resolves with the hub's
/// `Paired` as JSON once the hub accepted; retries while the hub cannot be reached, until the ticket expires.
#[wasm_bindgen]
pub fn pair(device_key: Vec<u8>, ticket: String, label: String, platform: String) -> Promise {
    future_to_promise(async move {
        pair_device(device_key, ticket, label, platform)
            .await
            .map(|json| JsValue::from_str(&json))
            .map_err(|failure| rejection(&failure))
    })
}

async fn pair_device(device_key: Vec<u8>, ticket: String, label: String, platform: String) -> Result<String, Failure> {
    let key = key_bytes(device_key).ok_or(Failure::invalid_input("device_key"))?;
    let ticket = decode_ticket(ticket)?;
    let endpoint = bind(&key, &ticket.relays).await?;
    drop(key);
    let params = PairParams::new(ticket, label, platform);
    let result = pair_with_hub(&endpoint, &params, &PairOptions::default(), &SystemClock).await;
    drop(params);
    // Closed before the web app opens its device connection with the same key.
    close_endpoint(endpoint).await;
    paired_json(&result.map_err(|error| Failure::from(&error))?)
}

/// A paired device's connection to its hub (`DeviceClient`). Nothing dials until it is used.
#[wasm_bindgen]
pub struct Connection {
    client: DeviceClient,
    endpoint: Endpoint,
}

impl fmt::Debug for Connection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connection")
            .field("client", &self.client)
            .finish_non_exhaustive()
    }
}

impl Connection {
    async fn opened(device_key: Vec<u8>, node_id: &str, relays: &[String]) -> Result<Self, Failure> {
        let key = key_bytes(device_key).ok_or(Failure::new("invalid_request"))?;
        let hub = hub_addr(node_id, relays)?;
        let endpoint = bind(&key, &hub.relays).await?;
        let client = DeviceClient::new(endpoint.clone(), hub, DeviceOptions::default());
        Ok(Self { client, endpoint })
    }
}

#[wasm_bindgen]
impl Connection {
    /// The connection of the device with `device_key` to the hub `node_id` (hex), through `relays`.
    pub fn open(device_key: Vec<u8>, node_id: String, relays: Vec<String>) -> Promise {
        future_to_promise(async move {
            Self::opened(device_key, &node_id, &relays)
                .await
                .map(JsValue::from)
                .map_err(|failure| rejection(&failure))
        })
    }

    /// Connects if needed, and resolves with the hub's answer to `GET /v1/server` on that connection, as JSON.
    pub fn connect(&self) -> Promise {
        let client = self.client.clone();
        future_to_promise(async move {
            let info = client.connect().await.map_err(|error| device_rejection(&error))?;
            server_info_json(&info)
                .map(|json| JsValue::from_str(&json))
                .map_err(|failure| rejection(&failure))
        })
    }

    /// Sends one HTTP/1.1 request on its own stream, and resolves with an `HttpResponse` once its headers are in.
    /// `headers` holds names and values in turn.
    pub fn request(&self, method: String, path: String, headers: Vec<String>, body: Option<Vec<u8>>) -> Promise {
        let client = self.client.clone();
        future_to_promise(async move {
            let request = http_request(&method, &path, &headers, body).map_err(|failure| rejection(&failure))?;
            let response = client
                .request(request)
                .await
                .map_err(|error| device_rejection(&error))?;
            Ok(HttpResponse::new(response).into())
        })
    }

    /// Starts an upload (§7.5): a `POST` to `path` whose body of `length` bytes (a decimal number) the web app then
    /// writes piece by piece, so that a large file is never in this module's memory at once. `headers` holds names
    /// and values in turn; `Content-Length` is set here. The request is on its way when this returns, and the hub
    /// may answer before the whole body is out. Throws an `invalid_request` failure for a request that cannot be
    /// made.
    pub fn upload(&self, path: String, headers: Vec<String>, length: String) -> Result<Upload, JsValue> {
        let (pieces, request) = upload_request(&path, &headers, &length).map_err(|failure| rejection(&failure))?;
        let client = self.client.clone();
        let answer = future_to_promise(async move {
            let response = client
                .request(request)
                .await
                .map_err(|error| device_rejection(&error))?;
            Ok(HttpResponse::new(response).into())
        });
        Ok(Upload::new(pieces, answer))
    }

    /// Opens a connection to `port` of the service `job_id` (§7.4), and resolves with a `ServicePort`.
    #[wasm_bindgen(js_name = openPort)]
    pub fn open_port(&self, job_id: String, port: u16, wait_ready: bool) -> Promise {
        let client = self.client.clone();
        future_to_promise(async move {
            let job = JobId::from_str(&job_id).map_err(|_| rejection(&Failure::new("invalid_request")))?;
            let stream = client
                .open_port(&job, port, wait_ready)
                .await
                .map_err(|error| device_rejection(&error))?;
            Ok(ServicePort::new(stream).into())
        })
    }

    /// Relays the invite of a new PC's QR code to the hub as a join request (§5.4 step 3), and resolves with a
    /// `Join`. `invite` is the invite itself (`p2pc_inv_…`), without the link around it. Nothing is sent to the new
    /// PC yet. A rejection is a `JoinFailure` as JSON, as for every step of the join.
    pub fn join(&self, invite: String) -> Promise {
        let client = self.client.clone();
        future_to_promise(async move {
            let invite = decode_invite(invite).map_err(|failure| join_rejection(&failure))?;
            let join = AssistedJoin::request(&client, JoinParams::new(invite), JoinOptions::default())
                .await
                .map_err(|error| join_rejection(&JoinFailure::from(&error)))?;
            Ok(Join::new(join).into())
        })
    }

    /// The hub as it is dialled now, as JSON: every connection refreshes its relays (§10.2).
    pub fn hub(&self) -> Result<String, JsValue> {
        hub_json(&self.client.hub()).map_err(|failure| rejection(&failure))
    }

    /// The relay this device is connected to (its endpoint's home relay), if any.
    pub fn relay(&self) -> Option<String> {
        self.endpoint.addr().relay_urls().next().map(ToString::to_string)
    }

    pub fn status(&self) -> String {
        status_name(self.client.status()).to_owned()
    }

    /// Resolves with the status once it is no longer `current`.
    #[wasm_bindgen(js_name = statusChanged)]
    pub fn status_changed(&self, current: String) -> Promise {
        let client = self.client.clone();
        future_to_promise(async move {
            let status = client.status_changed(status_of(&current)).await;
            Ok(JsValue::from_str(status_name(status)))
        })
    }

    /// Closes the connection and the endpoint. It is final.
    pub fn close(&self) {
        self.client.close();
        spawn_local(close_endpoint(self.endpoint.clone()));
    }
}

/// The hub's answer to one request: its status and headers now, its body piece by piece.
#[wasm_bindgen]
pub struct HttpResponse {
    status: u16,
    headers: Vec<String>,
    body: Rc<Mutex<Body>>,
}

/// A response body, as the web app reads it.
enum Body {
    Reading(ResponseBody),
    /// Read to its end.
    Done,
    /// A read failed. Every later read fails the same way, so a body cut short never reads as a whole one.
    Failed(Failure),
}

impl Body {
    /// Keeps the failure for later reads, and gives the rejection.
    fn fail(&mut self, error: &DeviceError) -> JsValue {
        let failure = Failure::from(error);
        let rejected = rejection(&failure);
        *self = Self::Failed(failure);
        rejected
    }
}

impl fmt::Debug for HttpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpResponse")
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

impl HttpResponse {
    fn new(response: Response) -> Self {
        let status = response.status().as_u16();
        let headers = header_list(response.headers());
        Self {
            status,
            headers,
            body: Rc::new(Mutex::new(Body::Reading(response.into_body()))),
        }
    }
}

#[wasm_bindgen]
impl HttpResponse {
    pub fn status(&self) -> u16 {
        self.status
    }

    /// Names and values in turn.
    pub fn headers(&self) -> Vec<String> {
        self.headers.clone()
    }

    /// Resolves with the next piece of the body, or `undefined` at its end.
    pub fn chunk(&self) -> Promise {
        let body = Rc::clone(&self.body);
        future_to_promise(async move {
            let mut body = body.lock().await;
            let read = match &mut *body {
                Body::Reading(reader) => reader.chunk().await,
                Body::Done => return Ok(JsValue::UNDEFINED),
                Body::Failed(failure) => return Err(rejection(failure)),
            };
            match read {
                Ok(Some(bytes)) => Ok(Uint8Array::from(&bytes[..]).into()),
                Ok(None) => {
                    *body = Body::Done;
                    Ok(JsValue::UNDEFINED)
                }
                Err(error) => Err(body.fail(&error)),
            }
        })
    }

    /// Resolves with the rest of the body (empty once it was read to its end); a `too_large` rejection past `limit`
    /// bytes. Other reads wait until it is done.
    pub fn bytes(&self, limit: usize) -> Promise {
        let body = Rc::clone(&self.body);
        future_to_promise(async move {
            let mut body = body.lock().await;
            let reader = match std::mem::replace(&mut *body, Body::Done) {
                Body::Reading(reader) => reader,
                Body::Done => return Ok(Uint8Array::new_with_length(0).into()),
                Body::Failed(failure) => {
                    let rejected = rejection(&failure);
                    *body = Body::Failed(failure);
                    return Err(rejected);
                }
            };
            match reader.collect(limit).await {
                Ok(bytes) => Ok(Uint8Array::from(&bytes[..]).into()),
                Err(error) => Err(body.fail(&error)),
            }
        })
    }
}

/// An upload under way (§7.5): the web app writes the body piece by piece and reads the hub's answer.
#[wasm_bindgen]
pub struct Upload {
    /// The way into the request's body; `None` once the upload was given up.
    pieces: RefCell<Option<mpsc::Sender<Bytes>>>,
    /// The hub's answer: the `Promise` of an `HttpResponse`.
    answer: Promise,
    closed: watch::Sender<bool>,
}

impl fmt::Debug for Upload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Upload")
            .field("closed", &*self.closed.borrow())
            .finish_non_exhaustive()
    }
}

impl Upload {
    fn new(pieces: mpsc::Sender<Bytes>, answer: Promise) -> Self {
        Self {
            pieces: RefCell::new(Some(pieces)),
            answer,
            closed: watch::Sender::new(false),
        }
    }
}

#[wasm_bindgen]
impl Upload {
    /// Hands over the next piece of the body. Resolves with `true` once the request has room for another, which
    /// sets the web app's pace to the hub's, and with `false` when the request takes no more of the body: the body
    /// is out, the request has failed, or the upload was given up. `answer()` says which.
    pub fn write(&self, piece: Vec<u8>) -> Promise {
        let pieces = self.pieces.borrow().clone();
        let closed = self.closed.subscribe();
        future_to_promise(async move {
            let Some(pieces) = pieces else {
                return Ok(JsValue::FALSE);
            };
            let sent = unless_closed(&closed, pieces.send(Bytes::from(piece))).await;
            Ok(JsValue::from_bool(matches!(sent, Some(Ok(())))))
        })
    }

    /// Resolves with the hub's answer, an `HttpResponse`: once the whole body is out, or earlier when the hub
    /// refuses the upload. Every call gives the same `Promise`.
    pub fn answer(&self) -> Promise {
        self.answer.clone()
    }

    /// Gives the upload up. A body that is not out yet fails its request (`request_body`); a piece that waits is
    /// not sent.
    pub fn abort(&self) {
        self.pieces.borrow_mut().take();
        self.closed.send_replace(true);
    }
}

/// A connection to a service port (§7.4): bytes both ways.
#[wasm_bindgen]
pub struct ServicePort {
    /// `None` once the service finished sending, or the port was closed.
    reader: Rc<Mutex<Option<ReadHalf<PortStream>>>>,
    /// `None` once the sending side was finished, or the port was closed.
    writer: Rc<Mutex<Option<WriteHalf<PortStream>>>>,
    closed: watch::Sender<bool>,
}

impl fmt::Debug for ServicePort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServicePort")
            .field("closed", &*self.closed.borrow())
            .finish_non_exhaustive()
    }
}

impl ServicePort {
    fn new(stream: PortStream) -> Self {
        let (reader, writer) = tokio::io::split(stream);
        Self {
            reader: Rc::new(Mutex::new(Some(reader))),
            writer: Rc::new(Mutex::new(Some(writer))),
            closed: watch::Sender::new(false),
        }
    }
}

#[wasm_bindgen]
impl ServicePort {
    /// Resolves with the next bytes, or `undefined` once the service has finished sending or the port is closed.
    pub fn read(&self) -> Promise {
        let reader = Rc::clone(&self.reader);
        let closed = self.closed.subscribe();
        future_to_promise(async move {
            let mut reader = reader.lock().await;
            let Some(half) = reader.as_mut() else {
                return Ok(JsValue::UNDEFINED);
            };
            let mut buffer = vec![0; READ_CHUNK];
            match unless_closed(&closed, half.read(&mut buffer)).await {
                Some(Ok(read)) if read > 0 => Ok(Uint8Array::from(&buffer[..read]).into()),
                Some(Ok(_)) | None => {
                    *reader = None;
                    Ok(JsValue::UNDEFINED)
                }
                Some(Err(_)) => {
                    *reader = None;
                    Err(rejection(&Failure::new("unreachable")))
                }
            }
        })
    }

    /// Sends `data`.
    pub fn write(&self, data: Vec<u8>) -> Promise {
        let writer = Rc::clone(&self.writer);
        let closed = self.closed.subscribe();
        future_to_promise(async move {
            let mut writer = writer.lock().await;
            let Some(half) = writer.as_mut() else {
                return Err(rejection(&Failure::new("closed")));
            };
            match unless_closed(&closed, half.write_all(&data)).await {
                Some(Ok(())) => Ok(JsValue::UNDEFINED),
                None => {
                    *writer = None;
                    Err(rejection(&Failure::new("closed")))
                }
                Some(Err(_)) => {
                    *writer = None;
                    Err(rejection(&Failure::new("unreachable")))
                }
            }
        })
    }

    /// Finishes the sending side; the service reads the end of its input.
    pub fn shutdown(&self) -> Promise {
        let writer = Rc::clone(&self.writer);
        let closed = self.closed.subscribe();
        future_to_promise(async move {
            let mut writer = writer.lock().await;
            let Some(half) = writer.as_mut() else {
                return Ok(JsValue::UNDEFINED);
            };
            let result = unless_closed(&closed, half.shutdown()).await;
            *writer = None;
            match result {
                Some(Ok(())) => Ok(JsValue::UNDEFINED),
                None => Err(rejection(&Failure::new("closed"))),
                Some(Err(_)) => Err(rejection(&Failure::new("unreachable"))),
            }
        })
    }

    /// Closes the port: both directions end, and what waits on it ends too.
    pub fn close(&self) {
        self.closed.send_replace(true);
        if let Ok(mut reader) = self.reader.try_lock() {
            *reader = None;
        }
        if let Ok(mut writer) = self.writer.try_lock() {
            *writer = None;
        }
    }
}

/// A phone-assisted join of one PC (§5.4), from its join request on (`AssistedJoin`). The listener nonce and the join
/// token stay in here: the web app never holds them, and no failure carries them.
#[wasm_bindgen]
pub struct Join {
    id: String,
    hub_phrase: Vec<String>,
    /// `reveal` and `deliver` change the join, so each has it to itself; `approved` and `withdraw` only read it, so
    /// a request can be withdrawn while its approval is waited for.
    join: Rc<RwLock<AssistedJoin>>,
    closed: watch::Sender<bool>,
}

impl fmt::Debug for Join {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Join")
            .field("id", &self.id)
            .field("closed", &*self.closed.borrow())
            .finish_non_exhaustive()
    }
}

impl Join {
    fn new(join: AssistedJoin) -> Self {
        Self {
            id: join.id().to_string(),
            hub_phrase: phrase_words(&join.hub_phrase()),
            join: Rc::new(RwLock::new(join)),
            closed: watch::Sender::new(false),
        }
    }
}

#[wasm_bindgen]
impl Join {
    /// The id of the join request on the hub.
    pub fn id(&self) -> String {
        self.id.clone()
    }

    /// The hub phrase (§5.4 step 7): the six words that the new PC shows too.
    #[wasm_bindgen(js_name = hubPhrase)]
    pub fn hub_phrase(&self) -> Vec<String> {
        self.hub_phrase.clone()
    }

    /// Exchanges the nonces (§5.4 step 4): opens the invite on the new PC and gives the hub the nonce that the PC
    /// reveals. The request is then `pending` on the hub. It can be called again after a failure.
    pub fn reveal(&self) -> Promise {
        let join = Rc::clone(&self.join);
        let closed = self.closed.subscribe();
        future_to_promise(async move {
            let step = async { join.write().await.reveal().await };
            join_settled(unless_closed(&closed, step).await)
        })
    }

    /// Resolves once the hub PC approved the request (§5.4 steps 5 and 6). It waits for as long as the request can
    /// still be approved, 15 minutes at most; `close` ends the wait.
    pub fn approved(&self) -> Promise {
        let join = Rc::clone(&self.join);
        let closed = self.closed.subscribe();
        future_to_promise(async move {
            let step = async { join.read().await.approved().await };
            join_settled(unless_closed(&closed, step).await)
        })
    }

    /// Fetches the join token of the approved request and hands it to the new PC (§5.4 step 6). It can be called
    /// again after a failure: the token the hub gave once is kept in here until the PC has taken it.
    pub fn deliver(&self) -> Promise {
        let join = Rc::clone(&self.join);
        let closed = self.closed.subscribe();
        future_to_promise(async move {
            let step = async { join.write().await.deliver().await };
            join_settled(unless_closed(&closed, step).await)
        })
    }

    /// Withdraws the join request on the hub (§7.3), so that it no longer counts as one of the device's open
    /// requests. It works on a closed join too, and that is its use: `close` first ends a `reveal` or a `deliver`
    /// that is under way, which this would otherwise wait for.
    pub fn withdraw(&self) -> Promise {
        let join = Rc::clone(&self.join);
        future_to_promise(async move {
            let result = join.read().await.withdraw().await;
            join_settled(Some(result))
        })
    }

    /// Closes the join: every step that waits ends with `closed`, and so does a later one. The request stays on the
    /// hub until it is withdrawn or expires.
    pub fn close(&self) {
        self.closed.send_replace(true);
    }
}
