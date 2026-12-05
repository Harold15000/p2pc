// SPDX-License-Identifier: Apache-2.0

//! `p2pc-device-test-client`: a test device (H2 §16, AC-H2-7).
//!
//! It reads a pairing ticket from the first line of its standard input, pairs, connects to the hub over
//! `p2pc/device/1`, opens the streams it was asked to hold, and then sends `GET /v1/server` at a steady pace. It
//! writes what happens to its standard output as JSON lines, one [`Event`] each, for a test to read. It stops when
//! its standard input is closed.
//!
//! The revocation check of AC-H2-7 runs two of them and revokes one. That one reports `closed` and one
//! `stream_closed` per stream it holds, all with the reason `not_paired`, then dials the hub once more, reports
//! `refused` and exits with code 3. The other one goes on reporting `request` events with status 200.
//!
//! The ticket is a secret, and so it is never an argument: every user of the machine can read the arguments of a
//! process. No event and no message holds the ticket, the device's key or the bytes that the streams carry.
//!
//! The device's key lives in memory only: every run is a new device on the hub.

use std::ffi::OsString;
use std::fmt;
use std::io::{BufRead, Read, Write};
use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Empty;
use hyper::{Request, Uri};
use iroh::{Endpoint, RelayUrl, SecretKey};
use p2pc_device::device::{DEVICE_MAX_STREAMS, DeviceClient, DeviceError, DeviceOptions, Status};
use p2pc_device::pair::{PairOptions, PairParams, pair};
use p2pc_device::{DeviceKey, SystemClock};
use p2pc_net::{BindError, BindSpec};
use p2pc_proto::ids::JobId;
use p2pc_proto::net::DirectAddresses;
use p2pc_proto::pair::{EndpointKey, MAX_PAIRING_TICKET_LEN, PairingTicket};
use serde::Serialize;
use tokio::io::AsyncReadExt;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::{MissedTickBehavior, interval, timeout};
use zeroize::Zeroizing;

/// The client was told to stop: its standard input was closed.
const EXIT_STOPPED: u8 = 0;
/// The events could not be written: nobody reads the standard output any more.
const EXIT_OUTPUT: u8 = 1;
/// The arguments or the ticket are not valid. Nothing was dialled.
const EXIT_USAGE: u8 = 2;
/// The hub answered `not_paired`: the device was revoked, has expired or was never paired.
const EXIT_NOT_PAIRED: u8 = 3;
/// Something else failed. An `error` event says what.
const EXIT_FAILED: u8 = 4;

/// The name in front of every message on standard error.
const NAME: &str = "p2pc-device-test-client";

/// What the device says it runs on (§5.3 step 2).
const PLATFORM: &str = "p2pc-device-test-client";

/// The pace of the requests when `--interval-ms` does not set one.
const DEFAULT_INTERVAL: Duration = Duration::from_secs(1);

/// The bounds of `--interval-ms`.
const INTERVAL_MS: std::ops::RangeInclusive<u64> = 10..=3_600_000;

/// The most that is kept of an answer to `GET /v1/server`.
const ANSWER_LIMIT: usize = 64 * 1024;

/// How much of a port is read at once.
const PORT_READ_LEN: usize = 16 * 1024;

/// How long the streams of a connection that the hub closed may take to end. They end with it: a stream that is
/// still there after this is an error.
const STREAMS_END_LIMIT: Duration = Duration::from_secs(5);

/// How long the endpoint may take to say goodbye to the hub before the client exits.
const CLOSE_LIMIT: Duration = Duration::from_secs(2);

const USAGE: &str = "\
usage: p2pc-device-test-client [options] < ticket

A test device (H2 AC-H2-7). It reads a pairing ticket from the first line of its standard input, pairs, connects
to the hub and reports what happens as JSON lines on its standard output. It stops when its standard input closes.

options:
  --label <text>             the device's label on the hub (default: p2pc-device-test-client)
  --direct-addresses <what>  what to bind: default-route (the default), none, or CIDRs separated by commas
  --no-relays                use no relay: the hub is reached only at its --hub-addr
  --hub-addr <ip:port>       a socket address of the hub to dial directly; may be repeated
  --follow <path>            hold a GET of this path open and report what it does; may be repeated
  --port <job>:<port>        hold this port of a service open and report what it does; may be repeated
  --interval-ms <n>          the pace of the GET /v1/server requests, 10 to 3600000 (default: 1000)
  --help                     print this text

exit codes: 0 stopped, 1 the output was closed, 2 usage, 3 not_paired, 4 another failure (see the error event)";

/// One line of the client's standard output.
#[derive(Debug, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
enum Event<'a> {
    /// The hub accepted the ticket.
    Paired {
        /// The device's NodeId.
        node_id: EndpointKey,
        /// The device's ID on the hub: what a test revokes.
        device_id: &'a str,
        /// The hub's NodeId.
        hub: EndpointKey,
        /// The hub's name.
        hub_name: &'a str,
    },
    /// A connection passed the hub's device check: the first one, or a later one after `closed`.
    Connected,
    /// The connection ended: `not_paired` when the hub closed it with that answer (the client then ends with
    /// `refused` or `error`), `lost` otherwise (the next request dials again).
    Closed { reason: &'static str },
    /// The hub refused the device's connection with `not_paired`. It is the last event: the client exits with 3.
    Refused { reason: &'static str },
    /// One `GET /v1/server`: the status of the answer, or why there was none.
    Request {
        #[serde(skip_serializing_if = "Option::is_none")]
        status: Option<u16>,
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<&'static str>,
    },
    /// A stream that the client holds is open. `kind` is `follow` or `port`; `stream` is the path, or `job:port`.
    /// A held stream is opened once, after the first connection: when it has ended it is not opened again.
    StreamOpen { kind: &'static str, stream: &'a str },
    /// A held stream carried `bytes` bytes.
    StreamData {
        kind: &'static str,
        stream: &'a str,
        bytes: usize,
    },
    /// A held stream ended: `ended` when its peer closed it in order, else the reason of the failure.
    StreamClosed {
        kind: &'static str,
        stream: &'a str,
        reason: &'static str,
    },
    /// A stream to hold could not be opened. With the reason `api`, the hub's status and error code.
    StreamFailed {
        kind: &'static str,
        stream: &'a str,
        reason: &'static str,
        #[serde(skip_serializing_if = "Option::is_none")]
        status: Option<u16>,
        #[serde(skip_serializing_if = "Option::is_none")]
        code: Option<&'a str>,
    },
    /// The standard input was closed. `streams` held streams were open. It is the last event: the client exits
    /// with 0.
    Stopped { streams: usize },
    /// A step failed. It is the last event: the client exits with 4.
    Error { step: &'static str, message: String },
}

/// Nobody reads the standard output any more.
#[derive(Debug, Clone, Copy)]
struct OutputClosed;

/// How a session ended.
#[derive(Debug, Clone, Copy)]
enum End {
    Stopped,
    NotPaired,
    Failed,
}

/// The client's standard output.
#[derive(Debug, Clone, Copy)]
struct Events;

impl Events {
    /// Writes one event as one line, at once: a test reads the events as they happen.
    fn emit(self, event: &Event<'_>) -> Result<(), OutputClosed> {
        let line = serde_json::to_string(event).map_err(|_| OutputClosed)?;
        let mut out = std::io::stdout().lock();
        writeln!(out, "{line}")
            .and_then(|()| out.flush())
            .map_err(|_| OutputClosed)
    }

    /// Reports the step that failed.
    fn failed(self, step: &'static str, error: &dyn fmt::Display) -> Result<End, OutputClosed> {
        self.emit(&Event::Error {
            step,
            message: error.to_string(),
        })?;
        Ok(End::Failed)
    }

    /// Reports a connection that was not made: the hub's refusal of the device, or the failure of `step`.
    fn not_connected(self, step: &'static str, error: &DeviceError) -> Result<End, OutputClosed> {
        if *error == DeviceError::NotPaired {
            self.emit(&Event::Refused { reason: reason(error) })?;
            return Ok(End::NotPaired);
        }
        self.failed(step, error)
    }
}

/// A failure as one word.
fn reason(error: &DeviceError) -> &'static str {
    match error {
        DeviceError::NotPaired => "not_paired",
        DeviceError::Closed => "closed",
        DeviceError::InvalidRequest(_) => "invalid_request",
        DeviceError::RequestBody => "request_body",
        DeviceError::InvalidHub => "invalid_hub",
        DeviceError::Unreachable(_) => "unreachable",
        DeviceError::Busy => "busy",
        DeviceError::Timeout(_) => "timeout",
        DeviceError::Protocol(_) => "protocol",
        DeviceError::Api { .. } => "api",
        DeviceError::TooLarge { .. } => "too_large",
        _ => "other",
    }
}

/// The failure of a read of a port as one word: the reason of the device connection, if it gave one.
fn port_reason(error: &std::io::Error) -> &'static str {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<DeviceError>())
        .map_or("io", reason)
}

/// What the client was asked to do.
#[derive(Debug)]
struct Args {
    label: String,
    direct_addresses: DirectAddresses,
    relays: bool,
    hub_addrs: Vec<SocketAddr>,
    follows: Vec<Uri>,
    ports: Vec<(JobId, u16)>,
    interval: Duration,
}

/// What the arguments ask for.
#[derive(Debug)]
enum Asked {
    Run(Args),
    Help,
}

/// Reads the arguments. A message never holds a value or an argument that is not the name of an option: it may be
/// a secret that was passed by mistake.
fn parse(mut args: impl Iterator<Item = OsString>) -> Result<Asked, String> {
    let mut parsed = Args {
        label: NAME.to_string(),
        direct_addresses: DirectAddresses::DefaultRoute,
        relays: true,
        hub_addrs: Vec::new(),
        follows: Vec::new(),
        ports: Vec::new(),
        interval: DEFAULT_INTERVAL,
    };
    while let Some(arg) = args.next() {
        let mut value = |option: &str| {
            args.next()
                .and_then(|value| value.into_string().ok())
                .ok_or_else(|| format!("{option} needs a value"))
        };
        let invalid = |option: &str| format!("invalid value for {option}");
        match arg.to_str() {
            Some("--help" | "-h") => return Ok(Asked::Help),
            Some("--no-relays") => parsed.relays = false,
            Some(option @ "--label") => parsed.label = value(option)?,
            Some(option @ "--direct-addresses") => {
                parsed.direct_addresses = direct_addresses(&value(option)?).ok_or_else(|| invalid(option))?;
            }
            Some(option @ "--hub-addr") => {
                parsed
                    .hub_addrs
                    .push(value(option)?.parse().map_err(|_| invalid(option))?);
            }
            Some(option @ "--follow") => {
                parsed
                    .follows
                    .push(follow_path(&value(option)?).ok_or_else(|| invalid(option))?);
            }
            Some(option @ "--port") => {
                parsed
                    .ports
                    .push(job_port(&value(option)?).ok_or_else(|| invalid(option))?);
            }
            Some(option @ "--interval-ms") => {
                parsed.interval = pace(&value(option)?).ok_or_else(|| invalid(option))?;
            }
            Some(option) if is_option_name(option) => return Err(format!("unknown option {option}")),
            _ => {
                return Err(
                    "an argument that is not an option: the pairing ticket goes on standard input, never on the \
                     command line"
                        .to_string(),
                );
            }
        }
    }
    // Every held stream is one of the device's streams (§6.3), and the requests need one too.
    let most = DEVICE_MAX_STREAMS.saturating_sub(1);
    if parsed.follows.len().saturating_add(parsed.ports.len()) > most {
        return Err(format!("too many streams to hold: a device holds at most {most}"));
    }
    Ok(Asked::Run(parsed))
}

/// Whether `arg` looks like the name of an option, and so may be written back.
fn is_option_name(arg: &str) -> bool {
    arg.strip_prefix("--")
        .is_some_and(|name| !name.is_empty() && name.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'))
}

/// The value of `--direct-addresses`: the words of a config's `direct_addresses`, or its CIDRs separated by commas.
fn direct_addresses(text: &str) -> Option<DirectAddresses> {
    let policy = match text {
        "default-route" => DirectAddresses::DefaultRoute,
        "none" => DirectAddresses::None,
        cidrs => DirectAddresses::Cidrs(cidrs.split(',').map(str::parse).collect::<Result<_, _>>().ok()?),
    };
    policy.validate().ok()?;
    Some(policy)
}

/// The value of `--follow`: a path, with a query if it has one.
fn follow_path(text: &str) -> Option<Uri> {
    text.starts_with('/').then(|| Uri::try_from(text).ok()).flatten()
}

/// The value of `--port`: a job and one of its ports.
fn job_port(text: &str) -> Option<(JobId, u16)> {
    let (job, port) = text.rsplit_once(':')?;
    let (job, port): (JobId, u16) = (job.parse().ok()?, port.parse().ok()?);
    (port != 0).then_some((job, port))
}

/// The value of `--interval-ms`.
fn pace(text: &str) -> Option<Duration> {
    let ms: u64 = text.parse().ok()?;
    INTERVAL_MS.contains(&ms).then(|| Duration::from_millis(ms))
}

/// Writes a message for a person on standard error.
fn complain(message: &str) {
    let _ = writeln!(std::io::stderr(), "{NAME}: {message}");
}

fn main() -> ExitCode {
    let args = match parse(std::env::args_os().skip(1)) {
        Ok(Asked::Run(args)) => args,
        Ok(Asked::Help) => {
            let _ = writeln!(std::io::stdout(), "{USAGE}");
            return ExitCode::SUCCESS;
        }
        Err(problem) => {
            complain(&problem);
            let _ = writeln!(std::io::stderr(), "\n{USAGE}");
            return ExitCode::from(EXIT_USAGE);
        }
    };
    let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(runtime) => runtime,
        Err(error) => {
            complain(&format!("cannot start: {error}"));
            return ExitCode::from(EXIT_FAILED);
        }
    };
    let code = runtime.block_on(run(&args));
    // The session is over and the endpoint is closed: nothing that still runs is waited for. The thread that reads
    // the standard input may still be in a read; it ends with the process.
    runtime.shutdown_background();
    ExitCode::from(code)
}

/// Reads the standard input on a thread of its own, since a read of it cannot be cancelled: the first line (the
/// ticket) is sent on, and what follows is read only for its end, which closes the channel.
fn watch_input() -> std::io::Result<mpsc::Receiver<Zeroizing<String>>> {
    let (lines, input) = mpsc::channel(1);
    std::thread::Builder::new()
        .name("stdin".to_string())
        .spawn(move || read_input(&lines))?;
    Ok(input)
}

fn read_input(lines: &mpsc::Sender<Zeroizing<String>>) {
    let mut input = std::io::stdin().lock();
    // Room for the longest ticket and its line end, and one byte more: a longer line is cut, and is then no ticket.
    let limit = u64::try_from(MAX_PAIRING_TICKET_LEN)
        .unwrap_or(u64::MAX)
        .saturating_add(3);
    let mut first = Zeroizing::new(Vec::new());
    if (&mut input).take(limit).read_until(b'\n', &mut first).is_err() {
        return;
    }
    // A line that is not text is no ticket either.
    let first = Zeroizing::new(String::from_utf8_lossy(&first).into_owned());
    if lines.blocking_send(first).is_err() {
        return;
    }
    let mut rest = [0u8; 512];
    loop {
        match input.read(&mut rest) {
            Ok(0) => return,
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return,
        }
    }
}

/// Runs the client and gives its exit code.
async fn run(args: &Args) -> u8 {
    let mut input = match watch_input() {
        Ok(input) => input,
        Err(error) => {
            complain(&format!("cannot read the standard input: {error}"));
            return EXIT_FAILED;
        }
    };
    let line = input.recv().await.unwrap_or_default();
    let ticket = match PairingTicket::decode(line.trim()) {
        Ok(ticket) => ticket,
        Err(error) => {
            complain(&format!(
                "the first line of the standard input is not a pairing ticket: {error}"
            ));
            return EXIT_USAGE;
        }
    };
    drop(line);
    let out = Events;
    let key = DeviceKey::generate();
    let endpoint = match bind(&key, args, &ticket).await {
        Ok(endpoint) => endpoint,
        Err(error) => return exit_code(out.failed("bind", &error)),
    };
    let open = Arc::new(AtomicUsize::new(0));
    let mut end = tokio::select! {
        end = session(args, ticket, key.node_id(), &endpoint, out, &open) => end,
        // The channel closes when the standard input does. Whatever the session was doing ends here, and its
        // streams with it.
        _ = input.recv() => Ok(End::Stopped),
    };
    if matches!(end, Ok(End::Stopped)) {
        let streams = open.load(Ordering::SeqCst);
        end = out.emit(&Event::Stopped { streams }).map(|()| End::Stopped);
    }
    // The hub learns at once that the device left, instead of waiting for its silence.
    let _ = timeout(CLOSE_LIMIT, endpoint.close()).await;
    exit_code(end)
}

fn exit_code(end: Result<End, OutputClosed>) -> u8 {
    match end {
        Ok(End::Stopped) => EXIT_STOPPED,
        Ok(End::NotPaired) => EXIT_NOT_PAIRED,
        Ok(End::Failed) => EXIT_FAILED,
        Err(OutputClosed) => EXIT_OUTPUT,
    }
}

/// Binds the device's endpoint under the address rules of H1 §10: the relays of the ticket (none with
/// `--no-relays`), and the addresses that `--direct-addresses` selects on this machine.
async fn bind(key: &DeviceKey, args: &Args, ticket: &PairingTicket) -> Result<Endpoint, BindError> {
    let relays = if args.relays { ticket.relays.clone() } else { Vec::new() };
    let spec = BindSpec {
        relay_mode: p2pc_net::relay_mode(relays.into_iter().map(RelayUrl::from)),
        addrs: p2pc_net::current_selection(&args.direct_addresses).await,
        port: 0,
        alpns: Vec::new(),
        limits: None,
    };
    p2pc_net::bind_endpoint(SecretKey::from_bytes(&key.expose_bytes()), &spec).await
}

/// Pairs, connects, holds the streams and sends requests until the hub says `not_paired` or something fails. It
/// does not end on its own otherwise: the caller drops it to stop it.
async fn session(
    args: &Args,
    ticket: PairingTicket,
    node_id: EndpointKey,
    endpoint: &Endpoint,
    out: Events,
    open: &Arc<AtomicUsize>,
) -> Result<End, OutputClosed> {
    let params =
        PairParams::new(ticket, args.label.clone(), PLATFORM).with_direct_addrs(args.hub_addrs.iter().copied());
    let paired = match pair(endpoint, &params, &PairOptions::default(), &SystemClock).await {
        Ok(paired) => paired,
        Err(error) => return out.failed("pair", &error),
    };
    out.emit(&Event::Paired {
        node_id,
        device_id: &paired.device_id,
        hub: paired.hub.node_id,
        hub_name: &paired.hub_name,
    })?;
    let client = DeviceClient::new(endpoint.clone(), paired.hub, DeviceOptions::default());
    if let Err(error) = client.connect().await {
        return out.not_connected("connect", &error);
    }
    out.emit(&Event::Connected)?;

    // The set ends its tasks when it is dropped: with this session.
    let mut streams = JoinSet::new();
    for path in &args.follows {
        streams.spawn(hold_follow(client.clone(), path.clone(), out, Arc::clone(open)));
    }
    for (job, port) in &args.ports {
        streams.spawn(hold_port(client.clone(), *job, *port, out, Arc::clone(open)));
    }
    // The request of a tick runs beside this loop, one at a time, so that the loop is always there for a change of
    // the status: a connection that is lost and made again by the next request is reported as both.
    let mut asking = JoinSet::new();
    let mut ticks = interval(args.interval);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut status = Status::Connected;
    let was_connected = loop {
        tokio::select! {
            now = client.status_changed(status) => {
                let before = std::mem::replace(&mut status, now);
                match now {
                    Status::Connected => out.emit(&Event::Connected)?,
                    Status::Disconnected => out.emit(&Event::Closed { reason: "lost" })?,
                    Status::NotPaired => break before == Status::Connected,
                    // Nothing here closes the client.
                    Status::Closed => return out.failed("connection", &DeviceError::Closed),
                }
            }
            _ = ticks.tick(), if asking.is_empty() => {
                asking.spawn(ask_server(client.clone()));
            }
            Some(asked) = asking.join_next() => {
                if let Ok(event) = asked {
                    out.emit(&event)?;
                }
            }
            Some(held) = streams.join_next() => {
                if let Ok(Err(closed)) = held {
                    return Err(closed);
                }
            }
        }
    };

    // Revoked (§5.5): the hub closed the connection, or refused the next one after a connection that was lost.
    // The request that was on its way and every held stream end with their connection.
    if was_connected {
        out.emit(&Event::Closed { reason: "not_paired" })?;
    }
    let all_ended = timeout(STREAMS_END_LIMIT, async {
        while let Some(asked) = asking.join_next().await {
            if let Ok(event) = asked {
                out.emit(&event)?;
            }
        }
        while let Some(held) = streams.join_next().await {
            held.unwrap_or(Ok(()))?;
        }
        Ok::<(), OutputClosed>(())
    })
    .await;
    match all_ended {
        Ok(written) => written?,
        Err(_) => {
            asking.shutdown().await;
            streams.shutdown().await;
            return out.failed("streams", &"a stream did not end with its connection");
        }
    }
    // And the hub refuses the device from now on: a new connection gets the same answer.
    let again = DeviceClient::new(endpoint.clone(), client.hub(), DeviceOptions::default());
    match again.connect().await {
        Err(error) => out.not_connected("redial", &error),
        Ok(_) => out.failed(
            "redial",
            &"the hub accepted the device after it had answered not_paired",
        ),
    }
}

/// One `GET /v1/server`, as an event.
async fn ask_server(client: DeviceClient) -> Event<'static> {
    let mut request = Request::new(Empty::<Bytes>::new());
    *request.uri_mut() = Uri::from_static("/v1/server");
    let response = match client.request(request).await {
        Ok(response) => response,
        Err(error) => {
            return Event::Request {
                status: None,
                error: Some(reason(&error)),
            };
        }
    };
    let status = Some(response.status().as_u16());
    // The answer is read to its end, as a device does, and not kept.
    let error = response.bytes(ANSWER_LIMIT).await.err().as_ref().map(reason);
    Event::Request { status, error }
}

/// Holds a `GET` of `path` open and reports what it does, until the answer ends.
async fn hold_follow(client: DeviceClient, path: Uri, out: Events, open: Arc<AtomicUsize>) -> Result<(), OutputClosed> {
    let (kind, stream) = ("follow", path.to_string());
    let mut request = Request::new(Empty::<Bytes>::new());
    *request.uri_mut() = path;
    let response = match client.request(request).await {
        Ok(response) => response.error_for_status().await,
        Err(error) => Err(error),
    };
    let mut body = match response {
        Ok(response) => response.into_body(),
        Err(error) => return out.emit(&stream_failed(kind, &stream, &error)),
    };
    out.emit(&Event::StreamOpen { kind, stream: &stream })?;
    open.fetch_add(1, Ordering::SeqCst);
    let reason = loop {
        match body.chunk().await {
            Ok(Some(piece)) => out.emit(&Event::StreamData {
                kind,
                stream: &stream,
                bytes: piece.len(),
            })?,
            Ok(None) => break "ended",
            Err(error) => break reason(&error),
        }
    };
    open.fetch_sub(1, Ordering::SeqCst);
    out.emit(&Event::StreamClosed {
        kind,
        stream: &stream,
        reason,
    })
}

/// Holds `port` of the service `job` open and reports what it does, until the stream ends.
async fn hold_port(
    client: DeviceClient,
    job: JobId,
    port: u16,
    out: Events,
    open: Arc<AtomicUsize>,
) -> Result<(), OutputClosed> {
    let (kind, stream) = ("port", format!("{job}:{port}"));
    let mut io = match client.open_port(&job, port, false).await {
        Ok(io) => io,
        Err(error) => return out.emit(&stream_failed(kind, &stream, &error)),
    };
    out.emit(&Event::StreamOpen { kind, stream: &stream })?;
    open.fetch_add(1, Ordering::SeqCst);
    let mut piece = vec![0u8; PORT_READ_LEN];
    let reason = loop {
        match io.read(&mut piece).await {
            Ok(0) => break "ended",
            Ok(bytes) => out.emit(&Event::StreamData {
                kind,
                stream: &stream,
                bytes,
            })?,
            Err(error) => break port_reason(&error),
        }
    };
    open.fetch_sub(1, Ordering::SeqCst);
    out.emit(&Event::StreamClosed {
        kind,
        stream: &stream,
        reason,
    })
}

/// A stream that could not be opened, as an event.
fn stream_failed<'a>(kind: &'static str, stream: &'a str, error: &'a DeviceError) -> Event<'a> {
    let (status, code) = match error {
        DeviceError::Api { status, code, .. } => (Some(*status), Some(code.as_str())),
        _ => (None, None),
    };
    Event::StreamFailed {
        kind,
        stream,
        reason: reason(error),
        status,
        code,
    }
}
