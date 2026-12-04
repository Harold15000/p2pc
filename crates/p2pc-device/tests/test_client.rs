// SPDX-License-Identifier: Apache-2.0

//! The native test client, `p2pc-device-test-client`: the test device of AC-H2-7 (H2 §16).
//!
//! Two of them run as child processes against the fake hub. Revoking one ends its connection and its streams and
//! refuses it afterwards; the other is unaffected.
//!
//! Hermetic: the fake hub is in-process on loopback, and the clients bind loopback only and use no relay.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code: a panic is a test failure"
)]

mod common;

use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use common::{FakeHub, PairStep, Reply, STEP_LIMIT, bounded};
use p2pc_proto::ids::JobId;
use p2pc_proto::pair::{EndpointKey, PairErrorCode, PairResponse};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, Lines, Take};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::mpsc;

/// The most that a test reads of what a client writes on its standard output, and on its standard error.
const OUTPUT_LIMIT: u64 = 1024 * 1024;

/// How a test client ended.
struct Ended {
    /// The events it wrote after the ones the test had read.
    events: Vec<Value>,
    /// Its exit code.
    code: Option<i32>,
    /// Everything it wrote: standard output and standard error.
    output: String,
}

/// A test client as a child process.
struct TestDevice {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Lines<BufReader<Take<ChildStdout>>>,
    stderr: tokio::task::JoinHandle<String>,
    /// Every line of its standard output so far.
    written: Vec<String>,
}

impl TestDevice {
    /// Starts a test client that reaches `hub` over loopback, with no relay.
    fn spawn(hub: &FakeHub, args: &[&str]) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_p2pc-device-test-client"));
        command.args(["--no-relays", "--direct-addresses", "127.0.0.0/8"]);
        for addr in hub.direct_addrs() {
            command.arg("--hub-addr").arg(addr.to_string());
        }
        let mut child = command
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .expect("the test client starts");
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().expect("a piped standard output");
        let stderr = child.stderr.take().expect("a piped standard error");
        let stderr = tokio::spawn(async move {
            let mut text = String::new();
            let _ = stderr.take(OUTPUT_LIMIT).read_to_string(&mut text).await;
            text
        });
        Self {
            child,
            stdin,
            lines: BufReader::new(stdout.take(OUTPUT_LIMIT)).lines(),
            stderr,
            written: Vec::new(),
        }
    }

    /// Starts a test client and gives it a pairing ticket of `hub`, as a script does. Also gives the ticket, for
    /// the test to look for in the client's output.
    async fn start(hub: &FakeHub, args: &[&str]) -> (Self, String) {
        let ticket = hub.ticket().encode().expect("a valid test ticket");
        let mut device = Self::spawn(hub, args);
        device.send_line(&ticket).await;
        (device, ticket)
    }

    /// Writes one line on the client's standard input.
    async fn send_line(&mut self, line: &str) {
        let stdin = self.stdin.as_mut().expect("an open standard input");
        bounded(stdin.write_all(format!("{line}\n").as_bytes()))
            .await
            .expect("the line is written");
    }

    /// Closes the client's standard input: its signal to stop.
    fn stop(&mut self) {
        self.stdin = None;
    }

    /// The next line of the client's standard output, or `None` once the client has closed it. The callers bound
    /// the wait as a whole: a client writes a line every few milliseconds, so a limit on each line bounds nothing.
    async fn next_line(&mut self) -> Option<String> {
        let line = self.lines.next_line().await.expect("a readable output")?;
        self.written.push(line.clone());
        Some(line)
    }

    /// The next event, or `None` once the client has closed its output. A line that is not an event fails the test.
    async fn next(&mut self) -> Option<Value> {
        let line = self.next_line().await?;
        Some(serde_json::from_str(&line).unwrap_or_else(|_| panic!("not a JSON line: {line}")))
    }

    /// Reads events until `done` says that they are enough, and gives them. A client that ends first, or that goes
    /// on writing other events for longer than a step of a test may take, fails the test.
    async fn until(&mut self, done: impl Fn(&[Value]) -> bool) -> Vec<Value> {
        let mut events = Vec::new();
        let read = async {
            while !done(&events) {
                let Some(event) = self.next().await else {
                    return false;
                };
                events.push(event);
            }
            true
        };
        match tokio::time::timeout(STEP_LIMIT, read).await {
            Ok(true) => events,
            Ok(false) => panic!("the client ended early, after {}", last_of(&events)),
            Err(_) => panic!("the awaited events did not come in time, only {}", last_of(&events)),
        }
    }

    /// Reads events until the client is paired and connected, holds its two streams and had a request answered.
    /// Gives its NodeId.
    async fn ready(&mut self) -> EndpointKey {
        let events = self
            .until(|events| {
                count(events, "paired") == 1
                    && count(events, "connected") == 1
                    && count(events, "stream_open") == 2
                    && answered(events) >= 1
            })
            .await;
        let paired = named(&events, "paired").next().expect("a paired event");
        paired["node_id"]
            .as_str()
            .expect("the NodeId as text")
            .parse()
            .expect("a NodeId")
    }

    /// Lets the client run to its end, which must come within the limit of a step of a test. Everything it still
    /// writes on its standard output must be an event.
    async fn end(mut self) -> Ended {
        let mut events = Vec::new();
        let read = async {
            while let Some(event) = self.next().await {
                events.push(event);
            }
        };
        let ended = tokio::time::timeout(STEP_LIMIT, read).await;
        assert!(ended.is_ok(), "the client did not end; it wrote {}", last_of(&events));
        self.exited(events).await
    }

    /// Lets a client that writes text for a person on its standard output run to its end.
    async fn end_as_text(mut self) -> Ended {
        bounded(async { while self.next_line().await.is_some() {} }).await;
        self.exited(Vec::new()).await
    }

    /// Waits for the client, whose standard output is closed, to exit.
    async fn exited(mut self, events: Vec<Value>) -> Ended {
        let status = bounded(self.child.wait()).await.expect("the client exits");
        let stderr = bounded(self.stderr).await.expect("the reader of standard error ends");
        Ended {
            events,
            code: status.code(),
            output: format!("{}\n{stderr}", self.written.join("\n")),
        }
    }
}

/// The events for a failure message: how many there are, and the last of them. A client writes many in a second.
fn last_of(events: &[Value]) -> String {
    let last: Vec<String> = events.iter().rev().take(8).rev().map(Value::to_string).collect();
    format!("{} events, the last ones: [{}]", events.len(), last.join(", "))
}

/// What the client said to a person: its message on standard error, without the usage text that follows it.
fn said(ended: &Ended) -> Option<&str> {
    ended
        .output
        .lines()
        .find(|line| line.starts_with("p2pc-device-test-client:"))
}

/// The events named `name`.
fn named<'a>(events: &'a [Value], name: &'a str) -> impl Iterator<Item = &'a Value> {
    events.iter().filter(move |event| event["event"] == name)
}

/// How many events are named `name`.
fn count(events: &[Value], name: &str) -> usize {
    named(events, name).count()
}

/// How many requests the hub answered.
fn answered(events: &[Value]) -> usize {
    named(events, "request").filter(|event| event["status"] == 200).count()
}

/// Makes the fake hub serve what the test devices hold open: a follow whose answer does not end, and port 8080 of
/// `job`. The follows stay open for as long as the returned senders live.
fn serve_held_streams(hub: &FakeHub, job: &JobId) -> Arc<Mutex<Vec<mpsc::Sender<Bytes>>>> {
    let follows = Arc::new(Mutex::new(Vec::new()));
    let senders = Arc::clone(&follows);
    let port = format!("POST /v1/jobs/{job}/ports/8080/connect");
    hub.on_request(move |request| {
        if request.route() == "GET /v1/follow" {
            let (lines, chunks) = mpsc::channel(4);
            senders.lock().expect("lock").push(lines);
            Some(Reply::Stream { status: 200, chunks })
        } else if request.route() == port {
            Some(Reply::UpgradeEcho)
        } else {
            None
        }
    });
    follows
}

#[tokio::test]
async fn revoking_one_test_device_ends_it_and_leaves_the_other_alone() {
    let hub = FakeHub::start().await;
    hub.script_pair([PairStep::Accept]);
    let job = JobId::generate();
    let follows = serve_held_streams(&hub, &job);
    let port = format!("{job}:8080");
    let args = ["--follow", "/v1/follow", "--port", &port, "--interval-ms", "50"];
    let (mut revoked, revoked_ticket) = TestDevice::start(&hub, &args).await;
    let (mut other, other_ticket) = TestDevice::start(&hub, &args).await;
    let revoked_id = revoked.ready().await;
    let other_id = other.ready().await;
    assert_ne!(revoked_id, other_id, "each test device has a key of its own");

    let at = Instant::now();
    hub.revoke_device(revoked_id);

    // The revoked device: its connection and both of its streams end with `not_paired`, and it is refused afterwards.
    let ended = revoked.end().await;
    assert!(
        at.elapsed() < Duration::from_secs(5),
        "ended {:?} after the revocation",
        at.elapsed()
    );
    assert_eq!(ended.code, Some(3), "{:?}", ended.events);
    let not_paired = |name: &str| {
        named(&ended.events, name)
            .filter(|event| event["reason"] == "not_paired")
            .count()
    };
    assert_eq!(not_paired("closed"), 1, "{:?}", ended.events);
    assert_eq!(not_paired("stream_closed"), 2, "{:?}", ended.events);
    assert_eq!(not_paired("refused"), 1, "{:?}", ended.events);
    assert_eq!(
        ended.events.last().map(|event| event["event"].clone()),
        Some(Value::from("refused")),
        "the refusal is the last thing it reports"
    );
    assert!(
        !ended.output.contains(&revoked_ticket),
        "the ticket is in the client's output"
    );

    // The other device: its requests are still answered, its follow still carries what the hub sends (the follow of
    // the revoked device is gone, so that send goes nowhere), and both of its streams are open when it stops.
    for follow in follows.lock().expect("lock").iter() {
        let _ = follow.try_send(Bytes::from_static(b"still here\n"));
    }
    let later = other
        .until(|events| answered(events) >= 2 && count(events, "stream_data") >= 1)
        .await;
    assert!(
        later
            .iter()
            .all(|event| event["event"] == "request" || event["event"] == "stream_data"),
        "{later:?}"
    );
    let data = named(&later, "stream_data").next().expect("a piece of the follow");
    assert_eq!(data["kind"], "follow");
    assert_eq!(data["bytes"], 11);
    other.stop();
    let ended = other.end().await;
    assert_eq!(ended.code, Some(0), "{:?}", ended.events);
    for name in ["closed", "stream_closed", "stream_failed", "refused", "error"] {
        assert_eq!(count(&ended.events, name), 0, "{:?}", ended.events);
    }
    let last = ended.events.last().expect("a last event");
    assert_eq!(last["event"], "stopped");
    assert_eq!(last["streams"], 2, "the streams that were open when it stopped");
    assert!(
        !ended.output.contains(&other_ticket),
        "the ticket is in the client's output"
    );
}

/// Whether a request was answered after the last `connected` event.
fn answered_since_connected(events: &[Value]) -> bool {
    events
        .iter()
        .rposition(|event| event["event"] == "connected")
        .is_some_and(|at| answered(&events[at..]) >= 1)
}

/// A test must be able to tell a revocation from a hub that restarts: that one is `lost`, and the device goes on.
#[tokio::test]
async fn a_test_device_that_loses_its_connection_says_so_and_connects_again() {
    let hub = FakeHub::start().await;
    hub.script_pair([PairStep::Accept]);
    let (mut device, _ticket) = TestDevice::start(&hub, &["--interval-ms", "50"]).await;
    device
        .until(|events| count(events, "connected") == 1 && answered(events) >= 1)
        .await;

    hub.drop_device_connections();

    let events = device
        .until(|events| count(events, "closed") == 1 && answered_since_connected(events))
        .await;
    let position = |name: &str| events.iter().position(|event| event["event"] == name);
    let closed = position("closed").expect("a closed event");
    assert_eq!(events[closed]["reason"], "lost");
    assert!(Some(closed) < position("connected"), "{events:?}");
    device.stop();
    let ended = device.end().await;
    assert_eq!(ended.code, Some(0), "{:?}", ended.events);
    assert_eq!(count(&ended.events, "refused"), 0, "{:?}", ended.events);
}

#[tokio::test]
async fn a_ticket_that_the_hub_refuses_ends_the_test_client() {
    let hub = FakeHub::start().await;
    hub.script_pair([PairStep::Answer(PairResponse::PairError {
        code: PairErrorCode::InvalidTicket,
    })]);
    let (device, ticket) = TestDevice::start(&hub, &[]).await;

    let ended = device.end().await;

    assert_eq!(ended.code, Some(4), "{:?}", ended.events);
    assert_eq!(ended.events.len(), 1, "{:?}", ended.events);
    assert_eq!(ended.events[0]["event"], "error");
    assert_eq!(ended.events[0]["step"], "pair");
    assert!(!ended.output.contains(&ticket), "the ticket is in the client's output");
}

#[tokio::test]
async fn a_device_that_the_hub_does_not_know_is_refused_when_it_connects() {
    let hub = FakeHub::start().await;
    // The hub answers `Paired`, but the device is not live when it connects: revoked in between, for example.
    hub.script_pair([PairStep::Answer(PairResponse::Paired {
        device_id: "dev_01TEST".to_string(),
        hub_name: "Test cloud".to_string(),
        account_id: p2pc_proto::ids::AccountId::generate(),
        scopes: Vec::new(),
        server_version: "0.2.0".to_string(),
        api_version: 2,
    })]);
    let (device, _ticket) = TestDevice::start(&hub, &[]).await;

    let ended = device.end().await;

    assert_eq!(ended.code, Some(3), "{:?}", ended.events);
    let names: Vec<&str> = ended
        .events
        .iter()
        .filter_map(|event| event["event"].as_str())
        .collect();
    assert_eq!(names, ["paired", "refused"]);
    assert_eq!(ended.events[1]["reason"], "not_paired");
}

#[tokio::test]
async fn input_that_is_no_ticket_is_a_usage_error() {
    let hub = FakeHub::start().await;
    let mut device = TestDevice::spawn(&hub, &[]);
    device.send_line("this-is-no-ticket").await;

    let ended = device.end().await;

    assert_eq!(ended.code, Some(2));
    assert!(ended.events.is_empty(), "{:?}", ended.events);
    assert!(ended.output.contains("pairing ticket"), "{}", ended.output);
    assert!(
        !ended.output.contains("this-is-no-ticket"),
        "what was read is not written back: it may be a secret"
    );
    assert_eq!(hub.pair_connections(), 0, "nothing was dialled");
}

#[tokio::test]
async fn an_option_that_does_not_exist_is_a_usage_error() {
    let hub = FakeHub::start().await;
    let device = TestDevice::spawn(&hub, &["--no-such-option"]);

    let ended = device.end().await;

    assert_eq!(ended.code, Some(2));
    assert!(ended.events.is_empty(), "{:?}", ended.events);
    assert!(
        ended.output.contains("unknown option --no-such-option"),
        "{}",
        ended.output
    );
}

/// A ticket that someone passes as an argument by mistake must not land in a log through the error message.
#[tokio::test]
async fn an_argument_that_is_no_option_is_refused_and_not_written_back() {
    let hub = FakeHub::start().await;
    let ticket = hub.ticket().encode().expect("a valid test ticket");
    let device = TestDevice::spawn(&hub, &[&ticket]);

    let ended = device.end().await;

    assert_eq!(ended.code, Some(2));
    assert!(ended.events.is_empty(), "{:?}", ended.events);
    let message = said(&ended).expect("a message");
    assert!(message.contains("never on the command line"), "{message}");
    assert!(
        !ended.output.contains(&ticket),
        "the argument is in the client's output"
    );
    assert_eq!(hub.pair_connections(), 0, "nothing was dialled");
}

#[tokio::test]
async fn a_value_that_does_not_parse_is_refused_and_not_written_back() {
    let hub = FakeHub::start().await;
    let job = JobId::generate();
    for (option, value) in [
        ("--port", "no-job-and-no-port".to_string()),
        ("--port", format!("{job}:0")),
        ("--port", format!("{job}:65536")),
        ("--port", "not-a-job:8080".to_string()),
        ("--follow", "no-leading-slash".to_string()),
        ("--interval-ms", "9".to_string()),
        ("--interval-ms", "3600001".to_string()),
        ("--interval-ms", "soon".to_string()),
        ("--hub-addr", "no-socket-address".to_string()),
        ("--direct-addresses", "no-policy".to_string()),
        ("--direct-addresses", "192.0.2.0/24,no-cidr".to_string()),
    ] {
        let device = TestDevice::spawn(&hub, &[option, &value]);

        let ended = device.end().await;

        assert_eq!(ended.code, Some(2), "{option} {value}");
        assert!(ended.events.is_empty(), "{:?}", ended.events);
        // The whole message: the name of the option, and nothing of its value.
        let message = format!("p2pc-device-test-client: invalid value for {option}");
        assert_eq!(said(&ended), Some(message.as_str()), "{option} {value}");
    }
    assert_eq!(hub.pair_connections(), 0, "nothing was dialled");
}

#[tokio::test]
async fn an_option_without_its_value_is_a_usage_error() {
    let hub = FakeHub::start().await;
    let device = TestDevice::spawn(&hub, &["--follow"]);

    let ended = device.end().await;

    assert_eq!(ended.code, Some(2));
    assert!(ended.output.contains("--follow needs a value"), "{}", ended.output);
}

/// A device runs 16 exchanges at once (§6.3). A client that held them all would have none left for its requests.
#[tokio::test]
async fn more_streams_than_a_device_can_hold_beside_its_requests_is_a_usage_error() {
    let hub = FakeHub::start().await;
    let job = JobId::generate();
    let port = format!("{job}:8080");
    let mut args = ["--follow", "/v1/follow"].repeat(15);
    args.extend(["--port", port.as_str()]);
    let device = TestDevice::spawn(&hub, &args);

    let ended = device.end().await;

    assert_eq!(ended.code, Some(2));
    assert_eq!(
        said(&ended),
        Some("p2pc-device-test-client: too many streams to hold: a device holds at most 15")
    );
    assert_eq!(hub.pair_connections(), 0, "nothing was dialled");
}

#[tokio::test]
async fn help_names_the_options_and_dials_nothing() {
    let hub = FakeHub::start().await;
    let device = TestDevice::spawn(&hub, &["--help"]);

    let ended = device.end_as_text().await;

    assert_eq!(ended.code, Some(0));
    for option in ["--follow", "--port", "--hub-addr", "--direct-addresses", "--no-relays"] {
        assert!(ended.output.contains(option), "{option} is not in the help");
    }
    assert_eq!(hub.pair_connections(), 0, "nothing was dialled");
}

/// The test harness that goes away (its end of the pipe closes) must not leave a client behind, whatever the client
/// is doing: here it is still waiting for a hub that never answers its `Pair`.
#[tokio::test]
async fn closing_standard_input_stops_a_client_that_is_still_pairing() {
    let hub = FakeHub::start().await;
    hub.script_pair([PairStep::Silent]);
    let (mut device, _ticket) = TestDevice::start(&hub, &[]).await;
    bounded(hub.pair_connected(1)).await;

    device.stop();
    let ended = device.end().await;

    assert_eq!(ended.code, Some(0), "{:?}", ended.events);
    let names: Vec<&str> = ended
        .events
        .iter()
        .filter_map(|event| event["event"].as_str())
        .collect();
    assert_eq!(names, ["stopped"]);
    assert_eq!(ended.events[0]["streams"], 0);
}
