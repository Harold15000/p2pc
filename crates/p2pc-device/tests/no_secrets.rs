// SPDX-License-Identifier: Apache-2.0

//! SI-H2-1 for the device client, in a test binary of its own: the subscriber that collects the logs is the
//! process's, and `tracing` caches per call site whether anyone listens, so no other test may run beside this one.
//!
//! The one test walks the pairing, device and join paths of the crate, those that work and those that fail, with
//! every crate logging at TRACE. It keeps what a secret could leak into: every log line, and the `Debug` and
//! `Display` forms of every value and error that the crate hands out on the way. Then it looks in all of it for
//! the secrets that went through: the device keys, the pairing tickets, the invite codes, the listener nonces and
//! the join tokens, each in the forms that such bytes get written in.
//!
//! Hermetic: the fake hub, the fake invite listener and the devices are in-process endpoints on loopback, with
//! relays disabled.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code: a panic is a test failure"
)]

mod common;

use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use common::listener::{FakeListener, ListenerStep};
use common::{FakeHub, PairStep, Reply, bounded, device_endpoint, not_a_key, paired_client, test_relay};
use data_encoding::{BASE32_NOPAD, BASE64_NOPAD, BASE64URL_NOPAD, HEXLOWER, HEXUPPER};
use http_body_util::Empty;
use hyper::Request;
use p2pc_device::device::{DeviceClient, DeviceOptions, Status};
use p2pc_device::invite::{AssistedJoin, JoinOptions, JoinParams};
use p2pc_device::pair::{PairOptions, PairParams, pair, pair_once};
use p2pc_device::{DeviceKey, SystemClock};
use p2pc_proto::api::{JoinRequestState, ServerInfo};
use p2pc_proto::auth::JoinToken;
use p2pc_proto::ids::JobId;
use p2pc_proto::invite::{INVITE_TTL, Invite, InviteCode, InviteRequest, InviteResponse, ListenerNonce};
use p2pc_proto::pair::{PairErrorCode, PairRequest, PairResponse, PairingTicket};
use time::OffsetDateTime;
use tokio::io::AsyncReadExt;
use url::Url;

/// The route of the join requests.
const JOIN_REQUESTS: &str = "/v1/nodes/join-requests";

/// The start of every encoded pairing ticket, invite and join token: none of them belongs in an output at all.
const SECRET_PREFIXES: [&str; 3] = ["p2pc_pair_", "p2pc_inv_", "p2pc_join_"];

/// Collects everything written by the subscriber.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Captured {
    type Writer = Captured;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// What the paths hand out, and the secrets that went through them.
#[derive(Default)]
struct Scan {
    /// The forms of the crate's values and errors that an app may log or show.
    said: Vec<String>,
    /// Every secret, with its name, in each form to look for.
    secrets: Vec<(String, String)>,
}

impl Scan {
    /// Keeps the `Debug` forms of `value`.
    fn value(&mut self, value: &impl fmt::Debug) {
        self.said.push(format!("{value:?}"));
        self.said.push(format!("{value:#?}"));
    }

    /// Keeps every form of `error`: `Debug`, `Display`, and those of its sources.
    fn error(&mut self, error: &(dyn std::error::Error + 'static)) {
        let mut next = Some(error);
        while let Some(error) = next {
            self.value(&error);
            self.said.push(error.to_string());
            next = error.source();
        }
    }

    /// A secret as bytes, in the forms that bytes get written in.
    fn secret_bytes(&mut self, what: &str, bytes: &[u8]) {
        let forms = [
            ("hex", HEXLOWER.encode(bytes)),
            ("HEX", HEXUPPER.encode(bytes)),
            ("base32", BASE32_NOPAD.encode(bytes).to_ascii_lowercase()),
            ("BASE32", BASE32_NOPAD.encode(bytes)),
            // Without the padding, so that the padded form is found too.
            ("base64", BASE64_NOPAD.encode(bytes)),
            ("base64url", BASE64URL_NOPAD.encode(bytes)),
            ("a list of numbers", format!("{bytes:?}")),
            ("a list of hex numbers", format!("{bytes:02x?}")),
        ];
        for (form, text) in forms {
            self.secrets.push((format!("{what} as {form}"), text));
        }
    }

    /// A secret in its text form.
    fn secret_text(&mut self, what: &str, text: String) {
        self.secrets.push((what.to_string(), text));
    }

    fn device_key(&mut self, key: &DeviceKey) {
        self.secret_bytes("a device key", key.expose_bytes().as_slice());
    }

    fn ticket(&mut self, ticket: &PairingTicket) {
        self.secret_bytes("the code of a pairing ticket", &ticket.code);
        self.secret_text("a pairing ticket", ticket.encode().expect("a valid test ticket"));
    }

    fn invite(&mut self, invite: &Invite) {
        self.secret_bytes("an invite code", invite.code.expose_bytes());
        self.secret_text("an invite", invite.encode().expect("a valid test invite"));
    }

    fn nonce(&mut self, nonce: &ListenerNonce) {
        self.secret_bytes("a listener nonce", nonce.expose_bytes());
    }

    fn join_token(&mut self, token: &JoinToken) {
        self.secret_bytes("the code of a join token", &token.code);
        self.secret_text("a join token", token.encode().expect("a valid test token"));
    }

    /// Looks for every secret in `output`, which is called `place` in the failure message, and gives what it found.
    fn leaks(&self, place: &str, output: &str) -> Vec<String> {
        let secrets = self
            .secrets
            .iter()
            .filter_map(|(what, form)| Some((what.clone(), output.find(form.as_str())?)));
        let prefixes = SECRET_PREFIXES
            .iter()
            .filter_map(|prefix| Some((format!("a token that starts with {prefix}"), output.find(prefix)?)));
        secrets
            .chain(prefixes)
            .map(|(what, at)| format!("{what} is in {place}: {}", around(output, at)))
            .collect()
    }
}

/// The part of `text` around the byte `at`, for a failure message: the logs are too long to print whole.
fn around(text: &str, at: usize) -> String {
    let from = (0..=at.saturating_sub(200))
        .rev()
        .find(|i| text.is_char_boundary(*i))
        .unwrap_or(0);
    let to = (at.saturating_add(200).min(text.len())..=text.len())
        .find(|i| text.is_char_boundary(*i))
        .unwrap_or(text.len());
    format!("…{}…", &text[from..to])
}

/// A `GET` of `path`.
fn get(path: &'static str) -> Request<Empty<Bytes>> {
    let mut request = Request::new(Empty::new());
    *request.uri_mut() = hyper::Uri::from_static(path);
    request
}

/// The limits of a pairing whose retries are quick enough for a test.
fn quick_pair() -> PairOptions {
    PairOptions {
        retry_base: Duration::from_millis(10),
        retry_max: Duration::from_millis(40),
        ..PairOptions::default()
    }
}

/// The limits of a join whose waits are short enough for a test.
fn quick_join() -> JoinOptions {
    JoinOptions {
        retry_base: Duration::from_millis(10),
        retry_max: Duration::from_millis(40),
        poll_interval: Duration::from_millis(20),
        ..JoinOptions::default()
    }
}

/// A new ticket of `hub`, and what a device pairs with it.
fn pairing(hub: &FakeHub, scan: &mut Scan, label: &str) -> (PairingTicket, PairParams) {
    let ticket = hub.ticket();
    scan.ticket(&ticket);
    let params = PairParams::new(ticket.clone(), label, "tests").with_direct_addrs(hub.direct_addrs());
    scan.value(&params);
    (ticket, params)
}

/// Every way a pairing ends (§5.3).
async fn pairing_paths(scan: &mut Scan) {
    let hub = FakeHub::start().await;
    let key = DeviceKey::generate();
    scan.device_key(&key);
    scan.value(&key);
    let endpoint = device_endpoint(&key).await;

    // A pairing that works, after the hub shed load once and limited the rate once: the retries are logged.
    hub.script_pair([
        PairStep::CloseNoDetail,
        PairStep::Answer(PairResponse::PairError {
            code: PairErrorCode::RateLimited,
        }),
        PairStep::Accept,
    ]);
    let (ticket, params) = pairing(&hub, scan, "Test phone");
    let paired = bounded(pair(&endpoint, &params, &quick_pair(), &SystemClock))
        .await
        .expect("the hub accepts the ticket");
    scan.value(&paired);
    // The ticket really went through the client: the checks at the end are not vacuous.
    assert!(
        hub.pair_requests()
            .iter()
            .any(|seen| matches!(&seen.request, Some(PairRequest::Pair { ticket: sent, .. }) if *sent == ticket)),
        "the hub got the ticket"
    );

    // One attempt each: the hub's refusals, answers that are no answer, and no answer at all.
    let silent = PairOptions {
        exchange_deadline: Duration::from_millis(200),
        ..quick_pair()
    };
    for (step, options) in [
        (
            PairStep::Answer(PairResponse::PairError {
                code: PairErrorCode::InvalidTicket,
            }),
            quick_pair(),
        ),
        (
            PairStep::Answer(PairResponse::PairError {
                code: PairErrorCode::HubTooOld,
            }),
            quick_pair(),
        ),
        (PairStep::Answer(PairResponse::unsupported_message()), quick_pair()),
        (PairStep::Raw(b"not a frame at all".to_vec()), quick_pair()),
        (PairStep::CloseNoDetail, quick_pair()),
        (PairStep::Silent, silent),
    ] {
        hub.script_pair([step]);
        let (_ticket, params) = pairing(&hub, scan, "Test phone");
        let error = bounded(pair_once(&endpoint, &params, &options))
            .await
            .expect_err("the pairing fails");
        scan.error(&error);
    }

    // A pairing that gives up: the hub sheds load until the time for retries is over.
    hub.script_pair([PairStep::CloseNoDetail]);
    let (_ticket, params) = pairing(&hub, scan, "Test phone");
    let gives_up = PairOptions {
        retry_limit: Duration::from_millis(100),
        ..quick_pair()
    };
    let error = bounded(pair(&endpoint, &params, &gives_up, &SystemClock))
        .await
        .expect_err("the pairing gives up");
    scan.error(&error);

    // A label that the hub would refuse: nothing is sent.
    let (_ticket, params) = pairing(&hub, scan, &"x".repeat(129));
    let error = bounded(pair_once(&endpoint, &params, &quick_pair()))
        .await
        .expect_err("the label is too long");
    scan.error(&error);

    // A hub that is gone.
    let (_ticket, params) = pairing(&hub, scan, "Test phone");
    hub.shutdown().await;
    let gone = PairOptions {
        connect_timeout: Duration::from_millis(300),
        ..quick_pair()
    };
    let error = bounded(pair_once(&endpoint, &params, &gone))
        .await
        .expect_err("nothing answers");
    scan.error(&error);
}

/// The device connection, with its requests, a port and a revocation (§6.3, §7.4, §5.5).
async fn device_paths(scan: &mut Scan) {
    let hub = FakeHub::start().await;
    let job = JobId::generate();
    let port = format!("POST /v1/jobs/{job}/ports/8080/connect");
    hub.on_request(move |request| match request.route().as_str() {
        "GET /v1/refused" => Some(Reply::problem(403, "forbidden")),
        "GET /v1/broken" => Some(Reply::bytes(200, "{ not json")),
        route if route == port => Some(Reply::UpgradeEcho),
        _ => None,
    });
    let (key, client) = paired_client(&hub, DeviceOptions::default()).await;
    scan.device_key(&key);
    scan.value(&client);
    let info = bounded(client.connect()).await.expect("the device connects");
    scan.value(&info);
    scan.value(&client);
    scan.value(&client.hub());

    let response = bounded(client.request(get("/v1/server"))).await.expect("an answer");
    scan.value(&response);
    let mut body = response.into_body();
    scan.value(&body);
    bounded(body.chunk()).await.expect("a piece of the answer");

    let refused = bounded(client.request(get("/v1/refused"))).await.expect("an answer");
    let error = bounded(refused.error_for_status())
        .await
        .expect_err("the hub's refusal");
    scan.error(&error);
    let broken = bounded(client.request(get("/v1/broken"))).await.expect("an answer");
    let error = bounded(broken.json::<ServerInfo>(1024)).await.expect_err("not JSON");
    scan.error(&error);

    let mut stream = bounded(client.open_port(&job, 8080, false))
        .await
        .expect("the port opens");
    scan.value(&stream);
    hub.revoke_device(key.node_id());
    assert_eq!(
        bounded(client.status_changed(Status::Connected)).await,
        Status::NotPaired
    );
    let error = bounded(stream.read(&mut [0u8; 8]))
        .await
        .expect_err("the port ends with the connection");
    scan.error(&error);
    let error = bounded(client.request(get("/v1/server"))).await.expect_err("revoked");
    scan.error(&error);
    scan.value(&client);
}

/// A hub, a phone paired with it, and a PC that shows an invite.
struct Scene {
    hub: FakeHub,
    listener: FakeListener,
    client: DeviceClient,
}

impl Scene {
    /// A new scene. Its secrets are the phone's key, and the invite and the nonce of the PC.
    async fn start(scan: &mut Scan, options: DeviceOptions) -> Self {
        let hub = FakeHub::start().await;
        let listener = FakeListener::start().await;
        let (phone, client) = paired_client(&hub, options).await;
        scan.device_key(&phone);
        scan.invite(&listener.invite());
        scan.nonce(&listener.nonce());
        Self { hub, listener, client }
    }

    /// Opens a join request for `params`.
    async fn request(&self, scan: &mut Scan, params: JoinParams, options: JoinOptions) -> AssistedJoin {
        scan.value(&params);
        let join = bounded(AssistedJoin::request(&self.client, params, options))
            .await
            .expect("the hub takes the join request");
        scan.value(&join);
        scan.value(&join.hub_phrase());
        join
    }

    /// A join request for the PC's invite that the hub PC approved.
    async fn approved(&self, scan: &mut Scan, options: JoinOptions) -> AssistedJoin {
        let mut join = self.request(scan, self.listener.params(), options).await;
        bounded(join.reveal()).await.expect("the nonces are exchanged");
        self.hub.set_join_request_state(join.id(), JoinRequestState::Approved);
        bounded(join.approved()).await.expect("the hub PC approved");
        join
    }

    /// The join token that the hub minted for `join`: a secret from then on.
    fn minted(&self, scan: &mut Scan, join: &AssistedJoin) -> JoinToken {
        let token = self
            .hub
            .join_request(join.id())
            .join_token
            .expect("the hub minted a token");
        scan.join_token(&token);
        token
    }

    /// Makes the hub hand out a token of the test's own, for `server`, with `relays`: a secret as any other.
    fn hand_out(&self, scan: &mut Scan, server: String, relays: Vec<Url>) {
        let token = JoinToken::generate(server, relays, INVITE_TTL, OffsetDateTime::now_utc()).expect("a valid token");
        scan.join_token(&token);
        self.hub.hand_out_join_token(token);
    }
}

/// A phone-assisted join that works (§5.4), with the new PC out of reach once before each of its two answers.
async fn a_join_that_works(scan: &mut Scan) {
    let scene = Scene::start(scan, DeviceOptions::default()).await;
    scene.listener.script([ListenerStep::CloseNoDetail]);
    let mut join = scene.request(scan, scene.listener.params(), quick_join()).await;
    bounded(join.reveal()).await.expect("the nonces are exchanged");
    scan.value(&join);
    scene.hub.set_join_request_state(join.id(), JoinRequestState::Approved);
    bounded(join.approved()).await.expect("the hub PC approved");
    scene.listener.script([ListenerStep::CloseNoDetail]);
    bounded(join.deliver()).await.expect("the new PC takes the join token");
    scan.value(&join);
    let token = scene.minted(scan, &join);

    // The secrets really went through the phone: the checks at the end are not vacuous.
    let invite = scene.listener.invite();
    assert!(
        scene
            .listener
            .seen()
            .iter()
            .any(|seen| matches!(&seen.request, Some(InviteRequest::InviteOpen { code, .. }) if *code == invite.code)),
        "the new PC got the invite code"
    );
    let reveals = scene
        .hub
        .requests_to(&format!("POST {JOIN_REQUESTS}/{}/reveal", join.id()));
    let nonce = HEXLOWER.encode(scene.listener.nonce().expose_bytes());
    assert!(
        String::from_utf8_lossy(&reveals[0].body).contains(&nonce),
        "the hub got the listener nonce"
    );
    assert_eq!(
        scene.listener.handed().map(|handed| handed.join_token),
        Some(token),
        "the new PC got the join token"
    );
}

/// The ways a join fails before the hub PC can approve it (§5.4 steps 3 and 4).
async fn joins_that_fail_before_the_approval(scan: &mut Scan) {
    // The hub refuses the join request.
    let scene = Scene::start(scan, DeviceOptions::default()).await;
    scene.hub.on_request(|request| {
        (request.route() == format!("POST {JOIN_REQUESTS}")).then(|| Reply::problem(429, "too_many_join_requests"))
    });
    let params = scene.listener.params();
    scan.value(&params);
    let error = bounded(AssistedJoin::request(&scene.client, params, quick_join()))
        .await
        .expect_err("the hub refuses");
    scan.error(&error);

    // An invite that names no listener: nothing is sent.
    let scene = Scene::start(scan, DeviceOptions::default()).await;
    let mut invite = scene.listener.invite();
    invite.listener = not_a_key();
    scan.invite(&invite);
    let params = JoinParams::new(invite).with_direct_addrs(scene.listener.direct_addrs());
    scan.value(&params);
    let error = bounded(AssistedJoin::request(&scene.client, params, quick_join()))
        .await
        .expect_err("not an invite");
    scan.error(&error);

    // The new PC refuses the code.
    let scene = Scene::start(scan, DeviceOptions::default()).await;
    let mut invite = scene.listener.invite();
    invite.code = InviteCode::generate();
    scan.invite(&invite);
    let params = JoinParams::new(invite).with_direct_addrs(scene.listener.direct_addrs());
    let mut join = scene.request(scan, params, quick_join()).await;
    let error = bounded(join.reveal()).await.expect_err("a wrong code");
    scan.error(&error);
    scan.value(&join);

    // The new PC answers what is no answer, or not at all, or stays out of reach.
    let silent = JoinOptions {
        exchange_deadline: Duration::from_millis(200),
        retry_limit: Duration::ZERO,
        ..quick_join()
    };
    let out_of_reach = JoinOptions {
        retry_limit: Duration::from_millis(100),
        ..quick_join()
    };
    for (steps, options) in [
        (vec![ListenerStep::Answer(InviteResponse::InviteAck {})], quick_join()),
        (
            vec![ListenerStep::Answer(InviteResponse::unsupported_message())],
            quick_join(),
        ),
        (vec![ListenerStep::Raw(b"not a frame at all".to_vec())], quick_join()),
        (vec![ListenerStep::Silent], silent),
        (vec![ListenerStep::CloseNoDetail; 64], out_of_reach),
    ] {
        let scene = Scene::start(scan, DeviceOptions::default()).await;
        scene.listener.script(steps);
        let mut join = scene.request(scan, scene.listener.params(), options).await;
        let error = bounded(join.reveal()).await.expect_err("no nonce");
        scan.error(&error);
        scan.value(&join);
    }

    // The hub's answer to the reveal is lost: the phone still holds the nonce.
    let patient = DeviceOptions {
        response_timeout: Duration::from_millis(300),
        ..DeviceOptions::default()
    };
    let scene = Scene::start(scan, patient).await;
    let mut join = scene.request(scan, scene.listener.params(), quick_join()).await;
    scene.hub.lose_answers(1);
    let error = bounded(join.reveal()).await.expect_err("the answer is lost");
    scan.error(&error);
    scan.value(&join);

    // The new PC reveals another nonce than the one its invite committed to: the hub rejects the request.
    let scene = Scene::start(scan, DeviceOptions::default()).await;
    let other = ListenerNonce::generate();
    scan.nonce(&other);
    scene
        .listener
        .script([ListenerStep::Answer(InviteResponse::InviteReveal {
            listener_nonce: other,
        })]);
    let mut join = scene.request(scan, scene.listener.params(), quick_join()).await;
    let error = bounded(join.reveal()).await.expect_err("rejected");
    scan.error(&error);
    scan.value(&join);

    // The phone withdraws, and then waits for an approval that cannot come.
    let scene = Scene::start(scan, DeviceOptions::default()).await;
    let mut join = scene.request(scan, scene.listener.params(), quick_join()).await;
    bounded(join.reveal()).await.expect("the nonces are exchanged");
    bounded(join.withdraw()).await.expect("withdrawn");
    let error = bounded(join.approved()).await.expect_err("withdrawn");
    scan.error(&error);
    scan.value(&join);
}

/// The ways a join fails once the phone holds the join token (§5.4 step 6).
async fn joins_that_fail_with_the_token(scan: &mut Scan) {
    // The new PC is out of reach: the phone keeps the token for the next try.
    let scene = Scene::start(scan, DeviceOptions::default()).await;
    let one_try = JoinOptions {
        retry_limit: Duration::ZERO,
        ..quick_join()
    };
    let mut join = scene.approved(scan, one_try).await;
    scene.listener.script([ListenerStep::CloseNoDetail]);
    let error = bounded(join.deliver()).await.expect_err("out of reach");
    scan.error(&error);
    scene.minted(scan, &join);
    scan.value(&join);

    // The token names another hub than the one the phone opened the invite for: the new PC refuses it.
    let scene = Scene::start(scan, DeviceOptions::default()).await;
    scene.hand_out(scan, scene.listener.invite().agent.to_string(), vec![test_relay()]);
    let mut join = scene.approved(scan, quick_join()).await;
    let error = bounded(join.deliver()).await.expect_err("another hub");
    scan.error(&error);
    scan.value(&join);

    // A token with relay hints that make it longer than a frame of `p2pc/invite/1`: it is never sent.
    let scene = Scene::start(scan, DeviceOptions::default()).await;
    let relays = (0..8)
        .map(|n| Url::parse(&format!("https://relay-{n}.example.invalid/{}", "a".repeat(440))).expect("a valid URL"))
        .collect();
    scene.hand_out(scan, scene.hub.node_id().to_string(), relays);
    let mut join = scene.approved(scan, quick_join()).await;
    let error = bounded(join.deliver()).await.expect_err("too large");
    scan.error(&error);
    scan.value(&join);

    // The hub hands out no token: the request is not approved.
    let scene = Scene::start(scan, DeviceOptions::default()).await;
    let mut join = scene.request(scan, scene.listener.params(), quick_join()).await;
    bounded(join.reveal()).await.expect("the nonces are exchanged");
    let error = bounded(join.deliver()).await.expect_err("not approved");
    scan.error(&error);
    scan.value(&join);
}

#[tokio::test]
async fn no_secret_is_in_a_log_a_debug_form_or_an_error() {
    let captured = Captured::default();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(captured.clone())
        .with_ansi(false)
        .finish();
    tracing::subscriber::set_global_default(subscriber).expect("the only subscriber of this process");
    let mut scan = Scan::default();

    pairing_paths(&mut scan).await;
    device_paths(&mut scan).await;
    a_join_that_works(&mut scan).await;
    joins_that_fail_before_the_approval(&mut scan).await;
    joins_that_fail_with_the_token(&mut scan).await;

    let logs = String::from_utf8_lossy(&captured.0.lock().unwrap()).into_owned();
    // The capture works: this crate's own lines are there, and so are the most detailed ones of the others.
    assert!(logs.contains("the pairing attempt failed; retrying"));
    assert!(logs.contains("the new PC gave no answer; asking again"));
    assert!(logs.contains("TRACE"));
    assert!(scan.secrets.len() > 100, "{} secret forms", scan.secrets.len());
    assert!(scan.said.len() > 100, "{} forms of values and errors", scan.said.len());

    let mut leaks = scan.leaks("the logs", &logs);
    for said in &scan.said {
        leaks.extend(scan.leaks("the form of a value or of an error", said));
    }
    // Every kind of leak once, and not the thousands of places of one that is in a log line.
    leaks.sort();
    leaks.dedup_by_key(|leak| leak.split(": ").next().map(str::to_string));
    assert!(leaks.is_empty(), "{} leaks:\n{}", leaks.len(), leaks.join("\n"));
}
