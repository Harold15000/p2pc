// SPDX-License-Identifier: AGPL-3.0-only

//! R-18 (S-5 of the H2 security pass): the hub relays service bytes in clear, and they are counted per service per
//! UTC day, **never logged** (H2 spec §7.4). A marked payload goes through a port connection on every transport and
//! through the `allowed_routes` filter of a template service; the hub's log, captured at TRACE, then holds no byte of
//! it, in no usual form (text, hex, a `Debug` byte list), and none of the byte counts the hub recorded.
//!
//! This file holds a single test because it installs a process-wide subscriber (the SQLite worker logs from its own
//! thread, so a thread-local subscriber would miss it). P2PC's own crates log at TRACE; the libraries at DEBUG, since
//! their TRACE output describes QUIC frames (offsets and lengths), not what the hub logs. A count is looked for as a
//! number that stands as a word of the log, alone or with a unit (`bytes=271829`, `271829 bytes`, `271829B`), not as
//! any run of digits: a random ID such as `156131c5ee`, or a duration such as `271.829ms`, holds no such number. The
//! log has no timestamps, whose microseconds could.

// Helpers are not `#[test]` functions, so `allow-unwrap-in-tests` does not cover them.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::HashSet;
use std::io::Write;
use std::sync::{Arc, Mutex};

use common::DeviceLimits;
use common::ports::{Act, CHAT_PORT, Wire, World, eventually, template_service};
use iroh::SecretKey;
use p2pc_proto::api::{PHONE_PROFILE, Scope};
use p2pc_proto::ids::JobId;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::MakeWriter;

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Capture {
    type Writer = Capture;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// What every relayed payload is made of: a line nobody else writes.
const MARKER: &[u8] = b"relay-marker-7c1e: a private chat line, never to be logged\n";
/// Bytes relayed at a time: the client reads each piece back before it sends the next, so no buffer fills.
const PIECE: usize = 8 * 1024;

/// `len` bytes of the marker, repeated.
fn payload(len: usize) -> Vec<u8> {
    MARKER.iter().copied().cycle().take(len).collect()
}

/// Sends `payload` on an upgraded connection to the echo service, piece by piece, and reads each piece back.
async fn echo(wire: &mut Wire, payload: &[u8]) {
    for piece in payload.chunks(PIECE) {
        assert!(wire.send(piece).await, "the hub takes the bytes");
        assert_eq!(wire.exactly(piece.len()).await.unwrap(), piece);
    }
}

/// The forms in which a careless log line would show the start of the marker, wherever it falls in what is logged.
fn marker_forms() -> Vec<String> {
    let head = &MARKER[..16];
    let debug_list = format!("{:?}", &head[..8]);
    vec![
        String::from_utf8_lossy(head).into_owned(),
        data_encoding::HEXLOWER.encode(head),
        data_encoding::HEXUPPER.encode(head),
        // A `Debug` byte list, without its brackets: the marker may start anywhere in the list.
        debug_list.trim_start_matches('[').trim_end_matches(']').to_string(),
        "relay-marker".to_string(),
    ]
}

/// Every number that stands as a word of `logs`, alone or with a unit (`271829`, `271829B`): the leading digits of
/// each word (a maximal run of ASCII letters and digits) that holds no other digit.
fn numbers(logs: &str) -> HashSet<&str> {
    logs.split(|c: char| !c.is_ascii_alphanumeric())
        .filter_map(|word| {
            let unit = word.trim_start_matches(|c: char| c.is_ascii_digit());
            let digits = &word[..word.len() - unit.len()];
            (!digits.is_empty() && unit.chars().all(|c| c.is_ascii_alphabetic())).then_some(digits)
        })
        .collect()
}

/// The traffic of `job` recorded for its days: bytes in, bytes out.
async fn traffic(w: &World, job: JobId) -> Vec<(i64, i64)> {
    sqlx::query_as("SELECT bytes_in, bytes_out FROM service_traffic WHERE job_id = ?")
        .bind(job.to_string())
        .fetch_all(&w.app().db)
        .await
        .unwrap()
}

#[tokio::test]
async fn relayed_service_bytes_and_their_counts_are_never_logged() {
    let capture = Capture::default();
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::new(
            "debug,p2pc_server=trace,p2pc_proto=trace,p2pc_net=trace",
        ))
        .with_writer(capture.clone())
        .with_ansi(false)
        .without_time()
        .init();

    let mut w = World::start().await;
    let admin = w.app().admin.clone();
    let (chat, ..) = w.running(w.owner(), template_service("private-chat")).await;
    // Sizes no log line would hold by chance: each raw connection's bytes in (and the same back), then the body of the
    // filtered request and of its answer.
    let (over_tcp, over_device, over_tunnel) = (271_829, 314_159, 161_803);
    let (request_body, answer_body) = (104_729, 130_363);

    // Raw bytes over TCP with an API key.
    let mut wire = Wire::tcp(w.rest).await;
    wire.upgraded(chat, CHAT_PORT, Some(&admin)).await;
    echo(&mut wire, &payload(over_tcp)).await;
    wire.finish().await;
    assert_eq!(wire.rest().await, (Vec::new(), true));
    assert_eq!(w.node.seen().await.bytes.len(), over_tcp);

    // Raw bytes over `p2pc/device/1`, from an `admin` device.
    let owner_device = SecretKey::generate();
    w.add_device(&owner_device, &[Scope::Admin], DeviceLimits::default())
        .await;
    let device = w.device(&owner_device).await;
    let mut wire = Wire::stream(&device).await;
    wire.upgraded(chat, CHAT_PORT, None).await;
    echo(&mut wire, &payload(over_device)).await;
    wire.finish().await;
    assert_eq!(wire.rest().await, (Vec::new(), true));
    assert_eq!(w.node.seen().await.bytes.len(), over_device);

    // Raw bytes over `p2pc/http/1`, which ends a port connection by closing.
    let tunnel = w.tunnel().await;
    let mut wire = Wire::stream(&tunnel).await;
    wire.upgraded(chat, CHAT_PORT, Some(&admin)).await;
    echo(&mut wire, &payload(over_tunnel)).await;
    drop(wire);
    tunnel.conn.close(0u32.into(), b"done");
    assert_eq!(w.node.seen().await.bytes.len(), over_tunnel);

    // A phone through the template's `allowed_routes`: the hub parses this request, so the marker is in a header and
    // in the body, and in the service's answer.
    let answered = payload(answer_body);
    let mut first = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nX-Marker: {}\r\n\
         Content-Length: {answer_body}\r\n\r\n",
        String::from_utf8_lossy(&MARKER[..MARKER.len() - 1]),
    )
    .into_bytes();
    first.extend_from_slice(&answered[..answer_body / 2]);
    w.node.service.set(Act::Http {
        first,
        second: answered[answer_body / 2..].to_vec(),
        gate: None,
    });
    let phone = SecretKey::generate();
    w.add_device(&phone, &PHONE_PROFILE, DeviceLimits::default()).await;
    let phone = w.device(&phone).await;
    let mut wire = Wire::stream(&phone).await;
    wire.upgraded(chat, CHAT_PORT, None).await;
    let body = payload(request_body);
    let mut request = format!(
        "POST /api/chat HTTP/1.1\r\nHost: hub\r\nX-Marker: {}\r\nContent-Length: {request_body}\r\n\r\n",
        String::from_utf8_lossy(&MARKER[..MARKER.len() - 1]),
    )
    .into_bytes();
    request.extend_from_slice(&body);
    assert!(wire.send(&request).await);
    let answer = wire.answer().await.unwrap();
    assert_eq!((answer.status, &answer.body), (200, &answered));
    let seen = w.node.seen().await;
    assert!(seen.bytes.ends_with(&body), "the service got the request");

    // Every connection is closed and its traffic written.
    eventually("the connections are counted closed", || async {
        (w.job(chat).await["service"]["open_connections"] == 0).then_some(())
    })
    .await;
    let recorded = traffic(&w, chat).await;
    let (bytes_in, bytes_out) = recorded.iter().fold((0, 0), |(i, o), (bi, bo)| (i + bi, o + bo));
    assert!(
        bytes_in > (over_tcp + over_device + over_tunnel) as i64,
        "the relayed bytes were counted: {recorded:?}"
    );
    assert!(
        bytes_out > (over_tcp + over_device + over_tunnel) as i64,
        "{recorded:?}"
    );

    let logs = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    // The harness really captured the hub at work, the port connections included.
    assert!(logs.contains("node connected"), "{logs}");
    assert!(logs.contains("/v1/jobs/{id}/ports/{port}/connect"), "{logs}");
    for form in marker_forms() {
        assert!(
            !logs.contains(&form),
            "relayed bytes reached the log as {form:?}:\n{logs}"
        );
    }
    let logged = numbers(&logs);
    let mut counts = vec![bytes_in, bytes_out];
    counts.extend(recorded.iter().flat_map(|(i, o)| [*i, *o]));
    counts.extend([over_tcp, over_device, over_tunnel, request_body, answer_body].map(|n| n as i64));
    for count in counts {
        assert!(
            !logged.contains(count.to_string().as_str()),
            "a byte count ({count}) reached the log:\n{logs}"
        );
    }
}
