// SPDX-License-Identifier: Apache-2.0

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code: a panic is a test failure"
)]

//! Job devices in the CLI (H2 §11.6, §7.8), in process against the mock server. Every test here serves SI-H2-23: a
//! job gets a host device only when it asked for it by a name of the closed list.
//!
//! - `--device NAME` on `p2pc run`, `p2pc estimate` and `p2pc service run` becomes `resources.devices`; without the
//!   flag the request is byte for byte what it was before the flag existed;
//! - a name outside the closed list (a path included) never leaves the machine;
//! - `p2pc keys create --device NAME` asks for `allowed_devices`; `p2pc keys list`, `p2pc whoami` and `p2pc machines`
//!   show what the hub reports;
//! - the hub's refusals say what to do.

mod common;

use common::Cli;
use p2pc_client::testing::{MockResponse, MockServer, fixtures};
use p2pc_proto::api::{JobStatus, NewApiKey, Page, Scope};
use p2pc_proto::auth::ApiKey;
use p2pc_proto::ids::{JobId, KeyId, NodeId};
use serde_json::{Value, json};

const IMAGE: &str = "docker.io/library/python:3.12-slim";

/// A hub that takes every job and every estimate.
fn hub() -> MockServer {
    let id = JobId::generate();
    MockServer::start(move |req| match req.route().as_str() {
        "POST /v1/jobs" => {
            let service = req.json()["kind"] == "service";
            let job = if service {
                fixtures::service_job(id, JobStatus::Queued, None)
            } else {
                fixtures::job(id, JobStatus::Queued, None)
            };
            MockResponse::json(201, &serde_json::to_value(job).unwrap())
        }
        "POST /v1/estimate" => MockResponse::json(
            200,
            &json!({"feasible": true, "matching_nodes": 1, "would_queue": false, "units_per_hour": 1000}),
        ),
        _ => MockResponse::problem(404, "not_found", "no such route"),
    })
}

/// The three commands that build a job, each with `extra` flags before the command's argv.
fn job_commands(extra: &[&str]) -> Vec<(&'static str, Vec<String>)> {
    let build = |head: &[&str], tail: &[&str]| -> Vec<String> {
        head.iter().chain(extra).chain(tail).map(ToString::to_string).collect()
    };
    vec![
        (
            "POST /v1/jobs",
            build(&["run", "-d", "--image", IMAGE], &["--", "true"]),
        ),
        (
            "POST /v1/estimate",
            build(&["estimate", "--image", IMAGE], &["--", "true"]),
        ),
        (
            "POST /v1/jobs",
            build(
                &["service", "run", "--image", IMAGE, "--port", "8080"],
                &["--", "serve"],
            ),
        ),
    ]
}

fn run(cli: &Cli, argv: &[String]) -> common::Out {
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    cli.run(&argv)
}

/// SI-H2-23 (H2 §7.8): `--device kvm` on `run`, `estimate` and `service run` is sent as `resources.devices`, and
/// nothing else of the request changes.
#[test]
fn device_flags_become_resources_devices() {
    for (route, argv) in job_commands(&["--device", "kvm"]) {
        let server = hub();
        let out = run(&Cli::new().with_server(&server), &argv);
        assert_eq!(out.code, 0, "{argv:?}: {out:?}");
        let sent = server.requests_to(route);
        assert_eq!(sent.len(), 1, "{argv:?}");
        let body = sent[0].json();
        assert_eq!(body["resources"]["devices"], json!(["kvm"]), "{argv:?}");
        // The flag adds that one member.
        let mut without = body.clone();
        without["resources"].as_object_mut().unwrap().remove("devices");
        let plain_server = hub();
        let plain: Vec<String> = argv
            .iter()
            .filter(|a| !["--device", "kvm"].contains(&a.as_str()))
            .cloned()
            .collect();
        let out = run(&Cli::new().with_server(&plain_server), &plain);
        assert_eq!(out.code, 0, "{plain:?}: {out:?}");
        let mut plain_body = plain_server.requests_to(route)[0].json();
        // `run` and `service run` generate a new idempotency key for every call.
        for b in [&mut without, &mut plain_body] {
            b.as_object_mut().unwrap().remove("idempotency_key");
        }
        assert_eq!(without, plain_body, "{argv:?}");
    }
}

/// The body `p2pc run` sent for [`PLAIN_RUN`] before `--device` existed, byte for byte.
const PLAIN_BODY: &str = r#"{"image":"docker.io/library/python:3.12-slim","command":["python","-c","print(6*7)"],"env":{},"files":[],"resources":{"cpu":2.0,"memory_mb":4096,"gpu":0,"disk_mb":2048},"timeout_s":3600,"egress":{"allow":[]},"outputs":{"max_mb":1024},"placement":{"pools":["mine"],"node_id":null,"labels":{}},"retry":{"max_attempts":2},"idempotency_key":"golden-1"}"#;

const PLAIN_RUN: [&str; 14] = [
    "run",
    "-d",
    "--image",
    IMAGE,
    "--cpu",
    "2",
    "--mem",
    "4G",
    "--idempotency-key",
    "golden-1",
    "--",
    "python",
    "-c",
    "print(6*7)",
];

/// SI-H2-23 (H2 §11.6 "JobSpec"): a job that does not ask for a device sends the bytes it sent before the flag
/// existed: no `devices` member, so the hub hashes the same request and an older hub accepts it.
#[test]
fn without_the_flag_the_request_is_byte_for_byte_what_it_was() {
    let server = hub();
    let out = Cli::new().with_server(&server).run(&PLAIN_RUN);
    assert_eq!(out.code, 0, "{out:?}");
    let sent = server.requests_to("POST /v1/jobs");
    assert_eq!(String::from_utf8(sent[0].body.clone()).unwrap(), PLAIN_BODY);
    // And no command that builds a job mentions devices unless it was asked to.
    for (route, argv) in job_commands(&[]) {
        let server = hub();
        let out = run(&Cli::new().with_server(&server), &argv);
        assert_eq!(out.code, 0, "{argv:?}: {out:?}");
        let body = String::from_utf8(server.requests_to(route)[0].body.clone()).unwrap();
        assert!(!body.contains("devices"), "{argv:?}: {body}");
    }
}

/// SI-H2-23 (H2 §7.1, §7.8): a name outside the closed list is refused before any request: an unknown name, a path
/// (never a path: the host path comes from the agent's own list), another spelling, the same name twice and five
/// names. The message names what is allowed.
#[test]
fn a_device_outside_the_closed_list_never_leaves_the_machine() {
    let refused: [&[&str]; 6] = [
        &["--device", "fuse"],
        &["--device", "/dev/kvm"],
        &["--device", "/dev/sda"],
        &["--device", "KVM"],
        &["--device", "kvm", "--device", "kvm"],
        &[
            "--device", "kvm", "--device", "kvm", "--device", "kvm", "--device", "kvm", "--device", "kvm",
        ],
    ];
    for extra in refused {
        for (_, argv) in job_commands(extra) {
            let server = hub();
            let out = run(&Cli::new().with_server(&server), &argv);
            assert_eq!(out.code, 125, "{argv:?}: {out:?}");
            assert!(server.requests().is_empty(), "{argv:?}: a request was sent");
            assert_eq!(out.stdout, "", "{argv:?}");
            assert!(
                out.stderr.contains("devices") || out.stderr.contains("--device"),
                "{argv:?}: {}",
                out.stderr
            );
        }
    }
    // An unknown name: the message says which names exist.
    let server = hub();
    let out = run(
        &Cli::new().with_server(&server),
        &job_commands(&["--device", "fuse"])[0].1,
    );
    assert!(out.stderr.contains("not a job device"), "{}", out.stderr);
    assert!(out.stderr.contains("kvm"), "{}", out.stderr);
    // The same for a key's list.
    for name in ["fuse", "/dev/kvm"] {
        let out = Cli::new().with_server(&server).run(&[
            "keys",
            "create",
            "--label",
            "ci",
            "--scope",
            "jobs:write",
            "--device",
            name,
        ]);
        assert_eq!(out.code, 125, "{name}: {out:?}");
        assert!(out.stderr.contains("not a job device"), "{name}: {}", out.stderr);
    }
    assert!(server.requests().is_empty());
}

/// A hub that creates the key it is asked for, with the `allowed_devices` of the request.
fn key_hub() -> MockServer {
    MockServer::start(|req| match req.route().as_str() {
        "POST /v1/keys" => {
            let request = req.json();
            let key = ApiKey::generate();
            let mut info = fixtures::key_info(key.key_id());
            info.scopes = serde_json::from_value(request["scopes"].clone()).unwrap();
            info.allowed_devices = request
                .get("allowed_devices")
                .map(|d| serde_json::from_value(d.clone()).unwrap())
                .unwrap_or_default();
            MockResponse::json(201, &serde_json::to_value(NewApiKey { key, info }).unwrap())
        }
        _ => MockResponse::problem(404, "not_found", "no such route"),
    })
}

/// SI-H2-23 (H1 §5 `allowed_devices`, H2 §7.8): `p2pc keys create --device kvm` asks for a key that may ask for
/// `kvm`; without the flag the request has no such member; and a list on an `admin` key is refused here, because
/// `admin` already implies every device.
#[test]
fn keys_create_device_asks_for_allowed_devices() {
    let server = key_hub();
    let cli = Cli::new().with_server(&server);
    let out = cli.run(&[
        "keys",
        "create",
        "--label",
        "emulator",
        "--scope",
        "jobs:write",
        "--device",
        "kvm",
    ]);
    assert_eq!(out.code, 0, "{out:?}");
    let sent = server.requests_to("POST /v1/keys");
    assert_eq!(sent[0].json()["allowed_devices"], json!(["kvm"]));
    assert!(out.stderr.contains("may ask for kvm"), "{}", out.stderr);

    let out = cli.run(&["keys", "create", "--label", "plain", "--scope", "jobs:write"]);
    assert_eq!(out.code, 0, "{out:?}");
    let sent = server.requests_to("POST /v1/keys");
    assert_eq!(sent.len(), 2);
    assert!(sent[1].json().get("allowed_devices").is_none(), "{}", sent[1].json());
    assert!(!out.stderr.contains("may ask for"), "{}", out.stderr);

    // `admin` and a list: refused locally, by the rule of `p2pc-proto`.
    let out = cli.run(&[
        "keys", "create", "--label", "root", "--scope", "admin", "--device", "kvm",
    ]);
    assert_eq!(out.code, 125, "{out:?}");
    assert!(out.stderr.contains("allowed_devices"), "{}", out.stderr);
    assert_eq!(server.requests_to("POST /v1/keys").len(), 2, "nothing more was sent");
}

/// SI-H2-23 (H2 §7.8): `p2pc keys list` and `p2pc whoami` show the devices a key may ask for, as the hub reports
/// them: the names of its list, every device for an `admin` key, none otherwise and never for a paired device.
#[test]
fn keys_and_whoami_show_the_devices_a_key_may_ask_for() {
    let (plain, listing, admin) = (KeyId::generate(), KeyId::generate(), KeyId::generate());
    let mut with_kvm = fixtures::key_info(listing);
    with_kvm.allowed_devices = vec!["kvm".into()];
    let mut root = fixtures::key_info(admin);
    root.scopes = vec![Scope::Admin];
    let page = serde_json::to_value(Page {
        items: vec![fixtures::key_info(plain), with_kvm, root],
        next_cursor: None,
    })
    .unwrap();
    let server = MockServer::start(move |req| match req.route().as_str() {
        "GET /v1/keys" => MockResponse::json(200, &page),
        _ => MockResponse::problem(404, "not_found", "no such route"),
    });
    let out = Cli::new().with_server(&server).run(&["keys", "list"]);
    assert_eq!(out.code, 0, "{out:?}");
    let lines: Vec<&str> = out.stdout.lines().collect();
    let column = lines[0].find("DEVICES").expect("a DEVICES column");
    let cell = |id: KeyId| -> String {
        let line = lines.iter().find(|l| l.starts_with(&id.to_string())).unwrap();
        line[column..].split_whitespace().next().unwrap().to_string()
    };
    assert_eq!(cell(plain), "none");
    assert_eq!(cell(listing), "kvm");
    assert_eq!(cell(admin), "any");

    // whoami: a key that lists `kvm`, a key that lists nothing, an `admin` key, and a paired `admin` device.
    let cli = Cli::new();
    let mut listing = fixtures::whoami(cli.key.key_id(), vec![Scope::JobsWrite]);
    listing.allowed_devices = vec!["kvm".into()];
    let plain = fixtures::whoami(cli.key.key_id(), vec![Scope::JobsWrite]);
    let admin = fixtures::whoami(cli.key.key_id(), vec![Scope::Admin]);
    let mut device = serde_json::to_value(fixtures::whoami(cli.key.key_id(), vec![Scope::Admin])).unwrap();
    device["key_id"] = Value::Null;
    device["principal"] = json!({"kind": "device", "id": "dev_01ARZ3NDEKTSV4RRFFQ69G5FAV"});
    for (body, want) in [
        (serde_json::to_value(&listing).unwrap(), "kvm"),
        (serde_json::to_value(&plain).unwrap(), "none"),
        (serde_json::to_value(&admin).unwrap(), "any"),
        (device, "none"),
    ] {
        let server = MockServer::start(move |req| match req.route().as_str() {
            "GET /v1/whoami" => MockResponse::json(200, &body),
            _ => MockResponse::problem(404, "not_found", "no such route"),
        });
        let out = Cli::new().with_server(&server).run(&["whoami"]);
        assert_eq!(out.code, 0, "{out:?}");
        let line = out
            .stdout
            .lines()
            .find(|l| l.trim_start().starts_with("devices"))
            .unwrap_or_else(|| panic!("no devices line in {}", out.stdout));
        assert_eq!(line.split_whitespace().last(), Some(want), "{line}");
    }
}

/// SI-H2-23 (H2 §7.8, §11.6 "Protocol"): `p2pc machines` shows the job devices each machine offers now, in the list
/// and in `machines show`; a machine that offers none says so.
#[test]
fn machines_show_the_devices_a_node_offers() {
    let (a, b) = (NodeId::generate(), NodeId::generate());
    let mut kvm_box = fixtures::node(a, "kvm-box");
    kvm_box.inventory.devices = vec!["kvm".into()];
    let nodes = [kvm_box, fixtures::node(b, "laptop")];
    let server = MockServer::start(move |req| {
        let route = req.route();
        match route.as_str() {
            "GET /v1/nodes" => MockResponse::json(
                200,
                &json!({"items": nodes.iter().map(|n| serde_json::to_value(n).unwrap()).collect::<Vec<_>>(),
                    "next_cursor": null}),
            ),
            r if r.starts_with("GET /v1/nodes/") => {
                let id = r.trim_start_matches("GET /v1/nodes/");
                let node = nodes.iter().find(|n| n.id.to_string() == id).unwrap();
                MockResponse::json(200, &serde_json::to_value(node).unwrap())
            }
            _ => MockResponse::problem(404, "not_found", "no such route"),
        }
    });
    let cli = Cli::new().with_server(&server);
    let out = cli.run(&["machines"]);
    assert_eq!(out.code, 0, "{out:?}");
    let lines: Vec<&str> = out.stdout.lines().collect();
    let column = lines[0].find("DEVICES").expect("a DEVICES column");
    let cell = |name: &str| -> String {
        let line = lines.iter().find(|l| l.starts_with(name)).unwrap();
        line[column..].split_whitespace().next().unwrap().to_string()
    };
    assert_eq!(cell("kvm-box"), "kvm");
    assert_eq!(cell("laptop"), "-");
    for (id, want) in [(a, "kvm"), (b, "none")] {
        let out = cli.run(&["machines", "show", &id.to_string()]);
        assert_eq!(out.code, 0, "{out:?}");
        let line = out
            .stdout
            .lines()
            .find(|l| l.trim_start().starts_with("devices"))
            .unwrap_or_else(|| panic!("no devices line in {}", out.stdout));
        assert_eq!(line.split_whitespace().last(), Some(want), "{line}");
    }
}

/// SI-H2-23 (H2 §7.8): what the hub refuses comes with what to do. A key that may not ask: create one with
/// `--device`. A hub older than job devices (it does not know the `devices` member): update it. A name the hub does
/// not know: the code, and the names this `p2pc` knows.
#[test]
fn the_hubs_refusals_say_what_to_do() {
    let cases: [(u16, &str, &str, &str); 4] = [
        (
            403,
            "job_device_not_allowed",
            "This caller may not ask for the device `kvm`.",
            "this key may not ask for `kvm`: create one with `--device kvm`",
        ),
        (
            422,
            "invalid_body",
            "unknown field `devices`",
            "this hub does not support job devices; update it",
        ),
        (
            422,
            "invalid_body",
            "unknown field `allowed_devices`",
            "this hub does not support job devices; update it",
        ),
        (
            422,
            "unsupported_device",
            "The request is invalid",
            "the hub does not know a device this job asks for; it and this p2pc know different lists (this one: kvm)",
        ),
    ];
    for (status, code, detail, hint) in cases {
        let server = MockServer::start(move |_| MockResponse::problem(status, code, detail));
        for (_, argv) in job_commands(&["--device", "kvm"]) {
            let out = run(&Cli::new().with_server(&server), &argv);
            assert_eq!(out.code, 125, "{argv:?}: {out:?}");
            assert!(out.stderr.contains(code), "{argv:?}: {}", out.stderr);
            assert!(out.stderr.contains(hint), "{code} {argv:?}: {}", out.stderr);
        }
        // With --json the hint is a member of the one error object.
        let mut argv = job_commands(&["--device", "kvm"])[0].1.clone();
        argv.insert(1, "--json".into());
        let out = run(&Cli::new().with_server(&server), &argv);
        let v: Value = serde_json::from_str(out.stderr.trim()).unwrap();
        assert_eq!(v["error"]["code"], code);
        assert_eq!(v["error"]["hint"], hint);
    }
    // An `invalid_body` that is about something else, and any other 403, get no such hint.
    for (status, code, detail) in [
        (422, "invalid_body", "unknown field `surprise`"),
        (403, "image_not_allowed", "this key may only run docker.io/library/*"),
        (403, "forbidden", "This API key lacks the `jobs:write` scope."),
    ] {
        let server = MockServer::start(move |_| MockResponse::problem(status, code, detail));
        let out = run(&Cli::new().with_server(&server), &job_commands(&[])[0].1);
        assert_eq!(out.code, 125, "{out:?}");
        assert!(!out.stderr.contains("device"), "{code}: {}", out.stderr);
    }
}

/// SI-H2-23 (H2 §11.6 "Scheduler"): a device job that waits because no machine offers the device says so in
/// `p2pc status`, with the hub's own words on how the owner of a machine turns it on.
#[test]
fn status_shows_why_a_device_job_waits() {
    const REASON: &str = "no node offers device `kvm`: turn it on for a node with `p2pc-agent share set --devices kvm`";
    let id = JobId::generate();
    let mut job = serde_json::to_value(fixtures::job(id, JobStatus::Queued, None)).unwrap();
    job["reason"] = json!(REASON);
    job["reason_code"] = json!("device_not_offered");
    job["spec"]["resources"]["devices"] = json!(["kvm"]);
    let server = MockServer::start(move |req| match req.method.as_str() {
        "GET" => MockResponse::json(200, &job),
        _ => MockResponse::problem(404, "not_found", "no such route"),
    });
    let out = Cli::new().with_server(&server).run(&["status", &id.to_string()]);
    assert_eq!(out.code, 0, "{out:?}");
    let line = |name: &str| -> String {
        out.stdout
            .lines()
            .find(|l| l.trim_start().starts_with(name))
            .unwrap_or_else(|| panic!("no {name} line in {}", out.stdout))
            .to_string()
    };
    assert!(line("reason").ends_with(REASON), "{}", out.stdout);
    assert!(line("devices").ends_with("kvm"), "{}", out.stdout);
    // A job that asked for no device has no such line, as before.
    let plain = serde_json::to_value(fixtures::job(id, JobStatus::Running, None)).unwrap();
    let server = MockServer::start(move |_| MockResponse::json(200, &plain));
    let out = Cli::new().with_server(&server).run(&["status", &id.to_string()]);
    assert_eq!(out.code, 0, "{out:?}");
    assert!(!out.stdout.contains("devices"), "{}", out.stdout);
    assert!(!out.stdout.contains("reason"), "{}", out.stdout);
}
