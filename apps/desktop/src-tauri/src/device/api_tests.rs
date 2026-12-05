// SPDX-License-Identifier: Apache-2.0

//! Tests of the hub calls over a scripted transport: the exact method, path and body of each request, what each
//! answer becomes, and the bounds (the wait for a starting hub, the pages of a list). Nothing here opens a connection.

use std::collections::VecDeque;
use std::sync::Mutex;

use serde_json::{Value, json};

use super::*;
use crate::device::transport::{HubRequest, HubResponse, Method};
use crate::testkit::FakePause;

/// Answers each request with the next scripted answer (no answer when the script is over) and records the request.
/// Each exchange takes `takes` on the client's clock.
struct Script {
    answers: Mutex<VecDeque<Result<HubResponse, HubError>>>,
    seen: Mutex<Vec<HubRequest>>,
    clock: FakePause,
    takes: Duration,
    closed: Mutex<u32>,
}

impl HubTransport for Script {
    fn send(&self, request: &HubRequest) -> Result<HubResponse, HubError> {
        self.seen.lock().expect("lock").push(request.clone());
        self.clock.advance(self.takes);
        self.answers
            .lock()
            .expect("lock")
            .pop_front()
            .unwrap_or(Err(HubError::Unreachable))
    }

    fn close(&self) {
        *self.closed.lock().expect("lock") += 1;
    }
}

fn answer(status: u16, body: Value) -> Result<HubResponse, HubError> {
    Ok(HubResponse::new(status, body.to_string().into_bytes()))
}

/// A client whose hub answers at once.
fn client(answers: impl IntoIterator<Item = Result<HubResponse, HubError>>) -> HubClient<Script, FakePause> {
    slow_client(answers, Duration::ZERO)
}

/// A client whose hub takes `takes` over each exchange.
fn slow_client(
    answers: impl IntoIterator<Item = Result<HubResponse, HubError>>,
    takes: Duration,
) -> HubClient<Script, FakePause> {
    let clock = FakePause::default();
    let script = Script {
        answers: Mutex::new(answers.into_iter().collect()),
        seen: Mutex::default(),
        clock: clock.clone(),
        takes,
        closed: Mutex::default(),
    };
    HubClient::new(script, clock)
}

/// The time limit of each request the client sent.
fn timeouts(client: &HubClient<Script, FakePause>) -> Vec<Duration> {
    client
        .transport
        .seen
        .lock()
        .expect("lock")
        .iter()
        .map(|r| r.timeout)
        .collect()
}

/// The requests the client sent, as `(method, path, body as JSON)`.
fn sent(client: &HubClient<Script, FakePause>) -> Vec<(Method, String, Option<Value>)> {
    client
        .transport
        .seen
        .lock()
        .expect("lock")
        .iter()
        .map(|r| {
            (
                r.method,
                r.path.clone(),
                r.body.as_ref().map(|b| serde_json::from_slice(b).expect("a JSON body")),
            )
        })
        .collect()
}

// --- PATCH /v1/server ---

#[test]
fn the_hub_s_name_is_patched() {
    let c = client([answer(200, json!({"hub_name": "My cloud"}))]);
    assert_eq!(c.set_hub_name("My cloud"), Ok(()));
    assert_eq!(
        sent(&c),
        [(
            Method::Patch,
            "/v1/server".to_owned(),
            Some(json!({"hub_name": "My cloud"}))
        )]
    );
    let seen = c.transport.seen.lock().expect("lock");
    assert_eq!(seen[0].timeout, CALL_TIMEOUT);
}

#[test]
fn a_hub_that_is_still_starting_is_asked_again() {
    let c = client([
        Err(HubError::Unreachable),
        Err(HubError::Unreachable),
        Err(HubError::Unreachable),
        answer(200, json!({})),
    ]);
    assert_eq!(c.set_hub_name("My cloud"), Ok(()));
    assert_eq!(sent(&c).len(), 4);
    assert_eq!(c.pause.sleeps(), [HUB_START_RETRY; 3]);
}

#[test]
fn the_wait_for_a_starting_hub_is_bounded() {
    // The script is empty: the hub never answers.
    let c = client([]);
    assert_eq!(c.set_hub_name("My cloud"), Err(HubError::Unreachable));
    let waited: Duration = c.pause.sleeps().iter().sum();
    assert!(waited <= HUB_START_WAIT, "waited {waited:?}");
    assert!(
        waited + HUB_START_RETRY * 2 > HUB_START_WAIT,
        "gave up early: {waited:?}"
    );
    assert_eq!(
        sent(&c).len(),
        c.pause.sleeps().len() + 1,
        "one try per pause, and the first"
    );
}

#[test]
fn a_hub_that_refuses_the_name_is_not_asked_again() {
    for refusal in [
        answer(403, json!({"code": "forbidden"})),
        Err(HubError::NotPaired),
        Err(HubError::NotAvailable),
    ] {
        let expected = match &refusal {
            Ok(_) => HubError::Refused(403),
            Err(e) => *e,
        };
        let c = client([refusal, answer(200, json!({}))]);
        assert_eq!(c.set_hub_name("My cloud"), Err(expected));
        assert_eq!(sent(&c).len(), 1);
        assert!(c.pause.sleeps().is_empty());
    }
}

// --- POST /v1/nodes/join-tokens ---

#[test]
fn the_own_node_s_token_is_minted_pre_approved() {
    let c = client([answer(
        201,
        json!({
            "id": "jt_01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "join_token": "p2pc_join_EXAMPLEONLY", // gitleaks:allow
            "expires_at": "2026-11-12T10:05:00Z",
        }),
    )]);
    let token = c.mint_join_token(&JoinTokenRequest::OWN_NODE).expect("a token");
    assert_eq!(token.expose(), "p2pc_join_EXAMPLEONLY"); // gitleaks:allow
    assert_eq!(
        sent(&c),
        [(
            Method::Post,
            "/v1/nodes/join-tokens".to_owned(),
            Some(json!({"ttl_s": 300, "pre_approved": true}))
        )]
    );
}

#[test]
fn an_answer_without_a_join_token_is_not_a_token() {
    for body in [
        json!({}),
        json!({"join_token": 7}),
        json!({"join_token": ""}),
        // Only a join token ever reaches the agent's stdin.
        json!({"join_token": "p2pc_sk_EXAMPLEONLY"}), // gitleaks:allow
        json!({"join_token": "p2pc_join_two words"}),
        json!(["p2pc_join_EXAMPLEONLY"]), // gitleaks:allow
    ] {
        let c = client([answer(201, body.clone())]);
        assert!(
            matches!(c.mint_join_token(&JoinTokenRequest::OWN_NODE), Err(HubError::BadAnswer)),
            "{body}"
        );
    }
    let c = client([Ok(HubResponse::new(201, b"not json".to_vec()))]);
    assert!(matches!(
        c.mint_join_token(&JoinTokenRequest::OWN_NODE),
        Err(HubError::BadAnswer)
    ));
}

#[test]
fn a_refused_token_gives_the_status() {
    let c = client([answer(403, json!({"code": "forbidden", "detail": "admin only"}))]);
    assert!(matches!(
        c.mint_join_token(&JoinTokenRequest::OWN_NODE),
        Err(HubError::Refused(403))
    ));
    let c = client([Err(HubError::Unreachable)]);
    assert!(matches!(
        c.mint_join_token(&JoinTokenRequest::OWN_NODE),
        Err(HubError::Unreachable)
    ));
    assert_eq!(sent(&c).len(), 1, "only the hub's name waits for a starting hub");
}

// --- Pairing tickets ---

#[test]
fn a_pairing_ticket_gives_its_id_its_url_and_its_expiry() {
    let c = client([answer(
        201,
        json!({
            "id": "pt_01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "ticket": "p2pc_pair_EXAMPLEONLY", // gitleaks:allow
            "url": "https://app.example.invalid/pair#p2pc_pair_EXAMPLEONLY", // gitleaks:allow
            "expires_at": "2026-11-12T10:10:00Z",
        }),
    )]);
    let ticket = c.create_pairing_ticket(&PairingTicketRequest::PHONE).expect("a ticket");
    assert_eq!(ticket.id, "pt_01ARZ3NDEKTSV4RRFFQ69G5FAV");
    assert_eq!(
        ticket.url.as_str(),
        "https://app.example.invalid/pair#p2pc_pair_EXAMPLEONLY" // gitleaks:allow
    );
    assert_eq!(ticket.expires_at, "2026-11-12T10:10:00Z");
    assert_eq!(
        sent(&c),
        [(
            Method::Post,
            "/v1/devices/pairing-tickets".to_owned(),
            Some(json!({"expires_in_s": 600}))
        )]
    );
}

#[test]
fn a_ticket_without_an_id_or_a_url_is_refused() {
    for body in [
        json!({"url": "https://app.example.invalid/pair#x", "expires_at": "2026-11-12T10:10:00Z"}),
        json!({"id": "pt_1", "expires_at": "2026-11-12T10:10:00Z"}),
        json!({"id": "../pt", "url": "https://app.example.invalid/pair#x", "expires_at": "2026-11-12T10:10:00Z"}),
        json!({"id": "pt_1", "url": "", "expires_at": "2026-11-12T10:10:00Z"}),
    ] {
        let c = client([answer(201, body.clone())]);
        assert!(
            matches!(
                c.create_pairing_ticket(&PairingTicketRequest::PHONE),
                Err(HubError::BadAnswer)
            ),
            "{body}"
        );
    }
    // The hub has no web origin yet (`503 web_app_origin_unset`).
    let c = client([answer(503, json!({"code": "web_app_origin_unset"}))]);
    assert!(matches!(
        c.create_pairing_ticket(&PairingTicketRequest::PHONE),
        Err(HubError::Refused(503))
    ));
}

#[test]
fn a_ticket_is_revoked_by_its_id() {
    let c = client([Ok(HubResponse::new(204, Vec::new()))]);
    assert_eq!(c.revoke_pairing_ticket("pt_01ARZ3NDEKTSV4RRFFQ69G5FAV"), Ok(()));
    assert_eq!(
        sent(&c),
        [(
            Method::Delete,
            "/v1/devices/pairing-tickets/pt_01ARZ3NDEKTSV4RRFFQ69G5FAV".to_owned(),
            None
        )]
    );
    let c = client([answer(404, json!({"code": "not_found"}))]);
    assert_eq!(c.revoke_pairing_ticket("pt_1"), Err(HubError::Refused(404)));
}

#[test]
fn an_id_that_is_not_one_never_makes_a_path() {
    for id in [
        "",
        "..",
        "../nodes",
        "pt_1/extra",
        "pt_1?x=1",
        "pt_1#f",
        "pt 1",
        "pt_1\n",
        "pt_é",
        &"a".repeat(65),
    ] {
        let c = client([Ok(HubResponse::new(204, Vec::new()))]);
        assert_eq!(c.revoke_pairing_ticket(id), Err(HubError::BadAnswer), "{id:?}");
        assert_eq!(c.revoke_device(id), Err(HubError::BadAnswer), "{id:?}");
        assert_eq!(
            HubClient::delete_node(&c, id, CALL_TIMEOUT),
            Err(HubError::BadAnswer),
            "{id:?}"
        );
        assert_eq!(c.cancel_jobs_on(id), Err(HubError::BadAnswer), "{id:?}");
        assert_eq!(sent(&c), [], "{id:?}");
    }
}

// --- GET /v1/devices/pairing-tickets, DELETE /v1/devices/{id} ---

#[test]
fn the_tickets_say_which_device_each_one_paired() {
    let c = client([
        answer(
            200,
            json!({
                "items": [
                    {
                        "id": "ptk_1",
                        "scopes": ["jobs:read"],
                        "consumed_at": "2026-11-12T10:01:00Z",
                        "device_id": "dev_phone",
                        "revoked_at": null,
                    },
                    {"id": "ptk_2", "device_id": null, "revoked_at": "2026-11-12T10:02:00Z"},
                ],
                "next_cursor": "c2",
            }),
        ),
        answer(200, json!({"items": [{"id": "ptk_3", "a_field_of_a_newer_hub": 1}]})),
    ]);
    assert_eq!(
        c.pairing_tickets(),
        Ok(vec![
            TicketUse {
                id: "ptk_1".into(),
                device_id: Some("dev_phone".into()),
                revoked: false,
            },
            TicketUse {
                id: "ptk_2".into(),
                device_id: None,
                revoked: true,
            },
            TicketUse {
                id: "ptk_3".into(),
                device_id: None,
                revoked: false,
            },
        ])
    );
    assert_eq!(
        sent(&c),
        [
            (Method::Get, "/v1/devices/pairing-tickets?limit=100".to_owned(), None),
            (
                Method::Get,
                "/v1/devices/pairing-tickets?limit=100&cursor=c2".to_owned(),
                None
            ),
        ]
    );
}

#[test]
fn a_ticket_s_device_that_is_not_text_is_not_an_answer() {
    let c = client([answer(200, json!({"items": [{"id": "ptk_1", "device_id": 42}]}))]);
    assert_eq!(c.pairing_tickets(), Err(HubError::BadAnswer));
}

#[test]
fn a_device_is_revoked_by_its_id() {
    let c = client([Ok(HubResponse::new(204, Vec::new()))]);
    assert_eq!(c.revoke_device("dev_01ARZ3NDEKTSV4RRFFQ69G5FAV"), Ok(()));
    assert_eq!(
        sent(&c),
        [(
            Method::Delete,
            "/v1/devices/dev_01ARZ3NDEKTSV4RRFFQ69G5FAV".to_owned(),
            None
        )]
    );
    let c = client([answer(403, json!({"code": "escalation_denied"}))]);
    assert_eq!(c.revoke_device("dev_1"), Err(HubError::Refused(403)));
}

// --- GET /v1/devices ---

#[test]
fn devices_are_read_page_by_page_without_the_revoked_ones() {
    let c = client([
        answer(
            200,
            json!({
                "items": [
                    {"id": "dev_1", "platform": "P2PC app on the hub PC", "scopes": ["admin"]},
                    {"id": "dev_2", "platform": "iPhone", "revoked_at": "2026-11-12T10:10:00Z"},
                ],
                "next_cursor": "c 1+/=",
            }),
        ),
        answer(
            200,
            json!({"items": [{"id": "dev_3", "revoked_at": null, "a_field_of_a_newer_hub": {"x": 1}}]}),
        ),
    ]);
    assert_eq!(
        c.devices(),
        Ok(vec![
            PairedDevice {
                id: "dev_1".into(),
                platform: "P2PC app on the hub PC".into()
            },
            PairedDevice {
                id: "dev_3".into(),
                platform: String::new()
            },
        ])
    );
    assert_eq!(
        sent(&c),
        [
            (Method::Get, "/v1/devices?limit=100".to_owned(), None),
            (
                Method::Get,
                "/v1/devices?limit=100&cursor=c+1%2B%2F%3D".to_owned(),
                None
            ),
        ]
    );
}

#[test]
fn a_list_that_never_ends_is_not_followed_for_ever() {
    let pages = (0..MAX_PAGES + 5).map(|i| {
        answer(
            200,
            json!({"items": [{"id": format!("dev_{i}")}], "next_cursor": "more"}),
        )
    });
    let c = client(pages);
    let devices = c.devices().expect("the pages that were read");
    assert_eq!(devices.len(), MAX_PAGES);
    assert_eq!(sent(&c).len(), MAX_PAGES);
}

#[test]
fn a_page_that_fails_fails_the_list() {
    let c = client([
        answer(200, json!({"items": [{"id": "dev_1"}], "next_cursor": "more"})),
        answer(500, json!({"code": "internal"})),
    ]);
    assert_eq!(c.devices(), Err(HubError::Refused(500)));
    let c = client([answer(200, json!({"no_items": true}))]);
    assert_eq!(c.devices(), Err(HubError::BadAnswer));
    let c = client([answer(200, json!({"items": [{"platform": "no id"}]}))]);
    assert_eq!(c.devices(), Err(HubError::BadAnswer));
}

#[test]
fn only_an_object_is_read_as_one() {
    // serde would read a struct from an array, field by field in order: a page and an item are objects.
    for body in [
        json!([[{"id": "dev_1"}], null]),
        json!({"items": [["dev_1"]]}),
        json!({"items": ["dev_1"]}),
        json!({"items": [{"id": 7}]}),
        json!({"items": [{"id": "dev_1", "platform": 7}]}),
        json!({"items": {"id": "dev_1"}}),
        json!("items"),
        json!(null),
    ] {
        let c = client([answer(200, body.clone())]);
        assert_eq!(c.devices(), Err(HubError::BadAnswer), "{body}");
        let c = client([answer(200, body.clone())]);
        assert_eq!(c.node_ids(LIST_BUDGET), Err(HubError::BadAnswer), "{body}");
    }
    let c = client([Ok(HubResponse::new(200, b" \r\n\t{\"items\": []} ".to_vec()))]);
    assert_eq!(c.devices(), Ok(Vec::new()), "white space around the object is JSON");
    // A platform that is `null` is no platform.
    let c = client([answer(200, json!({"items": [{"id": "dev_1", "platform": null}]}))]);
    assert_eq!(
        c.devices(),
        Ok(vec![PairedDevice {
            id: "dev_1".into(),
            platform: String::new()
        }])
    );
}

#[test]
fn a_list_has_a_time_budget_for_all_its_pages() {
    // Each page takes 18 s: the fourth starts after 54 s, with 6 s of the minute left, and no fifth is asked for.
    let pages = (0..10).map(|i| {
        answer(
            200,
            json!({"items": [{"id": format!("dev_{i}")}], "next_cursor": "more"}),
        )
    });
    let c = slow_client(pages, Duration::from_secs(18));
    assert_eq!(c.devices(), Err(HubError::Unreachable));
    assert_eq!(
        timeouts(&c),
        [
            CALL_TIMEOUT,
            CALL_TIMEOUT,
            CALL_TIMEOUT,
            LIST_BUDGET - Duration::from_secs(54)
        ],
        "a page never gets more time than the list has left"
    );
}

// --- Nodes (the uninstaller, §8.7 step 1) ---

#[test]
fn every_node_of_the_cloud_is_listed() {
    let c = client([
        answer(
            200,
            json!({"items": [{"id": "node_A", "approval": "approved"}, {"id": "node_B"}], "next_cursor": "n2"}),
        ),
        answer(200, json!({"items": [{"id": "node_C"}], "next_cursor": null})),
    ]);
    assert_eq!(
        HubNodes::node_ids(&c),
        Ok(vec!["node_A".to_owned(), "node_B".to_owned(), "node_C".to_owned()])
    );
    assert_eq!(
        sent(&c),
        [
            (Method::Get, "/v1/nodes?limit=100".to_owned(), None),
            (Method::Get, "/v1/nodes?limit=100&cursor=n2".to_owned(), None),
        ]
    );
}

#[test]
fn a_node_is_deleted_within_the_caller_s_budget() {
    let c = client([Ok(HubResponse::new(204, Vec::new()))]);
    assert_eq!(HubNodes::delete_node(&c, "node_A", Duration::from_secs(7)), Ok(()));
    assert_eq!(sent(&c), [(Method::Delete, "/v1/nodes/node_A".to_owned(), None)]);
    assert_eq!(
        c.transport.seen.lock().expect("lock")[0].timeout,
        Duration::from_secs(7)
    );
}

#[test]
fn the_uninstaller_s_list_stays_within_its_step_s_budget() {
    // §8.7 step 1: 30 s for everything. Each page takes 7 s; the fifth starts after 28 s, and no sixth is asked for.
    let pages = (0..10).map(|i| {
        answer(
            200,
            json!({"items": [{"id": format!("node_{i}")}], "next_cursor": "more"}),
        )
    });
    let c = slow_client(pages, Duration::from_secs(7));
    assert_eq!(HubNodes::node_ids(&c), Err("the hub did not answer".to_owned()));
    assert_eq!(
        timeouts(&c),
        [20, 20, 16, 9, 2].map(Duration::from_secs),
        "{:?}",
        crate::uninstall::HUB_DELETE_BUDGET
    );
}

#[test]
fn the_uninstaller_reads_why_the_hub_could_not_be_asked() {
    let c = client([Err(HubError::Unreachable)]);
    assert_eq!(HubNodes::node_ids(&c), Err("the hub did not answer".to_owned()));
    let c = client([answer(403, json!({}))]);
    assert_eq!(
        HubNodes::delete_node(&c, "node_A", Duration::from_secs(7)),
        Err("the hub refused (HTTP 403)".to_owned())
    );
}

// --- GET /v1/templates (§14.1) ---

#[test]
fn the_served_bundle_s_version_is_read() {
    let c = client([answer(
        200,
        json!({"bundle_version": 7, "templates": [{"id": "chat", "a_newer_field": [1, 2]}]}),
    )]);
    assert_eq!(c.served_bundle(), Ok(Some(7)));
    assert_eq!(sent(&c), [(Method::Get, "/v1/templates".to_owned(), None)]);

    let c = client([answer(
        200,
        json!({"bundle_version": null, "templates": [], "bundle_error": "no bundle"}),
    )]);
    assert_eq!(c.served_bundle(), Ok(None));
    let c = client([answer(200, json!({"templates": []}))]);
    assert_eq!(c.served_bundle(), Ok(None));
}

#[test]
fn a_bundle_version_that_is_not_a_number_is_not_guessed() {
    let c = client([answer(200, json!({"bundle_version": "7"}))]);
    assert_eq!(c.served_bundle(), Err(HubError::BadAnswer));
    let c = client([Err(HubError::Unreachable)]);
    assert_eq!(c.served_bundle(), Err(HubError::Unreachable));
}

// --- "Stop sharing this PC" (§8.4) ---

#[test]
fn the_jobs_on_this_node_are_cancelled() {
    let c = client([
        answer(200, json!({"items": [{"id": "job_A", "status": "assigned"}]})),
        answer(
            200,
            json!({"items": [{"id": "job_B"}, {"id": "job_C"}], "next_cursor": "j2"}),
        ),
        answer(200, json!({"items": [{"id": "job_D"}]})),
        answer(200, json!({"id": "job_A", "status": "cancelled"})),
        answer(200, json!({"id": "job_B", "status": "cancelled"})),
        // It ended in the meantime, or is another principal's by now.
        answer(404, json!({"code": "not_found"})),
        answer(409, json!({"code": "conflict"})),
    ]);
    assert_eq!(c.cancel_jobs_on("node_X"), Ok(2));
    assert_eq!(
        sent(&c),
        [
            (
                Method::Get,
                "/v1/jobs?limit=50&node_id=node_X&status=assigned".to_owned(),
                None
            ),
            (
                Method::Get,
                "/v1/jobs?limit=50&node_id=node_X&status=running".to_owned(),
                None
            ),
            (
                Method::Get,
                "/v1/jobs?limit=50&node_id=node_X&status=running&cursor=j2".to_owned(),
                None
            ),
            (Method::Post, "/v1/jobs/job_A/cancel".to_owned(), None),
            (Method::Post, "/v1/jobs/job_B/cancel".to_owned(), None),
            (Method::Post, "/v1/jobs/job_C/cancel".to_owned(), None),
            (Method::Post, "/v1/jobs/job_D/cancel".to_owned(), None),
        ]
    );
}

#[test]
fn a_hub_that_stops_answering_stops_the_cancelling() {
    let c = client([
        answer(200, json!({"items": [{"id": "job_A"}]})),
        answer(200, json!({"items": [{"id": "job_B"}]})),
        answer(200, json!({"id": "job_A"})),
        Err(HubError::Unreachable),
    ]);
    assert_eq!(c.cancel_jobs_on("node_X"), Err(HubError::Unreachable));
    let c = client([answer(403, json!({}))]);
    assert_eq!(c.cancel_jobs_on("node_X"), Err(HubError::Refused(403)));
}

#[test]
fn a_node_with_no_job_cancels_nothing() {
    let c = client([answer(200, json!({"items": []})), answer(200, json!({"items": []}))]);
    assert_eq!(c.cancel_jobs_on("node_X"), Ok(0));
    assert_eq!(sent(&c).len(), 2);
}

#[test]
fn closing_the_client_closes_its_transport() {
    let hub = client([]);
    hub.close();
    assert_eq!(*hub.transport.closed.lock().expect("lock"), 1);
    // The controls hold the client as the hub's side of "Stop sharing" and "Turn off my cloud".
    let side: &dyn crate::node::control::HubSide = &hub;
    side.close();
    assert_eq!(*hub.transport.closed.lock().expect("lock"), 2);
    assert!(sent(&hub).is_empty(), "closing sends nothing");
}

#[test]
fn the_hub_s_side_of_a_control_cancels_this_node_s_jobs_through_the_client() {
    // One list per state a job has on a node (assigned, running); neither has a job here.
    let hub = client([
        answer(200, json!({"items": [], "next_cursor": null})),
        answer(200, json!({"items": [], "next_cursor": null})),
    ]);
    let side: &dyn crate::node::control::HubSide = &hub;
    assert_eq!(side.cancel_jobs_on("node_01JBQ6Z5E8Y1V8Y6Y3C8V9N2W4"), Ok(0));
    assert_eq!(sent(&hub).len(), 2);
}

#[test]
fn a_client_without_a_connection_answers_not_available_for_every_call() {
    let hub = HubClient::new(crate::device::transport::NoTransport, FakePause::default());
    assert_eq!(hub.set_hub_name("My cloud"), Err(HubError::NotAvailable));
    assert_eq!(
        hub.mint_join_token(&JoinTokenRequest::OWN_NODE).map(|_| ()),
        Err(HubError::NotAvailable)
    );
    assert_eq!(
        hub.create_pairing_ticket(&PairingTicketRequest::PHONE).map(|_| ()),
        Err(HubError::NotAvailable)
    );
    assert_eq!(hub.revoke_pairing_ticket("pt_1"), Err(HubError::NotAvailable));
    assert_eq!(hub.pairing_tickets().map(|_| ()), Err(HubError::NotAvailable));
    assert_eq!(hub.revoke_device("dev_1"), Err(HubError::NotAvailable));
    assert_eq!(hub.devices().map(|_| ()), Err(HubError::NotAvailable));
    assert_eq!(hub.served_bundle(), Err(HubError::NotAvailable));
    assert_eq!(hub.cancel_jobs_on("node_1"), Err(HubError::NotAvailable));
    // The uninstaller's step 1 gets its words, not a list.
    assert!(HubNodes::node_ids(&hub).is_err());
    assert!(HubNodes::delete_node(&hub, "node_1", Duration::from_secs(1)).is_err());
}
