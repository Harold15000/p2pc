// SPDX-License-Identifier: AGPL-3.0-only

//! Job devices on the hub (H2 spec §11.6). Every test here serves SI-H2-23: a job gets a host device only when it
//! asked for it, its principal may ask for it and its node offers it.
//!
//! - the API refuses a name outside the closed list, a path, a name twice and five names (`422`), and creates nothing;
//! - only a key with `admin`, or one whose `allowed_devices` names the device, may ask (`403 job_device_not_allowed`
//!   otherwise, on create and on estimate); a paired device never may, an `admin` one included;
//! - a key grants only devices its creator may ask for (`403 escalation_denied`); any `admin` caller may revoke it;
//! - the scheduler places a device job only on a node that declared `job_devices` and offers the device, and says
//!   `device_not_offered` when only other nodes exist;
//! - `device_unavailable` is a rejected offer, never an attempt, and an `InventoryUpdate` that adds the device is a
//!   node change that re-arms the offer cap.
//!
//! The server runs as `serve` wires it, with fake agents over loopback iroh connections (relays disabled). Nothing
//! sleeps to synchronise: an agent's `sync` returns once the hub handled what it sent.

// Helpers are not `#[test]` functions, so `allow-unwrap-in-tests` does not cover them.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::http::{Method, StatusCode};
use common::fleet::{FakeAgent, Fleet};
use common::{DeviceLimits, TestApp, assert_problem};
use p2pc_proto::api::{DEVELOPER_DEVICE_PROFILE, PHONE_PROFILE, Scope};
use p2pc_proto::protocol::{AgentMsg, LeaseRejectReason, ServerMsg};
use p2pc_server::store::MIGRATOR;
use serde_json::{Value, json};
use sqlx::{Connection, SqliteConnection};
use time::Duration;

/// A tick in a test must not have failed any step.
trait Clean {
    fn clean(self) -> Self;
}

impl Clean for p2pc_server::scheduler::TickReport {
    fn clean(self) -> Self {
        assert_eq!(self.errors, 0, "a scheduling step failed: see the log");
        self
    }
}

/// The `reason` of H2 §11.6, word for word.
const REASON: &str = "no node offers device `kvm`: turn it on for a node with `p2pc-agent share set --devices kvm`";

fn job(devices: Value) -> Value {
    json!({"image": "docker.io/library/alpine:3", "command": ["true"],
        "resources": {"cpu": 1, "memory_mb": 256, "devices": devices}})
}

fn plain_job() -> Value {
    json!({"image": "docker.io/library/alpine:3", "command": ["true"], "resources": {"cpu": 1, "memory_mb": 256}})
}

/// The `revoked_at` of key `id`, as `GET /v1/keys` shows it to the `admin` key.
async fn revoked_at(app: &TestApp, id: &str) -> Value {
    let keys = app.get("/v1/keys", &app.admin).await.json();
    keys["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["id"] == id)
        .unwrap()["revoked_at"]
        .clone()
}

async fn post(app: &TestApp, path: &str, key: &str, body: Value) -> common::Resp {
    app.call(Method::POST, path, Some(key), Some(body)).await
}

async fn job_count(app: &TestApp) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM jobs")
        .fetch_one(&app.db)
        .await
        .unwrap()
}

/// SI-H2-23 (H2 §7.1 `resources.devices`): an unknown name, a path such as `/dev/sda`, a name twice and five names
/// get `422` from `POST /v1/jobs` and `POST /v1/estimate`, and create nothing. No string from the request is ever
/// treated as a path.
#[tokio::test]
async fn invalid_devices_get_422_and_create_nothing() {
    let app = TestApp::new().await;
    let cases = [
        (
            json!(["fuse"]),
            "unsupported_device",
            "resources.devices[0]",
            "unsupported_device",
        ),
        (
            json!(["/dev/sda"]),
            "unsupported_device",
            "resources.devices[0]",
            "unsupported_device",
        ),
        (
            json!(["/dev/kvm"]),
            "unsupported_device",
            "resources.devices[0]",
            "unsupported_device",
        ),
        (
            json!(["kvm", "kvm"]),
            "validation_failed",
            "resources.devices[1]",
            "duplicate",
        ),
        (
            json!(["kvm", "kvm", "kvm", "kvm", "kvm"]),
            "validation_failed",
            "resources.devices",
            "too_many",
        ),
    ];
    for (devices, code, field, field_code) in cases {
        for path in ["/v1/jobs", "/v1/estimate"] {
            let r = post(&app, path, &app.admin, job(devices.clone())).await;
            let v = assert_problem(&r, StatusCode::UNPROCESSABLE_ENTITY, code);
            assert_eq!(v["errors"][0]["field"], field, "{path} {devices}: {v}");
            assert_eq!(v["errors"][0]["code"], field_code, "{path} {devices}: {v}");
            // The refused name is input: the answer does not repeat it.
            assert!(!r.json().to_string().contains("/dev/sda"), "{path}: {v}");
        }
    }
    // Not a list of strings: not a JobSpec at all.
    for wrong in [json!("kvm"), json!([7]), json!({"kvm": true})] {
        let r = post(&app, "/v1/jobs", &app.admin, job(wrong)).await;
        assert_problem(&r, StatusCode::UNPROCESSABLE_ENTITY, "invalid_body");
    }
    assert_eq!(job_count(&app).await, 0, "nothing was created");
}

/// SI-H2-23 (H2 §11.6 "Who may ask"): a non-`admin` key without `kvm` in `allowed_devices` gets
/// `403 job_device_not_allowed` on create and on estimate; an `admin` key and a key that lists `kvm` pass.
#[tokio::test]
async fn only_an_admin_key_or_a_listing_key_may_ask() {
    let app = TestApp::new().await;
    let plain = app.key_with(&[Scope::JobsWrite, Scope::JobsRead]).await;
    let (listing, created) = app
        .create_key(json!({"scopes": ["jobs:write", "jobs:read"], "allowed_devices": ["kvm"]}))
        .await;
    assert_eq!(created["allowed_devices"], json!(["kvm"]));

    for path in ["/v1/jobs", "/v1/estimate"] {
        let r = post(&app, path, &plain, job(json!(["kvm"]))).await;
        let v = assert_problem(&r, StatusCode::FORBIDDEN, "job_device_not_allowed");
        assert!(v["detail"].as_str().unwrap().contains("`kvm`"), "{v}");
    }
    assert_eq!(job_count(&app).await, 0, "a refused request creates nothing");
    // The same key runs a job that asks for no device, as before.
    assert_eq!(
        post(&app, "/v1/jobs", &plain, plain_job()).await.status,
        StatusCode::CREATED
    );
    assert_eq!(
        post(&app, "/v1/jobs", &plain, job(json!([]))).await.status,
        StatusCode::CREATED
    );

    for key in [&app.admin, &listing] {
        let r = post(&app, "/v1/estimate", key, job(json!(["kvm"]))).await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
        let r = post(&app, "/v1/jobs", key, job(json!(["kvm"]))).await;
        assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
        // Returned as sent: the names are not secret.
        assert_eq!(r.json()["spec"]["resources"]["devices"], json!(["kvm"]));
    }
    // A job without devices has no such field in its view.
    let listed = app.get("/v1/jobs", &app.admin).await.json();
    let without: Vec<&Value> = listed["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|j| j["spec"]["resources"].get("devices").is_none())
        .collect();
    assert_eq!(without.len(), 2, "{listed}");
}

/// SI-H2-23 (H2 §11.6 "Who may ask"): a device principal never asks for a job device, whatever its scopes: the phone
/// profile, the developer profile and an `admin` device all get `403 job_device_not_allowed` on create and estimate.
#[tokio::test]
async fn a_device_principal_never_asks_an_admin_one_included() {
    let app = TestApp::new().await;
    let profiles: [&[Scope]; 3] = [&PHONE_PROFILE, &DEVELOPER_DEVICE_PROFILE, &[Scope::Admin]];
    for scopes in profiles {
        let device = app.add_device(scopes, DeviceLimits::default()).await;
        let has = |scope: Scope| scopes.contains(&Scope::Admin) || scopes.contains(&scope);
        for (path, scope) in [("/v1/jobs", Scope::JobsWrite), ("/v1/estimate", Scope::JobsRead)] {
            let r = app
                .device_call(device, Method::POST, path, Some(job(json!(["kvm"]))))
                .await;
            // A device that may submit jobs at all is refused for the device; the phone profile has no job scope
            // and is refused before that. Either way `403`, and never a job.
            let code = if has(scope) {
                "job_device_not_allowed"
            } else {
                "forbidden"
            };
            assert_problem(&r, StatusCode::FORBIDDEN, code);
        }
        // Its whoami shows no device, and its other jobs are untouched.
        let who = app.device_call(device, Method::GET, "/v1/whoami", None).await.json();
        assert!(who.get("allowed_devices").is_none(), "{who}");
        if scopes.contains(&Scope::Admin) || scopes.contains(&Scope::JobsWrite) {
            let r = app
                .device_call(device, Method::POST, "/v1/jobs", Some(plain_job()))
                .await;
            assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
        }
    }
    let with_devices: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM jobs WHERE json_extract(spec, '$.resources.devices') IS NOT NULL")
            .fetch_one(&app.db)
            .await
            .unwrap();
    assert_eq!(with_devices, 0, "no device job was created");
}

/// SI-H2-23 (H1 §5 `allowed_devices`): a key's list is shown by `GET /v1/keys` and `GET /v1/whoami`; an unknown name
/// is `422 unsupported_device`, and a list on an `admin` key is `422`: `admin` already implies every device.
#[tokio::test]
async fn a_keys_allowed_devices_are_stored_shown_and_validated() {
    let app = TestApp::new().await;
    let (listing, created) = app
        .create_key(json!({"scopes": ["jobs:write"], "allowed_devices": ["kvm"]}))
        .await;
    let who = app.get("/v1/whoami", &listing).await.json();
    assert_eq!(who["allowed_devices"], json!(["kvm"]));
    // The admin key lists none: `admin` implies every device.
    let who = app.get("/v1/whoami", &app.admin).await.json();
    assert!(who.get("allowed_devices").is_none(), "{who}");
    let keys = app.get("/v1/keys", &app.admin).await.json();
    let listed = keys["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["id"] == created["id"])
        .unwrap();
    assert_eq!(listed["allowed_devices"], json!(["kvm"]));

    let bad = [
        (
            json!({"scopes": ["jobs:write"], "allowed_devices": ["fuse"]}),
            "unsupported_device",
            "allowed_devices[0]",
        ),
        (
            json!({"scopes": ["jobs:write"], "allowed_devices": ["/dev/sda"]}),
            "unsupported_device",
            "allowed_devices[0]",
        ),
        (
            json!({"scopes": ["jobs:write"], "allowed_devices": ["kvm", "kvm"]}),
            "validation_failed",
            "allowed_devices[1]",
        ),
        (
            json!({"scopes": ["admin"], "allowed_devices": ["kvm"]}),
            "validation_failed",
            "allowed_devices",
        ),
        (
            json!({"scopes": ["admin", "jobs:write"], "allowed_devices": ["kvm"]}),
            "validation_failed",
            "allowed_devices",
        ),
    ];
    let before = keys["items"].as_array().unwrap().len();
    for (body, code, field) in bad {
        let r = post(&app, "/v1/keys", &app.admin, body.clone()).await;
        let v = assert_problem(&r, StatusCode::UNPROCESSABLE_ENTITY, code);
        assert_eq!(v["errors"][0]["field"], field, "{body}: {v}");
    }
    let after = app.get("/v1/keys", &app.admin).await.json()["items"]
        .as_array()
        .unwrap()
        .len();
    assert_eq!(after, before, "a refused request creates no key");
    // A pairing ticket carries no `allowed_devices` (H2 §5.2): the field is not part of its body.
    let r = post(
        &app,
        "/v1/devices/pairing-tickets",
        &app.admin,
        json!({"allowed_devices": ["kvm"]}),
    )
    .await;
    assert_problem(&r, StatusCode::UNPROCESSABLE_ENTITY, "invalid_body");
}

/// SI-H2-23 (H1 §5 "No escalation", "Revoking"): creating a key whose `allowed_devices` name a device the caller may
/// not ask for gets `403 escalation_denied`. An `admin` key may ask for every device, so it may create one; an
/// `admin` device never asks, so it cannot. Revoking only removes power, so any `admin` caller passes the devices
/// part of the check when revoking (FL-04); the other parts still apply.
#[tokio::test]
async fn a_key_is_granted_only_by_a_caller_that_may_ask_and_revoked_by_any_admin() {
    let app = TestApp::new().await;
    let admin_device = app.add_device(&[Scope::Admin], DeviceLimits::default()).await;
    let grant = json!({"scopes": ["jobs:write"], "allowed_devices": ["kvm"]});

    let r = app
        .device_call(admin_device, Method::POST, "/v1/keys", Some(grant.clone()))
        .await;
    let v = assert_problem(&r, StatusCode::FORBIDDEN, "escalation_denied");
    assert_eq!(v["errors"].as_array().unwrap().len(), 1, "{v}");
    assert_eq!(v["errors"][0]["field"], "allowed_devices", "{v}");
    // The same device creates the same key without the list.
    let r = app
        .device_call(
            admin_device,
            Method::POST,
            "/v1/keys",
            Some(json!({"scopes": ["jobs:write"]})),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let plain_id = r.json()["id"].as_str().unwrap().to_string();

    // An `admin` key grants it, twice.
    let (_, created) = app.create_key(grant.clone()).await;
    let listing_id = created["id"].as_str().unwrap().to_string();
    let (_, created) = app.create_key(grant).await;
    let second_id = created["id"].as_str().unwrap().to_string();

    // A non-`admin` caller may not revoke at all: `403 forbidden`, before any escalation check.
    let (weak, _) = app.create_key(json!({"scopes": ["jobs:write"]})).await;
    let r = app
        .call(Method::DELETE, &format!("/v1/keys/{listing_id}"), Some(&weak), None)
        .await;
    assert_problem(&r, StatusCode::FORBIDDEN, "forbidden");
    assert!(revoked_at(&app, &listing_id).await.is_null());

    // An `admin` device with a cap passes the devices part, but not the cap: the target has none.
    let capped_device = app
        .add_device(
            &[Scope::Admin],
            DeviceLimits {
                daily_unit_cap: Some(p2pc_proto::units::Units::from_units(5)),
                ..DeviceLimits::default()
            },
        )
        .await;
    let r = app
        .device_call(capped_device, Method::DELETE, &format!("/v1/keys/{listing_id}"), None)
        .await;
    let v = assert_problem(&r, StatusCode::FORBIDDEN, "escalation_denied");
    let fields: Vec<&Value> = v["errors"].as_array().unwrap().iter().map(|e| &e["field"]).collect();
    assert_eq!(fields, [&json!("daily_unit_cap")], "{v}");
    assert!(revoked_at(&app, &listing_id).await.is_null());

    // The unrestricted `admin` device revokes the listing key: revoking only removes power.
    let r = app
        .device_call(admin_device, Method::DELETE, &format!("/v1/keys/{listing_id}"), None)
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
    assert!(!revoked_at(&app, &listing_id).await.is_null());
    // It revokes the key without a list too, and the `admin` key revokes the other listing one.
    let r = app
        .device_call(admin_device, Method::DELETE, &format!("/v1/keys/{plain_id}"), None)
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
    let r = app
        .call(Method::DELETE, &format!("/v1/keys/{second_id}"), Some(&app.admin), None)
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
}

/// SI-H2-23 (H2 §11.6 "JobSpec"): the names are part of the hashed request, so an idempotency key with other devices
/// is `409 idempotency_conflict`; and a spec without devices is the same request it was before the field existed.
#[tokio::test]
async fn the_names_are_part_of_the_idempotent_request() {
    let app = TestApp::new().await;
    let (key, _) = app
        .create_key(json!({"scopes": ["jobs:write", "jobs:read"], "allowed_devices": ["kvm"]}))
        .await;
    let with = |devices: Value| {
        let mut body = job(devices);
        body["idempotency_key"] = json!("run-1");
        body
    };
    let first = post(&app, "/v1/jobs", &key, with(json!(["kvm"]))).await;
    assert_eq!(first.status, StatusCode::CREATED, "{:?}", first.body);
    // The same request again: the same job.
    let again = post(&app, "/v1/jobs", &key, with(json!(["kvm"]))).await;
    assert_eq!(again.status, StatusCode::OK, "{:?}", again.body);
    assert_eq!(again.json()["id"], first.json()["id"]);
    // H2 §11.6 "JobSpec": the names are hashed with the rest, so the same key with other devices is a `409`.
    let other = post(&app, "/v1/jobs", &key, with(json!([]))).await;
    assert_problem(&other, StatusCode::CONFLICT, "idempotency_conflict");
    let mut none = plain_job();
    none["idempotency_key"] = json!("run-1");
    assert_problem(
        &post(&app, "/v1/jobs", &key, none).await,
        StatusCode::CONFLICT,
        "idempotency_conflict",
    );
    assert_eq!(job_count(&app).await, 1);

    // A spec without devices hashes as it did before the field existed: `devices: []` and no field are one request.
    let mut explicit = job(json!([]));
    explicit["idempotency_key"] = json!("run-2");
    let mut absent = plain_job();
    absent["idempotency_key"] = json!("run-2");
    let a = post(&app, "/v1/jobs", &key, explicit).await;
    assert_eq!(a.status, StatusCode::CREATED, "{:?}", a.body);
    let b = post(&app, "/v1/jobs", &key, absent).await;
    assert_eq!(b.status, StatusCode::OK, "{:?}", b.body);
    assert_eq!(a.json()["id"], b.json()["id"]);
    let stored: String = sqlx::query_scalar("SELECT spec FROM jobs WHERE job_id = ?")
        .bind(a.json()["id"].as_str().unwrap())
        .fetch_one(&app.db)
        .await
        .unwrap();
    assert!(
        !stored.contains("devices"),
        "left out of the stored spec while empty: {stored}"
    );
}

/// The migration under test.
const ALLOWED_DEVICES: i64 = 20_261_217_120_000;

/// SI-H2-23 (H2 §11.6 "Who may ask": "stored with the key, an additive migration"): on a database at the schema
/// before it, the migration keeps every key and gives each one an empty list, and refuses anything but a JSON array.
#[tokio::test]
async fn the_migration_adds_an_empty_list_to_every_key() {
    assert!(
        MIGRATOR.iter().any(|m| m.version == ALLOWED_DEVICES),
        "the migration is embedded"
    );
    assert_eq!(
        MIGRATOR.iter().map(|m| m.version).max(),
        Some(ALLOWED_DEVICES),
        "it is the last migration: forward-only"
    );
    let dir = tempfile::tempdir().unwrap();
    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(dir.path().join("t.db"))
        .create_if_missing(true)
        .foreign_keys(true);
    let mut conn = SqliteConnection::connect_with(&options).await.unwrap();
    for m in MIGRATOR.iter().filter(|m| m.version < ALLOWED_DEVICES) {
        sqlx::raw_sql(m.sql.clone()).execute(&mut conn).await.unwrap();
    }
    // A key of the schema before: an admin key and a restricted one.
    sqlx::raw_sql(
        "INSERT INTO accounts (account_id, is_owner, created_at) VALUES ('acc_01ARZ3NDEKTSV4RRFFQ69G5FAV', 1, 0);
         INSERT INTO projects (project_id, account_id, name, created_at)
             VALUES ('prj_01ARZ3NDEKTSV4RRFFQ69G5FAV', 'acc_01ARZ3NDEKTSV4RRFFQ69G5FAV', 'default', 0);",
    )
    .execute(&mut conn)
    .await
    .unwrap();
    let digest = p2pc_proto::auth::ApiKey::generate().hash().to_stored();
    for (key_id, scopes) in [("abcdefgh2345", r#"["admin"]"#), ("abcdefgh2346", r#"["jobs:write"]"#)] {
        sqlx::query(
            "INSERT INTO api_keys (key_id, account_id, project_id, secret_digest, scopes, created_at) \
             VALUES (?, 'acc_01ARZ3NDEKTSV4RRFFQ69G5FAV', 'prj_01ARZ3NDEKTSV4RRFFQ69G5FAV', ?, ?, 0)",
        )
        .bind(key_id)
        .bind(&digest)
        .bind(scopes)
        .execute(&mut conn)
        .await
        .unwrap();
    }
    let before: String =
        sqlx::query_scalar("SELECT json_group_array(json_array(key_id, scopes, created_at)) FROM api_keys")
            .fetch_one(&mut conn)
            .await
            .unwrap();

    for m in MIGRATOR.iter().filter(|m| m.version == ALLOWED_DEVICES) {
        sqlx::raw_sql(m.sql.clone()).execute(&mut conn).await.unwrap();
    }
    let after: String =
        sqlx::query_scalar("SELECT json_group_array(json_array(key_id, scopes, created_at)) FROM api_keys")
            .fetch_one(&mut conn)
            .await
            .unwrap();
    assert_eq!(after, before, "every earlier key is kept");
    let lists: Vec<String> = sqlx::query_scalar("SELECT allowed_devices FROM api_keys ORDER BY key_id")
        .fetch_all(&mut conn)
        .await
        .unwrap();
    assert_eq!(
        lists,
        ["[]", "[]"],
        "no existing key may ask for a device it did not have"
    );
    let fk: Vec<(String,)> = sqlx::query_as("SELECT \"table\" FROM pragma_foreign_key_check")
        .fetch_all(&mut conn)
        .await
        .unwrap();
    assert!(fk.is_empty(), "{fk:?}");
    // The store reads them back as keys with no device.
    let account = "acc_01ARZ3NDEKTSV4RRFFQ69G5FAV".parse().unwrap();
    for key_id in ["abcdefgh2345", "abcdefgh2346"] {
        let row = p2pc_server::store::keys::get(&mut conn, account, key_id.parse().unwrap())
            .await
            .unwrap()
            .unwrap();
        assert!(row.allowed_devices.is_empty());
        assert!(row.info().allowed_devices.is_empty());
    }
    // Only a JSON array is storable.
    for bad in [Some("kvm"), Some("{}"), Some("\"kvm\""), None] {
        let r = sqlx::query("UPDATE api_keys SET allowed_devices = ? WHERE key_id = 'abcdefgh2346'")
            .bind(bad)
            .execute(&mut conn)
            .await;
        assert!(r.is_err(), "{bad:?}");
    }
    let ok = sqlx::query("UPDATE api_keys SET allowed_devices = '[\"kvm\"]' WHERE key_id = 'abcdefgh2346'")
        .execute(&mut conn)
        .await
        .unwrap();
    assert_eq!(ok.rows_affected(), 1);
}

/// A node whose agent declared `job_devices`, offering `devices`.
async fn device_node(fleet: &Fleet, hostname: &str, devices: &[&str]) -> FakeAgent {
    let agent = fleet.agent().await;
    let mut agent = fleet.restart_with(agent, &["job_devices"]).await;
    update(&mut agent, hostname, devices).await;
    agent
}

async fn update(agent: &mut FakeAgent, hostname: &str, devices: &[&str]) {
    let mut inventory = common::inventory(hostname);
    inventory.devices = devices.iter().map(ToString::to_string).collect();
    agent.send(&AgentMsg::InventoryUpdate { inventory }).await;
    let other = agent.sync().await;
    assert!(!other.iter().any(|m| matches!(m, ServerMsg::Lease { .. })), "{other:?}");
}

async fn get_job(fleet: &Fleet, id: &str) -> Value {
    fleet.app.get(&format!("/v1/jobs/{id}"), &fleet.app.admin).await.json()
}

/// `POST /v1/estimate` on a router whose node directory is the scheduler, as `serve` wires it (the fleet's own
/// router keeps the empty directory).
async fn estimate(fleet: &Fleet, body: Value) -> Value {
    let mut state = fleet.app.state.clone();
    state.nodes = std::sync::Arc::new(fleet.scheduler.clone());
    let req = axum::http::Request::builder()
        .method(Method::POST)
        .uri("/v1/estimate")
        .header(axum::http::header::AUTHORIZATION, format!("Bearer {}", fleet.app.admin))
        .header(axum::http::header::CONTENT_TYPE, "application/json")
        .body(axum::body::Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    let r = fleet.app.send_on(p2pc_server::app::router(state), req).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    r.json()
}

/// The offers of `job_id` that wait for an answer.
async fn open_offers(fleet: &Fleet, job_id: &str) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM leases WHERE job_id = ? AND state = 'offered'")
        .bind(job_id)
        .fetch_one(&fleet.app.db)
        .await
        .unwrap()
}

/// The next message that is a lease: its IDs and the job it carries.
async fn next_lease_job(agent: &mut FakeAgent) -> (p2pc_proto::ids::LeaseId, u64, Value) {
    loop {
        match agent.recv().await {
            Some(ServerMsg::Lease {
                lease_id, epoch, job, ..
            }) => {
                return (lease_id, epoch, Value::Object(job.as_object().clone()));
            }
            Some(ServerMsg::Drain {} | ServerMsg::Resume {}) => {}
            other => panic!("expected a Lease, got {other:?}"),
        }
    }
}

async fn no_lease(agent: &mut FakeAgent) {
    let sent = agent.sync().await;
    assert!(!sent.iter().any(|m| matches!(m, ServerMsg::Lease { .. })), "{sent:?}");
}

/// SI-H2-23 (H2 §11.6 "Scheduler", §7.2): a device job is never placed on a node without the `job_devices`
/// capability or without the device. While only such nodes exist it stays `queued` with `reason_code`
/// `device_not_offered` and the §11.6 `reason`, and `POST /v1/estimate` answers `feasible: false` with the same
/// `reason`. Once a node offers the device, the job goes there, and the lease carries the names.
#[tokio::test]
async fn a_device_job_waits_for_a_node_that_offers_the_device() {
    let fleet = Fleet::start().await;
    // An older agent: it never declared `job_devices`.
    let mut old = fleet.agent().await;
    let id = fleet.submit(job(json!(["kvm"]))).await;
    assert_eq!(fleet.scheduler.tick().await.clean().offered, 0);
    no_lease(&mut old).await;
    let v = get_job(&fleet, &id).await;
    assert_eq!(
        (v["status"].as_str(), v["reason_code"].as_str()),
        (Some("queued"), Some("missing_capability"))
    );
    let e = estimate(&fleet, job(json!(["kvm"]))).await;
    assert_eq!(
        (e["feasible"].as_bool(), e["matching_nodes"].as_u64()),
        (Some(false), Some(0))
    );

    // A node that declared the capability, whose owner has not turned `kvm` on.
    let mut capable = device_node(&fleet, "capable", &[]).await;
    // `missing_capability` comes first while the older agent is there (H2 §7.2); delete it to see the device reason.
    let old_id = old.node_id.unwrap();
    let r = fleet
        .app
        .call(
            Method::DELETE,
            &format!("/v1/nodes/{old_id}"),
            Some(&fleet.app.admin),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
    assert_eq!(fleet.scheduler.tick().await.clean().offered, 0);
    no_lease(&mut capable).await;
    let v = get_job(&fleet, &id).await;
    assert_eq!(v["status"], "queued");
    assert_eq!(v["reason_code"], "device_not_offered", "{v}");
    assert_eq!(v["reason"], REASON, "{v}");
    assert_eq!(v["attempt"], 1);
    let e = estimate(&fleet, job(json!(["kvm"]))).await;
    assert_eq!(e["feasible"], false, "{e}");
    assert_eq!(e["would_queue"], true, "{e}");
    assert_eq!(e["reason"], REASON, "{e}");
    // A job that asks for no device is feasible on that very node, and runs there.
    let e = estimate(&fleet, plain_job()).await;
    assert_eq!(
        (e["feasible"].as_bool(), e["matching_nodes"].as_u64()),
        (Some(true), Some(1))
    );

    // The owner turns `kvm` on: the agent's `InventoryUpdate` makes the node eligible.
    update(&mut capable, "capable", &["kvm"]).await;
    let nodes = fleet.app.get("/v1/nodes", &fleet.app.admin).await.json();
    assert_eq!(nodes["items"][0]["inventory"]["devices"], json!(["kvm"]), "{nodes}");
    let e = estimate(&fleet, job(json!(["kvm"]))).await;
    assert_eq!(
        (e["feasible"].as_bool(), e["matching_nodes"].as_u64()),
        (Some(true), Some(1))
    );
    assert_eq!(fleet.scheduler.tick().await.clean().offered, 1);
    let (lease_id, epoch, leased) = next_lease_job(&mut capable).await;
    assert_eq!(
        leased["resources"]["devices"],
        json!(["kvm"]),
        "the lease names the device"
    );
    capable.send(&AgentMsg::LeaseAccepted { lease_id, epoch }).await;
    capable.sync().await;
    let v = get_job(&fleet, &id).await;
    assert_eq!(v["status"], "assigned");
    assert!(v.get("reason_code").is_none(), "{v}");
}

/// SI-H2-23 (H2 §11.6 "Protocol"): the hub reads `Inventory.devices` only from an agent that declared
/// `job_devices`. A list from an agent that did not is neither believed by the scheduler nor shown by the API.
#[tokio::test]
async fn a_list_from_an_agent_without_the_capability_is_ignored() {
    let fleet = Fleet::start().await;
    let mut agent = fleet.agent().await;
    update(&mut agent, "undeclared", &["kvm"]).await;
    let id = fleet.submit(job(json!(["kvm"]))).await;
    assert_eq!(fleet.scheduler.tick().await.clean().offered, 0);
    no_lease(&mut agent).await;
    assert_eq!(get_job(&fleet, &id).await["reason_code"], "missing_capability");
    let nodes = fleet.app.get("/v1/nodes", &fleet.app.admin).await.json();
    assert!(nodes["items"][0]["inventory"].get("devices").is_none(), "{nodes}");
    // An inventory with too many names, or with a path as a name, is a protocol violation: nothing of it is stored.
    let mut inventory = common::inventory("undeclared");
    inventory.devices = vec!["/dev/kvm".to_string()];
    agent.send(&AgentMsg::InventoryUpdate { inventory }).await;
    assert!(
        tokio::time::timeout(common::fleet::WAIT, agent.conn.closed())
            .await
            .is_ok(),
        "the hub closes on an inventory it refuses"
    );
}

/// SI-H2-23 (H2 §11.6 "Scheduler"): devices are shared. Two device jobs run on the one node that offers `kvm` at the
/// same time, and neither holds anything but its CPU, memory and disk.
#[tokio::test]
async fn two_device_jobs_share_the_device_on_one_node() {
    let fleet = Fleet::start().await;
    let mut node = device_node(&fleet, "kvm-node", &["kvm"]).await;
    let first = fleet.submit(job(json!(["kvm"]))).await;
    let second = fleet.submit(job(json!(["kvm"]))).await;
    assert_eq!(fleet.scheduler.tick().await.clean().offered, 2);
    for _ in 0..2 {
        let (lease_id, epoch, leased) = next_lease_job(&mut node).await;
        assert_eq!(leased["resources"]["devices"], json!(["kvm"]));
        node.send(&AgentMsg::LeaseAccepted { lease_id, epoch }).await;
    }
    node.sync().await;
    for id in [&first, &second] {
        assert_eq!(get_job(&fleet, id).await["status"], "assigned");
    }
    let reserved: Vec<String> = sqlx::query_scalar("SELECT reserved FROM leases ORDER BY id")
        .fetch_all(&fleet.app.db)
        .await
        .unwrap();
    assert_eq!(reserved.len(), 2);
    for r in reserved {
        let v: Value = serde_json::from_str(&r).unwrap();
        let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            ["cpu", "disk_mb", "gpu_uuid", "memory_mb"],
            "no device is reserved: {v}"
        );
    }
}

async fn offer_count(fleet: &Fleet, job_id: &str) -> i64 {
    sqlx::query_scalar("SELECT offer_count FROM jobs WHERE job_id = ?")
        .bind(job_id)
        .fetch_one(&fleet.app.db)
        .await
        .unwrap()
}

async fn reject(agent: &mut FakeAgent) {
    let (lease_id, epoch, _) = next_lease_job(agent).await;
    agent
        .send(&AgentMsg::LeaseRejected {
            lease_id,
            epoch,
            reason: LeaseRejectReason::DeviceUnavailable,
        })
        .await;
    agent.sync().await;
}

/// SI-H2-23 (H2 §11.6 "Lease acceptance"): `device_unavailable` is a rejected offer, never an attempt. The job goes
/// back to the queue on attempt 1, and is offered again after the pair's cooldown.
#[tokio::test]
async fn device_unavailable_is_a_rejected_offer_never_an_attempt() {
    let fleet = Fleet::start().await;
    let mut node = device_node(&fleet, "kvm-node", &["kvm"]).await;
    let id = fleet.submit(job(json!(["kvm"]))).await;
    assert_eq!(fleet.scheduler.tick().await.clean().offered, 1);
    reject(&mut node).await;
    let v = get_job(&fleet, &id).await;
    assert_eq!(
        (v["status"].as_str(), v["attempt"].as_u64()),
        (Some("queued"), Some(1)),
        "{v}"
    );
    assert_eq!(offer_count(&fleet, &id).await, 1);
    let attempts: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM job_attempts WHERE job_id = ?")
        .bind(&id)
        .fetch_one(&fleet.app.db)
        .await
        .unwrap();
    assert_eq!(attempts, 0, "no attempt was recorded for a refused offer");
    // Past the cooldown of the (job, node) pair, it is offered again, still as attempt 1.
    fleet.app.clock.advance(Duration::seconds(61));
    assert_eq!(fleet.scheduler.tick().await.clean().offered, 1);
    let (lease_id, epoch, _) = next_lease_job(&mut node).await;
    assert_eq!(
        epoch, 2,
        "a new offer has a new epoch (the fencing token), on the same attempt"
    );
    node.send(&AgentMsg::LeaseAccepted { lease_id, epoch }).await;
    node.sync().await;
    let v = get_job(&fleet, &id).await;
    assert_eq!(
        (v["status"].as_str(), v["attempt"].as_u64()),
        (Some("assigned"), Some(1)),
        "{v}"
    );
}

/// SI-H2-23 (H2 §11.6 "Protocol", H1 §8 "Offer cap"): a change of `Inventory.devices` is a node change. A device job
/// held in the queue after 10 refused offers is offered again when another node's `InventoryUpdate` adds `kvm`; an
/// update that changes nothing re-arms nothing.
#[tokio::test]
async fn an_inventory_update_that_adds_kvm_re_arms_a_capped_job() {
    let fleet = Fleet::start().await;
    let mut refusing = device_node(&fleet, "refusing", &["kvm"]).await;
    let mut other = device_node(&fleet, "other", &[]).await;
    let id = fleet.submit(job(json!(["kvm"]))).await;
    let cap = p2pc_server::scheduler::OFFER_CAP;
    for i in 0..cap {
        assert_eq!(fleet.scheduler.tick().await.clean().offered, 1, "offer {i}");
        reject(&mut refusing).await;
        fleet.app.clock.advance(Duration::seconds(61));
    }
    assert_eq!(fleet.scheduler.tick().await.clean().offered, 0, "capped");
    let v = get_job(&fleet, &id).await;
    assert_eq!(
        (v["status"].as_str(), v["attempt"].as_u64()),
        (Some("queued"), Some(1)),
        "{v}"
    );
    assert_eq!(v["reason_code"], "not_accepted", "{v}");
    assert!(v["reason"].as_str().unwrap().contains("device_unavailable"), "{v}");
    assert_eq!(offer_count(&fleet, &id).await, i64::from(cap));

    // The same inventory again: nothing changed, nothing re-arms.
    update(&mut other, "other", &[]).await;
    assert_eq!(offer_count(&fleet, &id).await, i64::from(cap));
    assert_eq!(fleet.scheduler.tick().await.clean().offered, 0);

    // The other node's owner turns `kvm` on.
    update(&mut other, "other", &["kvm"]).await;
    assert_eq!(offer_count(&fleet, &id).await, 0, "the offer cap is re-armed");
    assert_eq!(open_offers(&fleet, &id).await, 0);
    assert_eq!(fleet.scheduler.tick().await.clean().offered, 1);
    assert_eq!(open_offers(&fleet, &id).await, 1, "the job is offered again");
    assert_eq!(get_job(&fleet, &id).await["attempt"], 1, "still its first attempt");
}
