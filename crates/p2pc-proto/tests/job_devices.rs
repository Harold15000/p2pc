// SPDX-License-Identifier: Apache-2.0

//! Job devices (H2 spec §11.6): the shared types and rules. Every test here serves SI-H2-23.
//!
//! A job gets a host device only when it asked for it by a name from a closed list, its principal may ask for it and
//! its node offers it. This file pins the parts every component shares: the JobSpec field and its validation, the
//! closed list, the wire lists (capability, lease rejection, reason code), the inventory bounds and who may ask.

// The helpers that build a value are not `#[test]` functions, so `allow-unwrap-in-tests` does not cover them.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use p2pc_proto::api::{
    ApiKeyInfo, CreateApiKey, CreatePairingTicket, DeviceInfo, Inventory, JobDevice, JobSpec, JobSpecView, Problem,
    Scope, WhoAmI, reason_code,
};
use p2pc_proto::protocol::{LeaseRejectReason, capability, validate_inventory};
use p2pc_proto::validate::{
    ErrorCode, Limits, MAX_JOB_DEVICES, PrincipalLimits, check_limits_no_escalation, check_no_escalation,
};
use serde_json::{Value, json};
use time::macros::datetime;

const NOW: time::OffsetDateTime = datetime!(2026-12-17 10:00:00 UTC);

/// The bytes a spec without devices had before `resources.devices` existed.
const H1_BYTES: &str = concat!(
    r#"{"image":"docker.io/library/python:3.12-slim","command":["true"],"env":{},"files":[],"#,
    r#""resources":{"cpu":1.0,"memory_mb":512,"gpu":0,"disk_mb":2048},"timeout_s":3600,"egress":{"allow":[]},"#,
    r#""outputs":{"max_mb":1024},"placement":{"pools":["mine"],"node_id":null,"labels":{}},"#,
    r#""retry":{"max_attempts":2}}"#
);

fn spec_json(devices: Option<Value>) -> Value {
    let mut v = json!({
        "image": "docker.io/library/python:3.12-slim",
        "command": ["true"],
        "resources": {"cpu": 1.0, "memory_mb": 512},
    });
    if let Some(devices) = devices {
        v["resources"]["devices"] = devices;
    }
    v
}

fn spec(devices: Option<Value>) -> JobSpec {
    serde_json::from_value(spec_json(devices)).expect("the spec parses")
}

/// SI-H2-23 (H2 §11.6 "JobSpec"): a spec without devices keeps its stored bytes, so its idempotency hash does not
/// change, whether `devices` is absent or an empty list.
#[test]
fn a_spec_without_devices_serializes_to_its_h1_bytes() {
    assert_eq!(serde_json::to_string(&spec(None)).unwrap(), H1_BYTES);
}

/// SI-H2-23: an explicit empty list is the same spec, and the names a job asks for are part of its bytes (so one
/// `idempotency_key` with other devices is another request).
#[test]
fn an_empty_list_is_left_out_and_names_are_part_of_the_bytes() {
    assert_eq!(serde_json::to_string(&spec(Some(json!([])))).unwrap(), H1_BYTES);
    let with_kvm = serde_json::to_string(&spec(Some(json!(["kvm"])))).unwrap();
    assert_ne!(with_kvm, H1_BYTES);
    assert!(with_kvm.contains(r#""disk_mb":2048,"devices":["kvm"]}"#), "{with_kvm}");
    // The response view returns them as sent, and leaves an empty list out too.
    let view = JobSpecView::from_stored(&spec(Some(json!(["kvm"])))).unwrap();
    assert_eq!(
        serde_json::to_value(&view).unwrap()["resources"]["devices"],
        json!(["kvm"])
    );
    let plain = serde_json::to_value(JobSpecView::from_stored(&spec(None)).unwrap()).unwrap();
    assert!(plain["resources"].get("devices").is_none(), "{plain}");
}

/// SI-H2-23 (H2 §7.1 `resources.devices`): 0-4 names from the closed list. An unknown name, a path, a name twice and
/// five names are refused, each with its code.
#[test]
fn resources_devices_validation_vectors() {
    let limits = Limits::default();
    for ok in [json!([]), json!(["kvm"])] {
        assert_eq!(spec(Some(ok.clone())).validate(&limits), Ok(()), "{ok}");
    }
    let bad: [(Value, &str, ErrorCode); 5] = [
        (json!(["kvm", "kvm"]), "resources.devices[1]", ErrorCode::Duplicate),
        (json!(["fuse"]), "resources.devices[0]", ErrorCode::UnsupportedDevice),
        (
            json!(["/dev/sda"]),
            "resources.devices[0]",
            ErrorCode::UnsupportedDevice,
        ),
        (json!(["KVM"]), "resources.devices[0]", ErrorCode::UnsupportedDevice),
        (
            json!(["kvm", "kvm", "kvm", "kvm", "kvm"]),
            "resources.devices",
            ErrorCode::TooMany,
        ),
    ];
    for (devices, field, code) in bad {
        let errs = spec(Some(devices.clone())).validate(&limits).unwrap_err();
        assert!(errs.contains(field, code), "{devices}: {errs}");
        assert_eq!(errs.len(), 1, "{devices}: {errs}");
        // The agent's re-check of a lease refuses the same specs (`invalid_job`).
        assert!(spec(Some(devices)).validate(&Limits::agent()).is_err());
    }
    assert_eq!(MAX_JOB_DEVICES, 4);
    // A message never repeats the name it refuses: it is input.
    let errs = spec(Some(json!(["/dev/sda"]))).validate(&limits).unwrap_err();
    assert!(!errs.to_string().contains("/dev/sda"), "{errs}");
    // Anything but a list of strings is not a JobSpec at all.
    for wrong in [json!("kvm"), json!([1]), json!({"kvm": true}), json!(null)] {
        assert!(
            serde_json::from_value::<JobSpec>(spec_json(Some(wrong.clone()))).is_err(),
            "{wrong}"
        );
    }
}

/// SI-H2-23 (H2 §7.7): an unknown device is `422 unsupported_device` at the top level, like the other H2 codes;
/// a duplicate or too many names stay `validation_failed`.
#[test]
fn unsupported_device_is_the_problem_code() {
    let limits = Limits::default();
    let errs = spec(Some(json!(["fuse"]))).validate(&limits).unwrap_err();
    let p = Problem::from_validation(&errs);
    assert_eq!((p.status, p.code.as_str()), (422, "unsupported_device"));
    assert_eq!(p.errors.len(), 1);
    assert_eq!(
        serde_json::to_value(&p).unwrap()["errors"][0]["code"],
        "unsupported_device"
    );
    let errs = spec(Some(json!(["kvm", "kvm"]))).validate(&limits).unwrap_err();
    assert_eq!(Problem::from_validation(&errs).code, "validation_failed");
}

/// SI-H2-23 (H2 §11.6 "Podman"): the closed list holds `kvm` alone, and its host path is fixed in code.
#[test]
fn the_closed_list_holds_kvm_with_a_fixed_host_path() {
    assert_eq!(JobDevice::ALL, [JobDevice::Kvm]);
    assert_eq!(JobDevice::Kvm.as_str(), "kvm");
    assert_eq!(JobDevice::Kvm.host_path(), "/dev/kvm");
    assert_eq!(JobDevice::from_name("kvm"), Some(JobDevice::Kvm));
    for unknown in [
        "",
        "KVM",
        "kvm ",
        "fuse",
        "/dev/kvm",
        "/dev/sda",
        "kvm\0",
        "nvidia.com/gpu=all",
    ] {
        assert_eq!(JobDevice::from_name(unknown), None, "{unknown:?}");
    }
    let names = |v: &[&str]| v.iter().map(ToString::to_string).collect::<Vec<_>>();
    assert_eq!(JobDevice::parse_all(&names(&["kvm"])), Some(vec![JobDevice::Kvm]));
    assert_eq!(JobDevice::parse_all(&[]), Some(Vec::new()));
    assert_eq!(JobDevice::parse_all(&names(&["kvm", "fuse"])), None);
    assert_eq!(serde_json::to_value(JobDevice::Kvm).unwrap(), json!("kvm"));
    assert!(serde_json::from_value::<JobDevice>(json!("fuse")).is_err());
}

fn inventory_json() -> Value {
    json!({
        "hostname": "node-1",
        "platform": "linux",
        "cpu": {"model": "Example CPU", "cores": 8},
        "memory_mb": 16384,
        "os": "Ubuntu 24.04",
        "arch": "x86_64",
        "gpu_status": {"status": "not_found"},
        "offered": {"cpu": 4.0, "memory_mb": 8192, "gpu": 0},
        "agent_version": "0.2.0",
    })
}

/// SI-H2-23 (H2 §11.6 "Protocol"): `Inventory.devices` is lenient and left out while empty; the hub ignores a name it
/// does not know, and so does a response view.
#[test]
fn lenient_views_ignore_unknown_names() {
    let plain: Inventory = serde_json::from_value(inventory_json()).unwrap();
    assert!(plain.devices.is_empty());
    assert!(!plain.offers_device(JobDevice::Kvm));
    assert!(serde_json::to_value(&plain).unwrap().get("devices").is_none());

    let mut v = inventory_json();
    v["devices"] = json!(["kvm", "from-a-newer-agent"]);
    let inv: Inventory = serde_json::from_value(v).unwrap();
    assert_eq!(validate_inventory(&inv), Ok(()));
    assert!(inv.offers_device(JobDevice::Kvm));
    assert_eq!(
        serde_json::to_value(&inv).unwrap()["devices"],
        json!(["kvm", "from-a-newer-agent"])
    );

    let mut v = inventory_json();
    v["devices"] = json!(["from-a-newer-agent"]);
    let inv: Inventory = serde_json::from_value(v).unwrap();
    assert!(!inv.offers_device(JobDevice::Kvm));

    // A job from a newer hub, read by this client: the view keeps a name it does not know.
    let mut view = serde_json::to_value(JobSpecView::from_stored(&spec(None)).unwrap()).unwrap();
    view["resources"]["devices"] = json!(["kvm", "from-a-newer-hub"]);
    let view: JobSpecView = serde_json::from_value(view).unwrap();
    assert_eq!(view.resources.devices, ["kvm", "from-a-newer-hub"]);
}

/// SI-H2-23 (H2 §11.6 "Protocol"): at most 8 names, each short and plain, or the inventory is refused.
#[test]
fn an_inventory_bounds_its_devices() {
    let with = |devices: Value| -> Inventory {
        let mut v = inventory_json();
        v["devices"] = devices;
        serde_json::from_value(v).unwrap()
    };
    let eight: Vec<String> = (0..8).map(|i| format!("dev{i}")).collect();
    assert_eq!(validate_inventory(&with(json!(eight))), Ok(()));
    let nine: Vec<String> = (0..9).map(|i| format!("dev{i}")).collect();
    assert!(validate_inventory(&with(json!(nine))).is_err());
    assert_eq!(validate_inventory(&with(json!(["a".repeat(64)]))), Ok(()));
    for bad in [
        json!(["a".repeat(65)]),
        json!([""]),
        json!(["/dev/kvm"]),
        json!(["kvm\n"]),
        json!(["KVM"]),
        json!(["k vm"]),
    ] {
        assert!(validate_inventory(&with(bad.clone())).is_err(), "{bad}");
    }
}

/// SI-H2-23 (H2 §6.1, §7.2, §11.6): the capability, the lease rejection and the reason code, each in its list.
#[test]
fn the_capability_the_rejection_and_the_reason_code_are_listed() {
    assert_eq!(capability::JOB_DEVICES, "job_devices");
    assert!(capability::ALL.contains(&capability::JOB_DEVICES));

    assert_eq!(LeaseRejectReason::DeviceUnavailable.to_string(), "device_unavailable");
    assert!(LeaseRejectReason::ALL.contains(&LeaseRejectReason::DeviceUnavailable));
    assert_eq!(
        serde_json::to_value(LeaseRejectReason::DeviceUnavailable).unwrap(),
        json!("device_unavailable")
    );
    assert_eq!(
        serde_json::from_value::<LeaseRejectReason>(json!("device_unavailable")).unwrap(),
        LeaseRejectReason::DeviceUnavailable
    );

    assert_eq!(reason_code::DEVICE_NOT_OFFERED, "device_not_offered");
    // H2 §7.2: `pending_approval`, then `missing_capability`, then `device_not_offered`, then `no_volume_space`.
    let at = |code: &str| reason_code::ALL.iter().position(|c| *c == code).unwrap();
    assert!(at(reason_code::PENDING_APPROVAL) < at(reason_code::MISSING_CAPABILITY));
    assert!(at(reason_code::MISSING_CAPABILITY) < at(reason_code::DEVICE_NOT_OFFERED));
    assert!(at(reason_code::DEVICE_NOT_OFFERED) < at(reason_code::NO_VOLUME_SPACE));
}

fn key_request(scopes: &[Scope], devices: &[&str]) -> CreateApiKey {
    serde_json::from_value(json!({"scopes": scopes, "allowed_devices": devices})).unwrap()
}

/// SI-H2-23 (H1 §5 `allowed_devices`): absent means none, an empty list is left out, and the names are checked like
/// a job's. An `admin` key carries no list (`422`).
#[test]
fn a_keys_allowed_devices_are_validated() {
    let none: CreateApiKey = serde_json::from_value(json!({"scopes": ["jobs:write"]})).unwrap();
    assert!(none.allowed_devices.is_empty());
    assert!(serde_json::to_value(&none).unwrap().get("allowed_devices").is_none());
    assert_eq!(none.validate(NOW), Ok(()));

    let kvm = key_request(&[Scope::JobsWrite], &["kvm"]);
    assert_eq!(kvm.validate(NOW), Ok(()));
    assert_eq!(serde_json::to_value(&kvm).unwrap()["allowed_devices"], json!(["kvm"]));

    let bad: [(CreateApiKey, &str, ErrorCode); 5] = [
        (
            key_request(&[Scope::JobsWrite], &["fuse"]),
            "allowed_devices[0]",
            ErrorCode::UnsupportedDevice,
        ),
        (
            key_request(&[Scope::JobsWrite], &["/dev/sda"]),
            "allowed_devices[0]",
            ErrorCode::UnsupportedDevice,
        ),
        (
            key_request(&[Scope::JobsWrite], &["kvm", "kvm"]),
            "allowed_devices[1]",
            ErrorCode::Duplicate,
        ),
        (
            key_request(&[Scope::JobsWrite], &["kvm"; 5]),
            "allowed_devices",
            ErrorCode::TooMany,
        ),
        // `admin` implies every device: a list on an `admin` key is refused, so the last-admin-key rule is unchanged.
        (
            key_request(&[Scope::Admin], &["kvm"]),
            "allowed_devices",
            ErrorCode::NotAllowed,
        ),
    ];
    for (request, field, code) in bad {
        let errs = request.validate(NOW).unwrap_err();
        assert!(errs.contains(field, code), "{field} {code}: {errs}");
        assert_eq!(errs.len(), 1, "{field}: {errs}");
    }
    // An `admin` key without a list is what it always was.
    assert_eq!(key_request(&[Scope::Admin], &[]).validate(NOW), Ok(()));
}

fn key_info(scopes: &[Scope], devices: &[&str]) -> ApiKeyInfo {
    serde_json::from_value(json!({
        "id": "abcdefgh2345",
        "project_id": "prj_01ARZ3NDEKTSV4RRFFQ69G5FAV",
        "scopes": scopes,
        "allowed_devices": devices,
        "created_at": "2026-12-17T10:00:00Z",
    }))
    .unwrap()
}

/// SI-H2-23: the key and whoami shapes carry `allowed_devices`; an older hub's answer without it means none.
#[test]
fn key_shapes_carry_allowed_devices() {
    let info = key_info(&[Scope::JobsWrite], &["kvm"]);
    assert_eq!(info.allowed_devices, ["kvm"]);
    assert_eq!(serde_json::to_value(&info).unwrap()["allowed_devices"], json!(["kvm"]));
    let none = key_info(&[Scope::JobsWrite], &[]);
    assert!(serde_json::to_value(&none).unwrap().get("allowed_devices").is_none());
    // A list from a newer hub with a name this client does not know still reads.
    assert_eq!(
        key_info(&[Scope::JobsWrite], &["kvm", "newer"]).allowed_devices.len(),
        2
    );

    let who: WhoAmI = serde_json::from_value(json!({
        "account_id": "acc_01ARZ3NDEKTSV4RRFFQ69G5FAV",
        "project_id": "prj_01ARZ3NDEKTSV4RRFFQ69G5FAV",
        "key_id": "abcdefgh2345",
        "scopes": ["jobs:write"],
    }))
    .unwrap();
    assert!(who.allowed_devices.is_empty());
    assert!(serde_json::to_value(&who).unwrap().get("allowed_devices").is_none());
    let mut v = serde_json::to_value(&who).unwrap();
    v["allowed_devices"] = json!(["kvm"]);
    let who: WhoAmI = serde_json::from_value(v).unwrap();
    assert_eq!(serde_json::to_value(&who).unwrap()["allowed_devices"], json!(["kvm"]));
}

fn limits(scopes: &[Scope], devices: &[&str], device_principal: bool) -> PrincipalLimits {
    PrincipalLimits {
        scopes: scopes.to_vec(),
        allowed_devices: devices.iter().map(ToString::to_string).collect(),
        device_principal,
        ..PrincipalLimits::default()
    }
}

/// SI-H2-23 (H2 §11.6 "Who may ask"): an `admin` key, or a key whose `allowed_devices` names the device. Never a
/// device principal, whatever its scopes.
#[test]
fn who_may_ask_for_a_device() {
    let kvm = JobDevice::Kvm;
    let admin_key = limits(&[Scope::Admin], &[], false);
    let listing_key = limits(&[Scope::JobsWrite], &["kvm"], false);
    let plain_key = limits(&[Scope::JobsWrite, Scope::JobsRead], &[], false);
    let other_list = limits(&[Scope::JobsWrite], &["from-a-newer-hub"], false);
    let admin_device = limits(&[Scope::Admin], &[], true);
    let phone = limits(&[Scope::JobsWrite], &[], true);
    assert!(admin_key.may_ask_for_device(kvm));
    assert!(listing_key.may_ask_for_device(kvm));
    assert!(!plain_key.may_ask_for_device(kvm));
    assert!(!other_list.may_ask_for_device(kvm));
    assert!(!admin_device.may_ask_for_device(kvm));
    assert!(!phone.may_ask_for_device(kvm));
    // Even a device row that somehow carried a list never may: the kind decides.
    assert!(!limits(&[Scope::Admin], &["kvm"], true).may_ask_for_device(kvm));

    // The conversions set the kind: a key's limits are a key's, a device's are a device's.
    assert!(PrincipalLimits::from(&key_info(&[Scope::Admin], &[])).may_ask_for_device(kvm));
    assert!(PrincipalLimits::from(&key_info(&[Scope::JobsWrite], &["kvm"])).may_ask_for_device(kvm));
    assert!(!PrincipalLimits::from(&key_info(&[Scope::JobsWrite], &[])).may_ask_for_device(kvm));
    let device: DeviceInfo = serde_json::from_value(json!({
        "id": "dev_01ARZ3NDEKTSV4RRFFQ69G5FAV",
        "scopes": ["admin"],
        "created_at": "2026-12-17T10:00:00Z",
        "paired_by": {"kind": "key", "id": "abcdefgh2345"},
    }))
    .unwrap();
    let device_limits = PrincipalLimits::from(&device);
    assert!(device_limits.device_principal);
    assert!(!device_limits.may_ask_for_device(kvm));
}

/// SI-H2-23 (H1 §5 "No escalation"): a new key's `allowed_devices` may name only devices its creator may ask for
/// itself. Revoking applies the same check to the target's list.
#[test]
fn a_key_grants_only_devices_its_creator_may_ask_for() {
    let grant_kvm = key_request(&[Scope::JobsWrite], &["kvm"]);
    let grant_none = key_request(&[Scope::JobsWrite], &[]);

    // An `admin` key may ask for every device, so it may grant any.
    assert_eq!(check_no_escalation(&key_info(&[Scope::Admin], &[]), &grant_kvm), Ok(()));
    // A key that lists `kvm` may pass it on.
    let lister = key_info(&[Scope::JobsWrite, Scope::JobsRead], &["kvm"]);
    assert_eq!(check_no_escalation(&lister, &grant_kvm), Ok(()));
    assert_eq!(check_no_escalation(&lister, &grant_none), Ok(()));
    // A key that does not list it cannot grant it, and nothing else is wrong with the request.
    let plain = key_info(&[Scope::JobsWrite, Scope::JobsRead], &[]);
    let denied = check_no_escalation(&plain, &grant_kvm).unwrap_err();
    assert_eq!(denied.fields, ["allowed_devices"]);
    assert_eq!(denied.to_string(), "escalation_denied: allowed_devices");
    assert_eq!(check_no_escalation(&plain, &grant_none), Ok(()));

    // A device principal never may ask, so it grants none, an `admin` device included.
    let admin_device = limits(&[Scope::Admin], &[], true);
    let denied = check_limits_no_escalation(&admin_device, &PrincipalLimits::from(&grant_kvm)).unwrap_err();
    assert_eq!(denied.fields, ["allowed_devices"]);
    assert_eq!(
        check_limits_no_escalation(&admin_device, &PrincipalLimits::from(&grant_none)),
        Ok(())
    );

    // Every violated rule is still listed, in order.
    let weak = key_info(&[Scope::JobsRead], &[]);
    let denied = check_no_escalation(&weak, &grant_kvm).unwrap_err();
    assert_eq!(denied.fields, ["scopes", "allowed_devices"]);
}

/// SI-H2-23 (H2 §5.2): a pairing ticket carries no `allowed_devices`, so no device is ever created with one.
#[test]
fn a_pairing_ticket_never_carries_allowed_devices() {
    let refused = serde_json::from_value::<CreatePairingTicket>(json!({"allowed_devices": ["kvm"]}));
    assert!(refused.is_err(), "an unknown field of a strict body");
    let ticket: CreatePairingTicket = serde_json::from_value(json!({"scopes": ["admin"]})).unwrap();
    let asked = ticket.requested_limits(NOW).unwrap();
    assert!(asked.device_principal);
    assert!(asked.allowed_devices.is_empty());
    assert!(!asked.may_ask_for_device(JobDevice::Kvm));
}
