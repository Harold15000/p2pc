// SPDX-License-Identifier: Apache-2.0

//! Job devices in the CLI and the MCP server (H2 §11.6, §7.8): the `--device` value, how a key's devices are shown,
//! and what to say when the hub refuses one.
//!
//! The names are a closed list ([`JobDevice`]). A value of `--device` is one of them or the command stops before any
//! request: nothing a user types here is ever a path. Which host device a name stands for is decided on the node, by
//! the agent's own list.

use p2pc_client::ApiError;
use p2pc_proto::api::{H2ErrorCode, JobDevice, Scope};

use crate::output::printable;

/// The names of the closed list, as `--device` takes them: `kvm`.
#[must_use]
pub fn known_names() -> String {
    let names: Vec<&str> = JobDevice::ALL.iter().map(|d| d.as_str()).collect();
    names.join(", ")
}

/// The clap parser of `--device NAME`: a name of the closed list, exactly as written there.
pub fn parse_device(text: &str) -> Result<JobDevice, String> {
    JobDevice::from_name(text).ok_or_else(|| {
        format!(
            "{text:?} is not a job device: use {}. A device is asked for by name, never by path",
            known_names()
        )
    })
}

/// `--device` values as the API takes them.
#[must_use]
pub fn wire_names(devices: &[JobDevice]) -> Vec<String> {
    devices.iter().map(|d| d.as_str().to_string()).collect()
}

/// The job devices a principal may ask for, for `p2pc keys list` and `p2pc whoami`: `any` for a key with the `admin`
/// scope (it implies every device), the names of its `allowed_devices`, or `none`. A paired device never asks for
/// one, whatever its scopes (H2 §11.6 "Who may ask").
#[must_use]
pub fn fmt_allowed(scopes: &[Scope], allowed_devices: &[String], paired_device: bool) -> String {
    if paired_device {
        "none".to_string()
    } else if scopes.contains(&Scope::Admin) {
        "any".to_string()
    } else if allowed_devices.is_empty() {
        "none".to_string()
    } else {
        printable(&allowed_devices.join(","))
    }
}

/// The job devices a node offers now, for `p2pc machines`: the names, or `none`.
#[must_use]
pub fn fmt_offered(devices: &[String], none: &str) -> String {
    if devices.is_empty() {
        none.to_string()
    } else {
        printable(&devices.join(","))
    }
}

/// Why the hub refused something about job devices, when the answer is one of those refusals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// `403 job_device_not_allowed`: the caller may not ask for these devices (names of the closed list).
    NotAllowed(Vec<JobDevice>),
    /// `422 invalid_body` that names `devices` or `allowed_devices`: the hub is older than job devices.
    OldHub,
    /// `422 unsupported_device`: the hub's closed list does not hold a name this client sent.
    Unsupported,
}

impl Refusal {
    /// The refusal in `api`, if it is one about job devices.
    #[must_use]
    pub fn of(api: &ApiError) -> Option<Self> {
        let detail = api.detail.as_deref().unwrap_or_default();
        match (api.status, api.code.as_str()) {
            (403, code) if code == H2ErrorCode::JobDeviceNotAllowed.as_str() => {
                // The hub names the device in its detail. Only names of the closed list are taken from it; if it
                // names none, the refusal is about some device of the list.
                let named: Vec<JobDevice> = JobDevice::ALL
                    .iter()
                    .copied()
                    .filter(|d| detail.contains(&format!("`{}`", d.as_str())))
                    .collect();
                Some(Self::NotAllowed(if named.is_empty() {
                    JobDevice::ALL.to_vec()
                } else {
                    named
                }))
            }
            (422, code) if code == H2ErrorCode::UnsupportedDevice.as_str() => Some(Self::Unsupported),
            // An older hub refuses the member it does not know, by name (its `deny_unknown_fields`).
            (422, "invalid_body")
                if ["`devices`", "`allowed_devices`"].iter().any(|m| detail.contains(m))
                    || api
                        .errors
                        .iter()
                        .any(|e| e.field.ends_with("devices") || e.field.contains("devices[")) =>
            {
                Some(Self::OldHub)
            }
            _ => None,
        }
    }

    /// What to do about it, for a person at a terminal.
    #[must_use]
    pub fn hint(&self) -> String {
        match self {
            Self::NotAllowed(devices) => {
                let names: Vec<String> = devices.iter().map(|d| format!("`{d}`")).collect();
                let flags: Vec<String> = devices.iter().map(|d| format!("--device {d}")).collect();
                format!(
                    "this key may not ask for {}: create one with `{}`",
                    names.join(", "),
                    flags.join(" ")
                )
            }
            Self::OldHub => "this hub does not support job devices; update it".to_string(),
            Self::Unsupported => format!(
                "the hub does not know a device this job asks for; it and this p2pc know different lists (this one: {})",
                known_names()
            ),
        }
    }

    /// What to do about it, for an AI agent: who can change it, and that a retry will not.
    #[must_use]
    pub fn agent_hint(&self) -> String {
        match self {
            Self::NotAllowed(devices) => {
                let names: Vec<String> = devices.iter().map(|d| format!("`{d}`")).collect();
                let flags: Vec<String> = devices.iter().map(|d| format!(" --device {d}")).collect();
                format!(
                    "This key may not ask for the job device {}, and retrying will not change that. Only the owner \
                     can: ask them for a key created with `p2pc keys create --label agent --scope jobs:write --scope \
                     jobs:read{}`. Or run the job without `devices`.",
                    names.join(", "),
                    flags.concat()
                )
            }
            Self::OldHub => "this hub does not support job devices; the owner must update it. Run the job without \
                             `devices`, or tell the owner."
                .to_string(),
            Self::Unsupported => format!(
                "The hub does not know a device this job asks for (this p2pc knows: {}). Run the job without it.",
                known_names()
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn api(status: u16, code: &str, detail: &str) -> ApiError {
        ApiError {
            status,
            code: code.into(),
            title: "t".into(),
            detail: Some(detail.into()),
            errors: vec![],
        }
    }

    /// SI-H2-23: `--device` takes a name of the closed list and nothing else; a path is never a name.
    #[test]
    fn the_flag_takes_only_names_of_the_closed_list() {
        assert_eq!(parse_device("kvm"), Ok(JobDevice::Kvm));
        for bad in ["", "KVM", "kvm ", "/dev/kvm", "fuse", "kvm,kvm", "../kvm"] {
            let message = parse_device(bad).unwrap_err();
            assert!(message.contains("not a job device"), "{bad}: {message}");
            assert!(message.contains("use kvm"), "{bad}: {message}");
        }
        assert_eq!(wire_names(&[JobDevice::Kvm]), ["kvm"]);
    }

    /// SI-H2-23: what is shown for a principal follows who may ask (H2 §11.6): `admin` implies every device, a list
    /// names its devices, and a paired device never asks.
    #[test]
    fn allowed_devices_are_shown_as_who_may_ask() {
        let kvm = vec!["kvm".to_string()];
        assert_eq!(fmt_allowed(&[Scope::JobsWrite], &[], false), "none");
        assert_eq!(fmt_allowed(&[Scope::JobsWrite], &kvm, false), "kvm");
        assert_eq!(fmt_allowed(&[Scope::Admin], &[], false), "any");
        assert_eq!(fmt_allowed(&[Scope::Admin], &[], true), "none");
        assert_eq!(fmt_allowed(&[Scope::JobsWrite], &kvm, true), "none");
        // A name from the hub cannot carry an escape sequence to the terminal.
        assert!(!fmt_allowed(&[Scope::JobsWrite], &["\u{1b}[2J".to_string()], false).contains('\u{1b}'));
        assert_eq!(fmt_offered(&[], "-"), "-");
        assert_eq!(fmt_offered(&kvm, "-"), "kvm");
        assert!(!fmt_offered(&["\u{1b}[2J".to_string()], "-").contains('\u{1b}'));
    }

    /// SI-H2-23: only the hub's three refusals about job devices are read as such, and the device a hint names is
    /// always one of the closed list, never text taken from the answer.
    #[test]
    fn refusals_are_recognised_by_status_and_code() {
        assert_eq!(
            Refusal::of(&api(403, "job_device_not_allowed", "may not ask for the device `kvm`")),
            Some(Refusal::NotAllowed(vec![JobDevice::Kvm]))
        );
        // A detail that names nothing known (or something hostile) still gives a hint from the closed list.
        let odd = Refusal::of(&api(403, "job_device_not_allowed", "`$(reboot)` \u{1b}[2J")).unwrap();
        assert_eq!(odd, Refusal::NotAllowed(vec![JobDevice::Kvm]));
        assert_eq!(
            odd.hint(),
            "this key may not ask for `kvm`: create one with `--device kvm`"
        );
        assert!(odd.agent_hint().contains("--device kvm"));
        assert_eq!(
            Refusal::of(&api(422, "invalid_body", "unknown field `devices`")),
            Some(Refusal::OldHub)
        );
        assert_eq!(
            Refusal::of(&api(422, "invalid_body", "unknown field `allowed_devices`")),
            Some(Refusal::OldHub)
        );
        assert_eq!(
            Refusal::OldHub.hint(),
            "this hub does not support job devices; update it"
        );
        assert_eq!(
            Refusal::of(&api(422, "unsupported_device", "The request is invalid")),
            Some(Refusal::Unsupported)
        );
        for (status, code, detail) in [
            (422, "invalid_body", "unknown field `surprise`"),
            (422, "validation_failed", "`devices`"),
            (403, "forbidden", "`kvm`"),
            (403, "image_not_allowed", "x"),
            (409, "job_device_not_allowed", "`kvm`"),
            (500, "invalid_body", "unknown field `devices`"),
        ] {
            assert_eq!(Refusal::of(&api(status, code, detail)), None, "{status} {code}");
        }
    }
}
