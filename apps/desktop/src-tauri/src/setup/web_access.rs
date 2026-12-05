// SPDX-License-Identifier: Apache-2.0

//! What the hub needs so that a phone can reach it (H2 §5.2, §9.6, §10.2, §10.3): the web app's origin and the hub's
//! relay list.
//!
//! - `[devices] web_app_origin` in the hub's `server.toml` is the origin pairing QR codes point to. Without it the
//!   hub answers `POST /v1/devices/pairing-tickets` with `503 web_app_origin_unset`.
//! - `[iroh] relays` is the hub's relay list: "the app writes the official list of its release" (§10.2). A phone reaches
//!   the hub only through the hub's home relay, which iroh picks from that list, so every relay of the list must be
//!   one a browser can reach and the web app's CSP allows (§10.3).
//!
//! "Create my cloud" writes the build's official pair ([`official`]); the Settings field of §9.6 item 3 changes both
//! ([`checked`]). Either way the list is checked with `p2pc_net::relays::check_relay_map` for the hub's role before
//! anything is written, against the relay origins the web app allows when the origin is the build's own.

use p2pc_net::relays::{Role, Severity, check_relay_map};
use serde::{Deserialize, Serialize};

use crate::update::release::Release;
use crate::update::web::normalize_origin;

/// The most relays of a hub's list (`p2pc-proto`'s limit, which the hub's config applies).
pub const MAX_RELAYS: usize = p2pc_proto::auth::MAX_RELAYS;

/// The hub's web access: what "Create my cloud" and the Settings field write into `server.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebAccess {
    /// `[devices] web_app_origin`: `https://host[:port]`.
    pub web_app_origin: String,
    /// `[iroh] relays`.
    pub relays: Vec<String>,
}

/// Why a web access is refused. The text never repeats an entry that could not be read as a URL.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WebAccessError {
    /// Not `https://host[:port]`.
    #[error("the web app's address must be an https:// address without a path, such as https://app.example.com")]
    Origin,
    /// More than [`MAX_RELAYS`].
    #[error("a cloud can have at most {MAX_RELAYS} relays")]
    TooManyRelays,
    /// The list breaks the hub's relay rules (§10.3): the first problem, in `p2pc-net`'s words.
    #[error("{0}")]
    Relays(String),
}

/// The official web access of this build: its web origin with its relay list. `None` in a build without a web
/// origin (a developer build), which therefore cannot make a cloud a phone can pair with.
pub fn official(release: &Release) -> Option<WebAccess> {
    let origin = release.web_origin.as_deref()?;
    // A release whose relay list its own web build does not allow is a broken release: nothing is written, and
    // "Create my cloud" says so, rather than making a hub no phone can reach.
    checked(origin, &release.hub_relays(), release).ok()
}

/// The web access for an origin and a relay list as typed, normalised and checked for the hub's role. The relays are
/// checked against the web app's allowed relay origins only when the origin is the build's own: what a self-hosted
/// web app allows is not known here, so then only what every browser needs is checked.
pub fn checked(origin: &str, relays: &[String], release: &Release) -> Result<WebAccess, WebAccessError> {
    let web_app_origin = normalize_origin(origin).ok_or(WebAccessError::Origin)?;
    // As typed: one per line or field, with spaces around them and empty ones between.
    let typed: Vec<String> = relays
        .iter()
        .map(|relay| relay.trim().to_owned())
        .filter(|relay| !relay.is_empty())
        .collect();
    if typed.len() > MAX_RELAYS {
        return Err(WebAccessError::TooManyRelays);
    }
    let official = release.web_origin.as_deref() == Some(web_app_origin.as_str());
    let allowed = release.web_relays();
    let report = check_relay_map(
        &typed,
        Role::Hub {
            web_relays: official.then_some(allowed.as_slice()),
        },
    );
    if let Some(finding) = report.findings.iter().find(|f| f.severity == Severity::Error) {
        return Err(WebAccessError::Relays(finding.problem.to_string()));
    }
    // As iroh reads them, each once, in the order they were typed.
    let mut relays: Vec<String> = Vec::with_capacity(report.relays.len());
    for relay in &report.relays {
        let url = relay.url.to_string();
        if !relays.contains(&url) {
            relays.push(url);
        }
    }
    Ok(WebAccess { web_app_origin, relays })
}

/// `server.toml` with `[devices] web_app_origin` and `[iroh] relays` set. Every other key is kept. `None` when the
/// text is not TOML or one of the two tables is something else.
pub fn with_web_access(server_toml: &str, access: &WebAccess) -> Option<String> {
    let mut table: toml::Table = server_toml.parse().ok()?;
    let new_table = || toml::Value::Table(toml::Table::new());
    table.entry("devices").or_insert_with(new_table).as_table_mut()?.insert(
        "web_app_origin".into(),
        toml::Value::String(access.web_app_origin.clone()),
    );
    table.entry("iroh").or_insert_with(new_table).as_table_mut()?.insert(
        "relays".into(),
        toml::Value::Array(access.relays.iter().cloned().map(toml::Value::String).collect()),
    );
    Some(table.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ORIGIN: &str = "https://app.example.invalid";

    fn release() -> Release {
        Release::from_values(None, None, None, None, Some(ORIGIN), None, None, None)
    }

    fn list(relays: &[&str]) -> Vec<String> {
        relays.iter().map(|r| (*r).to_owned()).collect()
    }

    #[test]
    fn the_beta_s_official_access_is_the_build_s_origin_and_n0_s_relays() {
        let access = official(&release()).expect("a build with a web origin");
        assert_eq!(access.web_app_origin, ORIGIN);
        assert!(!access.relays.is_empty());
        assert!(
            access
                .relays
                .iter()
                .all(|r| r.starts_with("https://") && r.contains(".relay.n0.iroh.link")),
            "{:?}",
            access.relays
        );
        // What "Create my cloud" writes passes the same check as a list typed in Settings.
        assert_eq!(checked(ORIGIN, &access.relays, &release()), Ok(access));
    }

    #[test]
    fn a_release_names_its_own_relays_for_the_hub_and_for_the_web_app() {
        let release = release().with_relays(
            Some("https://relay.example.invalid"),
            Some("https://relay.example.invalid https://*.relay.n0.iroh.link"),
        );
        let access = official(&release).expect("official");
        assert_eq!(access.relays, list(&["https://relay.example.invalid/"]));
        // A list the web app's CSP does not allow is not official: nothing would be written.
        let mismatched = self::release().with_relays(Some("https://relay.example.invalid"), None);
        assert_eq!(official(&mismatched), None);
    }

    #[test]
    fn a_build_without_a_web_origin_has_no_official_access() {
        assert_eq!(official(&Release::default()), None);
    }

    #[test]
    fn the_origin_must_be_an_https_origin() {
        let relays = list(&["https://relay.example.invalid"]);
        for bad in [
            "",
            "app.example.invalid",
            "http://app.example.invalid",
            "https://app.example.invalid/pair",
            "https://user:pw@app.example.invalid", // gitleaks:allow
            "https://app.example.invalid?x=1",
            "https://app.example.invalid#f",
            "ftp://app.example.invalid",
        ] {
            assert_eq!(
                checked(bad, &relays, &release()),
                Err(WebAccessError::Origin),
                "{bad:?}"
            );
        }
        let access = checked(" https://Self.Example.Invalid:8443/ ", &relays, &release()).expect("an origin");
        assert_eq!(access.web_app_origin, "https://self.example.invalid:8443");
    }

    #[test]
    fn the_relays_are_checked_for_the_hub_s_role() {
        let own = |relays: &[&str]| checked(ORIGIN, &list(relays), &release());
        // No relay: no phone can reach the hub.
        assert!(matches!(own(&[]), Err(WebAccessError::Relays(why)) if why.contains("no relay")));
        assert!(matches!(own(&["", "  "]), Err(WebAccessError::Relays(_))));
        // The official web app's CSP allows n0's relays only: any other relay is refused for the official origin.
        assert!(
            matches!(own(&["https://relay.example.invalid"]), Err(WebAccessError::Relays(why)) if why.contains("CSP"))
        );
        assert!(matches!(
            own(&["https://euc1-1.relay.n0.iroh.link", "https://relay.example.invalid"]),
            Err(WebAccessError::Relays(_))
        ));
        // A browser cannot use plain http or an IP literal, whatever the web app allows.
        let other = |relays: &[&str]| checked("https://self.example.invalid", &list(relays), &release());
        assert!(matches!(
            other(&["http://relay.example.invalid"]),
            Err(WebAccessError::Relays(_))
        ));
        assert!(matches!(other(&["https://192.0.2.7"]), Err(WebAccessError::Relays(_))));
        // What cannot be read as a URL is never repeated in the error (it may hold credentials).
        match other(&["https://user:hunter2@relay.example.invalid"]) {
            // gitleaks:allow
            Err(WebAccessError::Relays(why)) => assert!(!why.contains("hunter2"), "{why}"),
            other => panic!("{other:?}"),
        }
        let many: Vec<String> = (0..=MAX_RELAYS)
            .map(|i| format!("https://r{i}.example.invalid"))
            .collect();
        assert_eq!(
            checked("https://self.example.invalid", &many, &release()),
            Err(WebAccessError::TooManyRelays)
        );
    }

    #[test]
    fn a_self_hosted_origin_takes_its_own_relays() {
        let access = checked(
            "https://self.example.invalid",
            &list(&[
                " https://relay.example.invalid ",
                "",
                "https://relay.example.invalid/",
                "https://relay2.example.invalid",
            ]),
            &release(),
        )
        .expect("a self-hosted access");
        assert_eq!(access.web_app_origin, "https://self.example.invalid");
        assert_eq!(
            access.relays,
            list(&["https://relay.example.invalid/", "https://relay2.example.invalid/"]),
            "trimmed, as iroh reads them, each once"
        );
    }

    const SERVER_TOML: &str = r#"bind = "127.0.0.1:7477"
data_dir = "/var/lib/p2pc-server"

[iroh]
direct_addresses = "default-route"

[blobs]
blobs_quota_mb = 4096
"#;

    #[test]
    fn server_toml_gets_the_origin_and_the_relays_and_keeps_the_rest() {
        let access = WebAccess {
            web_app_origin: ORIGIN.to_owned(),
            relays: list(&["https://relay.example.invalid/", "https://relay2.example.invalid/"]),
        };
        let updated = with_web_access(SERVER_TOML, &access).expect("toml");
        let table: toml::Table = updated.parse().expect("still toml");
        assert_eq!(table["devices"]["web_app_origin"].as_str(), Some(ORIGIN));
        let relays: Vec<&str> = table["iroh"]["relays"]
            .as_array()
            .expect("a list")
            .iter()
            .filter_map(toml::Value::as_str)
            .collect();
        assert_eq!(
            relays,
            ["https://relay.example.invalid/", "https://relay2.example.invalid/"]
        );
        // The rest is as it was, and the two top-level keys `p2pc-run` reads are still plain strings at the root.
        assert_eq!(table["bind"].as_str(), Some("127.0.0.1:7477"));
        assert_eq!(table["data_dir"].as_str(), Some("/var/lib/p2pc-server"));
        assert_eq!(table["iroh"]["direct_addresses"].as_str(), Some("default-route"));
        assert_eq!(table["blobs"]["blobs_quota_mb"].as_integer(), Some(4096));
        assert!(!updated.contains("\"\"\"") && !updated.contains("'''"), "{updated}");
        assert!(!updated.starts_with('\u{feff}'));

        // Writing again replaces, never appends.
        let again = WebAccess {
            web_app_origin: "https://self.example.invalid".to_owned(),
            relays: list(&["https://relay3.example.invalid/"]),
        };
        let twice: toml::Table = with_web_access(&updated, &again).expect("toml").parse().expect("toml");
        assert_eq!(
            twice["devices"]["web_app_origin"].as_str(),
            Some("https://self.example.invalid")
        );
        assert_eq!(twice["iroh"]["relays"].as_array().map(Vec::len), Some(1));
    }

    #[test]
    fn a_server_toml_that_cannot_be_edited_is_left_alone() {
        let access = WebAccess {
            web_app_origin: ORIGIN.to_owned(),
            relays: list(&["https://relay.example.invalid/"]),
        };
        assert_eq!(with_web_access("not = [toml", &access), None);
        assert_eq!(with_web_access("devices = 3\n", &access), None);
        assert_eq!(with_web_access("iroh = \"x\"\n", &access), None);
        // A file without either table gets both.
        let made: toml::Table = with_web_access("", &access).expect("toml").parse().expect("toml");
        assert_eq!(made["devices"]["web_app_origin"].as_str(), Some(ORIGIN));
    }
}
