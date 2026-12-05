// SPDX-License-Identifier: Apache-2.0

//! What a release build compiles in (H2 §14.1, §9.6): the keys, the endpoints and the versions this app trusts. The
//! release pipeline (T2-52) sets them as environment variables at build time, like the node image pin of first run;
//! no key lives in the repository. A build without them (a developer build) checks nothing: each check reports "not
//! available in this version" instead of trusting something else.
//!
//! | Variable | What |
//! |---|---|
//! | `P2PC_UPDATER_PUBKEY` | the updater key, in Tauri's encoding (§14.1) |
//! | `P2PC_UPDATE_ENDPOINT` | the channel's `latest.json` URL (https) |
//! | `P2PC_RELEASE_PUBKEY` | the release key (§5.1): web manifest and template bundle |
//! | `P2PC_TEMPLATES_ENDPOINT` | the channel's `templates-latest.json` URL (https) |
//! | `P2PC_WEB_ORIGIN` | the official web app origin |
//! | `P2PC_WEB_VERSION` | the version of this release's web build (the start of the high-water mark) |
//! | `P2PC_NODE_IMAGE_VERSION` | the pinned node image's version (§8.3; the URL and SHA-256 are first run's pin) |
//! | `P2PC_NODE_IMAGE_MIN_SERVER_VERSION` | the pinned node image's `min_server_version` (§14.2) |
//!
//! The relay lists of §10.2 are not among them. The release pipeline plans no relay list and builds the web app with
//! its default one, so every build takes the beta's lists (§10.3): n0's public relays for the hub
//! ([`Release::hub_relays`]), and the web build's default for what the web app allows ([`Release::web_relays`]). A
//! release with its own relay names both through [`Release::with_relays`], once the pipeline carries them.

use semver::Version;

/// The relay origins the web build allows when its `P2PC_WEB_RELAYS` is not set (`apps/web/build/csp.ts`).
pub const DEFAULT_WEB_RELAYS: [&str; 1] = ["https://*.relay.n0.iroh.link"];

/// The compiled-in release values. Each one is `None` when missing or unusable.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Release {
    pub updater_pubkey: Option<String>,
    pub update_endpoint: Option<String>,
    pub release_pubkey: Option<String>,
    pub templates_endpoint: Option<String>,
    pub web_origin: Option<String>,
    pub web_version: Option<Version>,
    pub image_version: Option<Version>,
    pub image_min_server_version: Option<Version>,
    /// The hub's relay list of a release that names its own. Empty: n0's public relays ([`Release::hub_relays`]).
    hub_relays: Vec<String>,
    /// The relay origins the web build of such a release allows. Empty: the web build's default
    /// ([`Release::web_relays`]).
    web_relays: Vec<String>,
}

/// A list as the web build reads `P2PC_WEB_RELAYS`: separated by commas or white space.
fn list(v: Option<&str>) -> Vec<String> {
    v.unwrap_or_default()
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

fn non_empty(v: Option<&str>) -> Option<String> {
    v.map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned)
}

fn https_url(v: Option<&str>) -> Option<String> {
    let s = non_empty(v)?;
    let u = url::Url::parse(&s).ok()?;
    (u.scheme() == "https" && u.host_str().is_some()).then_some(s)
}

impl Release {
    /// The values this binary was built with.
    pub fn compiled() -> Self {
        Self::from_values(
            option_env!("P2PC_UPDATER_PUBKEY"),
            option_env!("P2PC_UPDATE_ENDPOINT"),
            option_env!("P2PC_RELEASE_PUBKEY"),
            option_env!("P2PC_TEMPLATES_ENDPOINT"),
            option_env!("P2PC_WEB_ORIGIN"),
            option_env!("P2PC_WEB_VERSION"),
            option_env!("P2PC_NODE_IMAGE_VERSION"),
            option_env!("P2PC_NODE_IMAGE_MIN_SERVER_VERSION"),
        )
    }

    /// A release that names its own relay lists, each comma- or space-separated (the web build's format for its
    /// `P2PC_WEB_RELAYS`): the hub's list, and the relay origins its web build allows. In the official deployment
    /// the hub's map is our relay only (§10.3). No build names one yet ([`Release::compiled`]).
    #[must_use]
    pub fn with_relays(mut self, hub_relays: Option<&str>, web_relays: Option<&str>) -> Self {
        self.hub_relays = list(hub_relays);
        self.web_relays = list(web_relays);
        self
    }

    /// The release's official relay list for a hub (§10.2): its own when it names one, or n0's public relays, which
    /// every endpoint uses in the beta (§10.3). In a fixed order: iroh picks the home relay by latency, not by
    /// position.
    pub fn hub_relays(&self) -> Vec<String> {
        if !self.hub_relays.is_empty() {
            return self.hub_relays.clone();
        }
        let mut relays: Vec<String> = iroh::RelayMode::Default
            .relay_map()
            .urls::<Vec<_>>()
            .iter()
            .map(ToString::to_string)
            .collect();
        relays.sort();
        relays
    }

    /// The relay origins the release's web build allows in its CSP (§9.5): the release's own list, or the web
    /// build's default.
    pub fn web_relays(&self) -> Vec<String> {
        if self.web_relays.is_empty() {
            DEFAULT_WEB_RELAYS.map(str::to_owned).to_vec()
        } else {
            self.web_relays.clone()
        }
    }

    /// From the raw values, each checked.
    #[allow(clippy::too_many_arguments)]
    pub fn from_values(
        updater_pubkey: Option<&str>,
        update_endpoint: Option<&str>,
        release_pubkey: Option<&str>,
        templates_endpoint: Option<&str>,
        web_origin: Option<&str>,
        web_version: Option<&str>,
        image_version: Option<&str>,
        image_min_server_version: Option<&str>,
    ) -> Self {
        let version = |v: Option<&str>| non_empty(v).and_then(|s| Version::parse(&s).ok());
        Self {
            updater_pubkey: non_empty(updater_pubkey),
            update_endpoint: https_url(update_endpoint),
            release_pubkey: non_empty(release_pubkey),
            templates_endpoint: https_url(templates_endpoint),
            web_origin: non_empty(web_origin).and_then(|o| super::web::normalize_origin(&o)),
            web_version: version(web_version),
            image_version: version(image_version),
            image_min_server_version: version(image_min_server_version),
            hub_relays: Vec::new(),
            web_relays: Vec::new(),
        }
    }

    /// This app's own version.
    pub fn app_version() -> Version {
        Version::parse(env!("CARGO_PKG_VERSION")).unwrap_or_else(|_| Version::new(0, 0, 0))
    }

    /// The web build version the high-water mark starts at: the release's, or the app's own version when the build
    /// does not say.
    pub fn own_web_version(&self) -> Version {
        self.web_version.clone().unwrap_or_else(Self::app_version)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_checked_and_missing_ones_are_none() {
        let r = Release::from_values(
            Some("key"),
            Some("http://releases.example.invalid/latest.json"),
            Some("  "),
            Some("https://releases.example.invalid/templates-latest.json"),
            Some("https://app.example.invalid/"),
            Some("0.3.0"),
            Some("0.3.1"),
            Some("not a version"),
        );
        assert_eq!(r.updater_pubkey.as_deref(), Some("key"));
        assert_eq!(r.update_endpoint, None, "https only");
        assert_eq!(r.release_pubkey, None);
        assert!(r.templates_endpoint.is_some());
        assert_eq!(r.web_origin.as_deref(), Some("https://app.example.invalid"));
        assert_eq!(r.own_web_version(), Version::new(0, 3, 0));
        assert_eq!(r.image_version, Some(Version::new(0, 3, 1)));
        assert_eq!(r.image_min_server_version, None);
        assert_eq!(Release::default().own_web_version(), Release::app_version());
    }

    #[test]
    fn a_beta_build_uses_n0_s_relays_and_the_web_build_s_default() {
        let r = Release::default();
        let hub = r.hub_relays();
        assert!(hub.len() >= 2, "{hub:?}");
        assert!(
            hub.iter()
                .all(|u| u.starts_with("https://") && u.contains(".relay.n0.iroh.link")),
            "{hub:?}"
        );
        assert_eq!(r.web_relays(), ["https://*.relay.n0.iroh.link"]);
        // Not set and empty are the same.
        assert_eq!(Release::default().with_relays(Some("  "), Some("")), r);
        // No build names its own lists: the release pipeline plans none, and refuses a build value it did not plan.
        let built = Release::compiled();
        assert_eq!(built.hub_relays(), hub);
        assert_eq!(built.web_relays(), r.web_relays());
    }

    #[test]
    fn a_release_s_relay_lists_are_read_like_the_web_build_reads_them() {
        let r = Release::default().with_relays(
            Some("https://relay.example.invalid, https://relay2.example.invalid"),
            Some("https://relay.example.invalid\nhttps://*.example.invalid"),
        );
        assert_eq!(
            r.hub_relays(),
            ["https://relay.example.invalid", "https://relay2.example.invalid"]
        );
        assert_eq!(
            r.web_relays(),
            ["https://relay.example.invalid", "https://*.example.invalid"]
        );
    }
}
