// SPDX-License-Identifier: Apache-2.0

//! The plan of a release (`plan.json`): everything the desktop app compiles in, decided before it is built.
//!
//! The app pins what it trusts at build time (`apps/desktop/src-tauri/src/update/release.rs` and the node image pin of
//! `src/setup/wsl_host.rs`): the release key in both encodings, its channel's endpoints, the web app's origin and the
//! version of the release's web build, and the node image (URL, SHA-256, version and `min_server_version`, §14.2). A
//! value the app cannot use makes it check nothing ("not available in this version"), so the plan checks each value as
//! the app will and refuses the release instead.
//!
//! The image is the file the image builder wrote (`deploy/wsl/build-rootfs.sh`): its SHA-256 is computed here and its
//! URL is where the release publishes it, so the app pins the bytes the release serves. Its `min_server_version` is
//! the release's own version: the image carries this release's agent, and §14.2 upgrades the hub first.

use std::path::Path;

use minisign::PublicKey;
use semver::Version;
use serde::{Deserialize, Serialize};
use web_manifest::manifest::{WebManifest, sha256_hex};

use crate::updater::{release_pubkey, updater_pubkey};
use crate::version::{Channel, IMAGE_VERSION_FILE, VersionError, check_repository, from_tag, tracked_image_version};

/// The installer's file name, as Tauri's NSIS bundler names it (`<productName>_<version>_x64-setup.exe`).
#[must_use]
pub fn installer_name(version: &Version) -> String {
    format!("P2PC_{version}_x64-setup.exe")
}

/// The web build's archive on the release page (§9.6: "published with the build on GitHub Releases").
#[must_use]
pub fn web_tarball_name(web_version: &Version) -> String {
    format!("p2pc-web-{web_version}.tar.gz")
}

/// The image's version from its file name, `p2pc-node-<MAJOR.MINOR.PATCH>.tar.gz` (`build-rootfs.sh --version`).
#[must_use]
pub fn image_version(file: &str) -> Option<Version> {
    let text = file.strip_prefix("p2pc-node-")?.strip_suffix(".tar.gz")?;
    let version = Version::parse(text).ok()?;
    (version.pre.is_empty() && version.build.is_empty() && version.to_string() == text).then_some(version)
}

/// A URL the app fetches: https, with a host, without user, password, query or fragment.
fn is_plain_https(url: &url::Url) -> bool {
    url.scheme() == "https"
        && url.host_str().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
}

/// The download base without a trailing `/`.
pub(crate) fn download_base(text: &str) -> Result<String, PlanError> {
    let bad = || PlanError::BadDownloadBase(text.to_owned());
    let trimmed = text.trim_end_matches('/');
    let url = url::Url::parse(trimmed).map_err(|_| bad())?;
    if !is_plain_https(&url) || trimmed.contains(char::is_whitespace) {
        return Err(bad());
    }
    Ok(trimmed.to_owned())
}

/// The origin as the app normalizes it (`normalize_origin` in `update/web.rs`).
pub fn normalize_origin(origin: &str) -> Option<String> {
    let url = url::Url::parse(origin.trim()).ok()?;
    if !is_plain_https(&url) || !matches!(url.path(), "" | "/") {
        return None;
    }
    Some(url.origin().ascii_serialization())
}

fn is_hex_sha256(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The first H2 hub: the first version that serves `p2pc/device/1`, which the web app needs (§6.3, §14.3).
pub const FIRST_H2_HUB: Version = Version::new(0, 2, 0);

/// Whether a web build with this `min_hub_version` would work with an H1 hub (0.1.x), which it cannot talk to. The
/// floor is compared without its pre-release part: the beta's hubs are pre-releases of 0.2.0 (`0.2.0-beta.N`), which
/// semver puts below 0.2.0, so a floor of `0.2.0-0` lets them in and still keeps every H1 hub out.
fn accepts_h1_hub(min_hub_version: &Version) -> bool {
    Version::new(min_hub_version.major, min_hub_version.minor, min_hub_version.patch) < FIRST_H2_HUB
}

/// The template bundle (§7.6), as the app and the hub name it.
pub const TEMPLATES_JSON: &str = "templates.json";
/// The channel's file that names the current installer (Tauri's updater format).
pub const LATEST_JSON: &str = "latest.json";
/// The channel's file that names the current template bundle (§14.1).
pub const TEMPLATES_LATEST_JSON: &str = "templates-latest.json";

/// `(De)serializes` a semantic version as its text.
mod text_version {
    use semver::Version;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(version: &Version, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(version)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Version, D::Error> {
        let text = String::deserialize(deserializer)?;
        Version::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// The node image the app pins (§8.3, §14.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImagePlan {
    /// `p2pc-node-<version>.tar.gz`, as the image builder names it.
    pub file: String,
    #[serde(with = "text_version")]
    pub version: Version,
    /// Lowercase hex.
    pub sha256: String,
    pub url: String,
    #[serde(with = "text_version")]
    pub min_server_version: Version,
}

/// The release's web build (§9.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebPlan {
    /// The official origin, as the app normalizes it.
    pub origin: String,
    #[serde(with = "text_version")]
    pub version: Version,
    #[serde(with = "text_version")]
    pub min_hub_version: Version,
    /// The SHA-256 of the build's `web-manifest.json`.
    pub manifest_sha256: String,
    /// The build's archive on the release page.
    pub tarball: String,
}

/// `plan.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    #[serde(with = "text_version")]
    pub version: Version,
    pub tag: String,
    pub channel: Channel,
    /// The commit the release is built from, in lowercase hex: `sign` refuses the release unless its tag is this
    /// commit in the release manager's checkout.
    pub commit: String,
    /// The CI run that built the release (`GITHUB_RUN_ID`), which the release manager downloads it from; none for a
    /// dry run.
    pub ci_run_id: Option<u64>,
    /// The time of the release's commit: the builds' `SOURCE_DATE_EPOCH`, the signatures' timestamp and
    /// `latest.json`'s `pub_date`, so that signing twice gives the same files.
    pub source_date_epoch: i64,
    /// Whether the installer, the app and the uninstaller are Authenticode-signed (§14.4).
    pub authenticode: bool,
    /// `https://github.com/<owner>/<repo>/releases/download`: a release's file is `<base>/<tag>/<name>`.
    pub download_base: String,
    /// The release key: minisign's one-line base64.
    pub release_public_key: String,
    pub installer: String,
    pub update_endpoint: String,
    pub templates_endpoint: String,
    pub image: ImagePlan,
    pub web: WebPlan,
}

/// Why a release cannot be planned.
#[derive(Debug, thiserror::Error)]
pub enum PlanError {
    #[error(transparent)]
    Version(#[from] VersionError),
    #[error(
        "v{0} is a stable release, and a public release requires Authenticode signing of the installer, the app and \
         the uninstaller (H2 §14.4); the signing step is disabled until the certificate exists (O-1). A beta is a \
         version with a pre-release part, such as {0}-beta.1"
    )]
    StableNeedsAuthenticode(Version),
    #[error("{0:?} is not a download base: https://<host>/<path>, without user, query or fragment")]
    BadDownloadBase(String),
    #[error("{0:?} is not a web app origin: https://<host>[:<port>], without path, user, query or fragment")]
    BadOrigin(String),
    #[error("the web build's manifest: {0}")]
    WebManifest(String),
    #[error(
        "the web build needs a hub of at least {min_hub_version} (its min_hub_version), but this release's hub is \
         {hub}"
    )]
    WebNeedsNewerHub { min_hub_version: Version, hub: Version },
    #[error(
        "the web build's min_hub_version is {min_hub_version}, which lets in an H1 hub, and an H1 hub has no \
         p2pc/device/1: an H2 web build needs a hub of at least {FIRST_H2_HUB} or one of its pre-releases (H2 §14.3). \
         Raise p2pc.minHubVersion in apps/web/package.json"
    )]
    WebAcceptsH1Hub { min_hub_version: Version },
    #[error("{0:?} is not a node image as deploy/wsl/build-rootfs.sh names it: p2pc-node-<MAJOR.MINOR.PATCH>.tar.gz")]
    BadImageName(String),
    #[error("the node image pin is not one the app accepts: {0}")]
    BadImagePin(String),
    #[error(
        "the node image is {image}, but {IMAGE_VERSION_FILE} says {tracked}: build it with deploy/wsl/build-rootfs.sh \
         --version {tracked}, as the release workflow does"
    )]
    ImageNotTracked { image: String, tracked: Version },
    #[error("{0:?} is not a commit as `git rev-parse HEAD` prints it: 40 (or 64) hex digits")]
    BadCommit(String),
    #[error("plan.json: {0}")]
    Json(String),
}

/// What a plan is made from.
#[derive(Debug, Clone, Copy)]
pub struct PlanInputs<'a> {
    pub tag: &'a str,
    pub download_base: &'a str,
    pub public_key: &'a PublicKey,
    pub web_origin: &'a str,
    /// The bytes of the web build's `web-manifest.json`.
    pub web_manifest: &'a [u8],
    /// The image's file name and SHA-256 (lowercase or uppercase hex).
    pub image_file: &'a str,
    pub image_sha256: &'a str,
    pub source_date_epoch: i64,
    pub authenticode: bool,
    /// The commit the release is built from (`git rev-parse HEAD` in CI's checkout of the tag).
    pub commit: &'a str,
    /// The CI run that builds the release, if any.
    pub ci_run_id: Option<u64>,
}

/// The values a plan is derived from, once checked.
struct Primary {
    version: Version,
    commit: String,
    ci_run_id: Option<u64>,
    authenticode: bool,
    source_date_epoch: i64,
    download_base: String,
    release_public_key: String,
    web_origin: String,
    web_version: Version,
    web_min_hub_version: Version,
    web_manifest_sha256: String,
    image_file: String,
    image_sha256: String,
}

/// The plan of checked primary values: every other value follows from them.
fn plan_of(p: Primary) -> Result<Plan, PlanError> {
    let channel = Channel::of(&p.version);
    if channel == Channel::Stable && !p.authenticode {
        return Err(PlanError::StableNeedsAuthenticode(p.version));
    }
    if accepts_h1_hub(&p.web_min_hub_version) {
        return Err(PlanError::WebAcceptsH1Hub {
            min_hub_version: p.web_min_hub_version,
        });
    }
    if p.web_min_hub_version > p.version {
        return Err(PlanError::WebNeedsNewerHub {
            min_hub_version: p.web_min_hub_version,
            hub: p.version,
        });
    }
    if !matches!(p.commit.len(), 40 | 64) || !p.commit.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(PlanError::BadCommit(p.commit));
    }
    let image_version = image_version(&p.image_file).ok_or_else(|| PlanError::BadImageName(p.image_file.clone()))?;
    if !is_hex_sha256(&p.image_sha256) {
        return Err(PlanError::BadImagePin(format!(
            "{:?} is not a SHA-256 in hex",
            p.image_sha256
        )));
    }
    let tag = format!("v{}", p.version);
    let pointer = channel.pointer_tag();
    let base = &p.download_base;
    let image_url = format!("{base}/{tag}/{}", p.image_file);
    let image_sha256 = p.image_sha256.to_ascii_lowercase();
    p2pc_wsl::image::ImagePin::new(image_url.clone(), &image_sha256)
        .map_err(|e| PlanError::BadImagePin(e.to_string()))?;
    Ok(Plan {
        installer: installer_name(&p.version),
        update_endpoint: format!("{base}/{pointer}/{LATEST_JSON}"),
        templates_endpoint: format!("{base}/{pointer}/{TEMPLATES_LATEST_JSON}"),
        image: ImagePlan {
            file: p.image_file,
            version: image_version,
            sha256: image_sha256,
            url: image_url,
            min_server_version: p.version.clone(),
        },
        web: WebPlan {
            origin: p.web_origin,
            tarball: web_tarball_name(&p.web_version),
            version: p.web_version,
            min_hub_version: p.web_min_hub_version,
            manifest_sha256: p.web_manifest_sha256,
        },
        version: p.version,
        tag,
        channel,
        commit: p.commit.to_ascii_lowercase(),
        ci_run_id: p.ci_run_id,
        source_date_epoch: p.source_date_epoch,
        authenticode: p.authenticode,
        download_base: p.download_base,
        release_public_key: p.release_public_key,
    })
}

/// Makes the plan of a release, checking the repository's versions under `root`: the tag's, and the node image's.
pub fn make_plan(inputs: &PlanInputs<'_>, root: &Path) -> Result<Plan, PlanError> {
    let version = from_tag(inputs.tag)?;
    check_repository(root, &version)?;
    let tracked = tracked_image_version(root)?;
    let web =
        WebManifest::from_canonical_json(inputs.web_manifest).map_err(|e| PlanError::WebManifest(e.to_string()))?;
    let semantic = |text: &str| Version::parse(text).map_err(|e| PlanError::WebManifest(format!("{text:?}: {e}")));
    let plan = plan_of(Primary {
        commit: inputs.commit.to_owned(),
        ci_run_id: inputs.ci_run_id,
        authenticode: inputs.authenticode,
        source_date_epoch: inputs.source_date_epoch,
        download_base: download_base(inputs.download_base)?,
        release_public_key: release_pubkey(inputs.public_key),
        web_origin: normalize_origin(inputs.web_origin)
            .ok_or_else(|| PlanError::BadOrigin(inputs.web_origin.to_owned()))?,
        web_version: semantic(&web.web_version)?,
        web_min_hub_version: semantic(&web.min_hub_version)?,
        web_manifest_sha256: sha256_hex(inputs.web_manifest),
        image_file: inputs.image_file.to_owned(),
        image_sha256: inputs.image_sha256.to_owned(),
        version,
    })?;
    if plan.image.version != tracked {
        return Err(PlanError::ImageNotTracked {
            image: plan.image.file,
            tracked,
        });
    }
    Ok(plan)
}

/// The values the desktop app compiles in (`option_env!`), in the order of `update/release.rs`, then the image pin of
/// `setup/wsl_host.rs`. A test (`tests/contract.rs`) reads them there.
pub const APP_ENV: [&str; 10] = [
    "P2PC_UPDATER_PUBKEY",
    "P2PC_UPDATE_ENDPOINT",
    "P2PC_RELEASE_PUBKEY",
    "P2PC_TEMPLATES_ENDPOINT",
    "P2PC_WEB_ORIGIN",
    "P2PC_WEB_VERSION",
    "P2PC_NODE_IMAGE_VERSION",
    "P2PC_NODE_IMAGE_MIN_SERVER_VERSION",
    "P2PC_NODE_IMAGE_URL",
    "P2PC_NODE_IMAGE_SHA256",
];

impl Plan {
    /// The URL of a file of this release.
    #[must_use]
    pub fn asset_url(&self, name: &str) -> String {
        format!("{}/{}/{name}", self.download_base, self.tag)
    }

    /// The URL of a file of this release's channel.
    #[must_use]
    pub fn channel_url(&self, name: &str) -> String {
        format!("{}/{}/{name}", self.download_base, self.channel.pointer_tag())
    }

    /// The release key.
    pub fn public_key(&self) -> Result<PublicKey, PlanError> {
        PublicKey::from_base64(&self.release_public_key)
            .map_err(|e| PlanError::Json(format!("release_public_key is not a minisign public key: {e}")))
    }

    /// What the desktop app compiles in ([`APP_ENV`] and their values).
    pub fn app_env(&self) -> Result<Vec<(&'static str, String)>, PlanError> {
        let updater = updater_pubkey(&self.public_key()?).map_err(|e| PlanError::Json(e.to_string()))?;
        let values = [
            updater,
            self.update_endpoint.clone(),
            self.release_public_key.clone(),
            self.templates_endpoint.clone(),
            self.web.origin.clone(),
            self.web.version.to_string(),
            self.image.version.to_string(),
            self.image.min_server_version.to_string(),
            self.image.url.clone(),
            self.image.sha256.clone(),
        ];
        Ok(APP_ENV.into_iter().zip(values).collect())
    }

    /// `plan.json`'s bytes: two-space indents and a final newline.
    pub fn to_json(&self) -> Result<Vec<u8>, PlanError> {
        let mut bytes = serde_json::to_vec_pretty(self).map_err(|e| PlanError::Json(e.to_string()))?;
        bytes.push(b'\n');
        Ok(bytes)
    }

    /// Reads `plan.json`, checking every value again: a value changed by hand that the plan would not have made is
    /// refused.
    pub fn from_json(bytes: &[u8]) -> Result<Self, PlanError> {
        let plan: Self = serde_json::from_slice(bytes).map_err(|e| PlanError::Json(e.to_string()))?;
        plan.check()?;
        Ok(plan)
    }

    /// Checks that the plan is the one its primary values make.
    pub fn check(&self) -> Result<(), PlanError> {
        let remade = plan_of(Primary {
            version: self.version.clone(),
            commit: self.commit.clone(),
            ci_run_id: self.ci_run_id,
            authenticode: self.authenticode,
            source_date_epoch: self.source_date_epoch,
            download_base: download_base(&self.download_base)?,
            release_public_key: release_pubkey(&self.public_key()?),
            web_origin: normalize_origin(&self.web.origin)
                .ok_or_else(|| PlanError::BadOrigin(self.web.origin.clone()))?,
            web_version: self.web.version.clone(),
            web_min_hub_version: self.web.min_hub_version.clone(),
            web_manifest_sha256: self.web.manifest_sha256.clone(),
            image_file: self.image.file.clone(),
            image_sha256: self.image.sha256.clone(),
        })?;
        if !is_hex_sha256(&self.web.manifest_sha256)
            || self.web.manifest_sha256 != self.web.manifest_sha256.to_ascii_lowercase()
        {
            return Err(PlanError::Json(
                "web.manifest_sha256 is not a SHA-256 in lowercase hex".to_owned(),
            ));
        }
        if &remade != self {
            return Err(PlanError::Json(
                "a value is not the one the plan's tag, keys, web build and image make".to_owned(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use data_encoding::BASE64;
    use minisign::{KeyPair, PublicKeyBox};
    use web_manifest::manifest::{ManifestFile, WebManifest};

    use super::*;

    pub(crate) const BASE: &str = "https://releases.example.invalid/p2pc/releases/download";
    pub(crate) const ORIGIN: &str = "https://web.example.invalid";
    pub(crate) const IMAGE_SHA: &str = "4f1c0e7e9a4b7d1f0c2e3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d";
    /// A release's commit, as `git rev-parse HEAD` prints it.
    pub(crate) const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
    /// A web build's `min_hub_version`: the first H2 hub, its pre-releases included (`apps/web/package.json`).
    pub(crate) const WEB_MIN_HUB: &str = "0.2.0-0";

    pub(crate) fn v(text: &str) -> Version {
        Version::parse(text).unwrap()
    }

    /// A repository root whose workspace and app carry `version`, and that tracks node image 0.3.0.
    pub(crate) fn repo(version: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(
            root.join("Cargo.toml"),
            format!("[workspace.package]\nversion = \"{version}\"\n"),
        )
        .unwrap();
        std::fs::create_dir_all(root.join("apps/desktop/src-tauri")).unwrap();
        std::fs::write(
            root.join("apps/desktop/src-tauri/Cargo.toml"),
            format!("[package]\nversion = \"{version}\"\n"),
        )
        .unwrap();
        std::fs::write(root.join("apps/desktop/src-tauri/tauri.conf.json"), "{}").unwrap();
        set_image_version(root, "0.3.0");
        dir
    }

    /// Sets the node image version the repository at `root` tracks.
    pub(crate) fn set_image_version(root: &Path, version: &str) {
        std::fs::create_dir_all(root.join("deploy/wsl")).unwrap();
        std::fs::write(root.join(crate::version::IMAGE_VERSION_FILE), format!("{version}\n")).unwrap();
    }

    pub(crate) fn manifest(web_version: &str, min_hub_version: &str) -> Vec<u8> {
        WebManifest {
            web_version: web_version.to_owned(),
            min_hub_version: min_hub_version.to_owned(),
            files: vec![ManifestFile {
                path: "index.html".to_owned(),
                sha256: web_manifest::manifest::sha256_hex(b"<!doctype html>"),
            }],
        }
        .to_json()
        .unwrap()
    }

    pub(crate) fn inputs<'a>(tag: &'a str, key: &'a PublicKey, web: &'a [u8]) -> PlanInputs<'a> {
        PlanInputs {
            tag,
            download_base: BASE,
            public_key: key,
            web_origin: ORIGIN,
            web_manifest: web,
            image_file: "p2pc-node-0.3.0.tar.gz",
            image_sha256: IMAGE_SHA,
            source_date_epoch: 1_764_900_000,
            authenticode: false,
            commit: COMMIT,
            ci_run_id: Some(4_242),
        }
    }

    #[test]
    fn the_plan_records_the_commit_and_the_ci_run_it_is_built_from() {
        let pair = KeyPair::generate_unencrypted_keypair().unwrap();
        let web = manifest("0.1.0", WEB_MIN_HUB);
        let root = repo("0.2.0-beta.1");
        let base = inputs("v0.2.0-beta.1", &pair.pk, &web);
        let plan = make_plan(&base, root.path()).unwrap();
        assert_eq!(plan.commit, COMMIT);
        assert_eq!(plan.ci_run_id, Some(4_242));
        assert_eq!(Plan::from_json(&plan.to_json().unwrap()).unwrap(), plan);

        // A dry run has no CI run; a SHA-256 repository's commits are 64 digits; the digits are kept in lowercase.
        let upper = COMMIT.to_ascii_uppercase();
        let long = "ab".repeat(32);
        for (commit, ci_run_id, recorded) in [
            (COMMIT, None, COMMIT),
            (upper.as_str(), Some(1), COMMIT),
            (long.as_str(), Some(1), long.as_str()),
        ] {
            let plan = make_plan(
                &PlanInputs {
                    commit,
                    ci_run_id,
                    ..base
                },
                root.path(),
            )
            .unwrap();
            assert_eq!((plan.commit.as_str(), plan.ci_run_id), (recorded, ci_run_id));
        }

        let short = &COMMIT[..39];
        for bad in [
            "",
            "HEAD",
            "v0.2.0-beta.1",
            short,
            &"g".repeat(40),
            &format!("{COMMIT} "),
        ] {
            let err = make_plan(&PlanInputs { commit: bad, ..base }, root.path()).unwrap_err();
            assert!(matches!(err, PlanError::BadCommit(_)), "{bad:?}: {err}");
        }
    }

    #[test]
    fn a_beta_plan_pins_the_image_and_names_the_channels_files() {
        let pair = KeyPair::generate_unencrypted_keypair().unwrap();
        let web = manifest("0.1.0", WEB_MIN_HUB);
        let root = repo("0.2.0-beta.1");
        let plan = make_plan(&inputs("v0.2.0-beta.1", &pair.pk, &web), root.path()).unwrap();

        assert_eq!(plan.version, v("0.2.0-beta.1"));
        assert_eq!(plan.tag, "v0.2.0-beta.1");
        assert_eq!(plan.channel, Channel::Beta);
        assert_eq!(plan.installer, "P2PC_0.2.0-beta.1_x64-setup.exe");
        assert_eq!(plan.update_endpoint, format!("{BASE}/channel-beta/latest.json"));
        assert_eq!(
            plan.templates_endpoint,
            format!("{BASE}/channel-beta/templates-latest.json")
        );
        assert_eq!(
            plan.asset_url("templates.json"),
            format!("{BASE}/v0.2.0-beta.1/templates.json")
        );
        assert_eq!(plan.channel_url(LATEST_JSON), plan.update_endpoint);
        assert_eq!(
            plan.image,
            ImagePlan {
                file: "p2pc-node-0.3.0.tar.gz".to_owned(),
                version: v("0.3.0"),
                sha256: IMAGE_SHA.to_owned(),
                url: format!("{BASE}/v0.2.0-beta.1/p2pc-node-0.3.0.tar.gz"),
                min_server_version: v("0.2.0-beta.1"),
            }
        );
        assert_eq!(
            plan.web,
            WebPlan {
                origin: ORIGIN.to_owned(),
                version: v("0.1.0"),
                min_hub_version: v(WEB_MIN_HUB),
                manifest_sha256: web_manifest::manifest::sha256_hex(&web),
                tarball: "p2pc-web-0.1.0.tar.gz".to_owned(),
            }
        );
        assert_eq!(plan.release_public_key, pair.pk.to_base64());
        assert_eq!(plan.source_date_epoch, 1_764_900_000);
        assert!(!plan.authenticode);
    }

    #[test]
    fn the_app_env_is_what_the_app_compiles_in_and_each_value_passes_its_checks() {
        let pair = KeyPair::generate_unencrypted_keypair().unwrap();
        let web = manifest("0.1.0", WEB_MIN_HUB);
        let root = repo("0.2.0-beta.1");
        let upper = "AB".repeat(32);
        let mut input = inputs("v0.2.0-beta.1", &pair.pk, &web);
        input.web_origin = "https://WEB.example.invalid/";
        input.image_sha256 = &upper;
        let plan = make_plan(&input, root.path()).unwrap();
        let env = plan.app_env().unwrap();
        let names: Vec<&str> = env.iter().map(|(name, _)| *name).collect();
        assert_eq!(
            names,
            [
                "P2PC_UPDATER_PUBKEY",
                "P2PC_UPDATE_ENDPOINT",
                "P2PC_RELEASE_PUBKEY",
                "P2PC_TEMPLATES_ENDPOINT",
                "P2PC_WEB_ORIGIN",
                "P2PC_WEB_VERSION",
                "P2PC_NODE_IMAGE_VERSION",
                "P2PC_NODE_IMAGE_MIN_SERVER_VERSION",
                "P2PC_NODE_IMAGE_URL",
                "P2PC_NODE_IMAGE_SHA256",
            ]
        );
        let value = |name: &str| env.iter().find(|(n, _)| *n == name).unwrap().1.clone();
        for (name, value) in &env {
            assert!(
                !value.is_empty() && !value.contains(['\n', '\r']) && value.trim() == value,
                "{name}={value:?}"
            );
        }

        // The updater key: base64 of the `.pub` text (Tauri's plugin and `UpdaterKey::parse`).
        let pub_text = String::from_utf8(BASE64.decode(value("P2PC_UPDATER_PUBKEY").as_bytes()).unwrap()).unwrap();
        let updater = PublicKeyBox::from_string(&pub_text).unwrap().into_public_key().unwrap();
        assert_eq!(updater.to_base64(), pair.pk.to_base64());
        // The release key: minisign's one-line base64 (`ReleaseKey::parse`, the hub's build script).
        assert_eq!(value("P2PC_RELEASE_PUBKEY"), pair.pk.to_base64());
        assert_eq!(
            value("P2PC_UPDATE_ENDPOINT"),
            format!("{BASE}/channel-beta/latest.json")
        );
        assert_eq!(
            value("P2PC_TEMPLATES_ENDPOINT"),
            format!("{BASE}/channel-beta/templates-latest.json")
        );
        // The origin as the app normalizes it.
        assert_eq!(value("P2PC_WEB_ORIGIN"), "https://web.example.invalid");
        assert_eq!(value("P2PC_WEB_VERSION"), "0.1.0");
        assert_eq!(value("P2PC_NODE_IMAGE_VERSION"), "0.3.0");
        assert_eq!(value("P2PC_NODE_IMAGE_MIN_SERVER_VERSION"), "0.2.0-beta.1");
        // The pin, as `compiled_image_pin` builds it; the digest in lowercase.
        assert_eq!(value("P2PC_NODE_IMAGE_SHA256"), "ab".repeat(32));
        p2pc_wsl::image::ImagePin::new(value("P2PC_NODE_IMAGE_URL"), &value("P2PC_NODE_IMAGE_SHA256")).unwrap();
    }

    #[test]
    fn a_stable_release_needs_an_authenticode_signed_installer() {
        let pair = KeyPair::generate_unencrypted_keypair().unwrap();
        let web = manifest("0.1.0", WEB_MIN_HUB);
        let root = repo("0.2.0");
        let mut input = inputs("v0.2.0", &pair.pk, &web);
        assert!(matches!(
            make_plan(&input, root.path()),
            Err(PlanError::StableNeedsAuthenticode(_))
        ));
        input.authenticode = true;
        let plan = make_plan(&input, root.path()).unwrap();
        assert_eq!(plan.channel, Channel::Stable);
        assert_eq!(plan.update_endpoint, format!("{BASE}/channel-stable/latest.json"));
        assert!(plan.authenticode);
    }

    #[test]
    fn the_repositorys_versions_must_be_the_tags() {
        let pair = KeyPair::generate_unencrypted_keypair().unwrap();
        let web = manifest("0.1.0", WEB_MIN_HUB);
        let root = repo("0.1.0");
        assert!(matches!(
            make_plan(&inputs("v0.2.0-beta.1", &pair.pk, &web), root.path()),
            Err(PlanError::Version(VersionError::Mismatch { .. }))
        ));
    }

    #[test]
    fn the_image_is_the_version_the_repository_tracks() {
        let pair = KeyPair::generate_unencrypted_keypair().unwrap();
        let web = manifest("0.1.0", WEB_MIN_HUB);
        let root = repo("0.2.0-beta.1");
        // The release tracks 0.3.1, and the image was built without `--version`, at the image builder's default.
        set_image_version(root.path(), "0.3.1");
        let err = make_plan(&inputs("v0.2.0-beta.1", &pair.pk, &web), root.path()).unwrap_err();
        assert!(
            matches!(&err, PlanError::ImageNotTracked { image, tracked }
                if image == "p2pc-node-0.3.0.tar.gz" && *tracked == v("0.3.1")),
            "{err}"
        );
        assert!(err.to_string().contains("deploy/wsl/image-version"), "{err}");

        let plan = make_plan(
            &PlanInputs {
                image_file: "p2pc-node-0.3.1.tar.gz",
                ..inputs("v0.2.0-beta.1", &pair.pk, &web)
            },
            root.path(),
        )
        .unwrap();
        assert_eq!(plan.image.version, v("0.3.1"));

        std::fs::remove_file(root.path().join(crate::version::IMAGE_VERSION_FILE)).unwrap();
        assert!(matches!(
            make_plan(&inputs("v0.2.0-beta.1", &pair.pk, &web), root.path()),
            Err(PlanError::Version(VersionError::Unreadable { .. }))
        ));
    }

    #[test]
    fn inputs_the_app_would_not_use_are_refused() {
        let pair = KeyPair::generate_unencrypted_keypair().unwrap();
        let web = manifest("0.1.0", WEB_MIN_HUB);
        let root = repo("0.2.0-beta.1");
        let base = inputs("v0.2.0-beta.1", &pair.pk, &web);
        let refused = |input: PlanInputs<'_>| make_plan(&input, root.path()).unwrap_err();

        for bad in [
            "http://releases.example.invalid/download",
            "https://releases.example.invalid/download?x=1",
            "https://user@releases.example.invalid/download",
            "releases.example.invalid/download",
            "https://releases.example.invalid/download#top",
        ] {
            let err = refused(PlanInputs {
                download_base: bad,
                ..base
            });
            assert!(matches!(err, PlanError::BadDownloadBase(_)), "{bad}: {err}");
        }
        for bad in [
            "http://web.example.invalid",
            "https://web.example.invalid/app",
            "https://web.example.invalid?x=1",
            "",
        ] {
            let err = refused(PlanInputs {
                web_origin: bad,
                ..base
            });
            assert!(matches!(err, PlanError::BadOrigin(_)), "{bad}: {err}");
        }
        for bad in [
            "p2pc-node-0.3.0-beta.1.tar.gz",
            "p2pc-node-0.3.tar.gz",
            "node.tar.gz",
            "p2pc-node-0.3.0.tar",
            "../p2pc-node-0.3.0.tar.gz",
        ] {
            let err = refused(PlanInputs {
                image_file: bad,
                ..base
            });
            assert!(matches!(err, PlanError::BadImageName(_)), "{bad}: {err}");
        }
        for bad in ["", "xyz", &"a".repeat(63), &"g".repeat(64)] {
            let err = refused(PlanInputs {
                image_sha256: bad,
                ..base
            });
            assert!(matches!(err, PlanError::BadImagePin(_)), "{bad}: {err}");
        }
        let newer_hub = manifest("0.1.0", "0.3.0");
        let err = refused(PlanInputs {
            web_manifest: &newer_hub,
            ..base
        });
        assert!(matches!(err, PlanError::WebNeedsNewerHub { .. }), "{err}");
        let err = refused(PlanInputs {
            web_manifest: b"{}",
            ..base
        });
        assert!(matches!(err, PlanError::WebManifest(_)), "{err}");
    }

    #[test]
    fn a_web_build_that_accepts_an_h1_hub_is_refused() {
        let pair = KeyPair::generate_unencrypted_keypair().unwrap();
        let root = repo("0.2.0-beta.1");
        // An H1 hub (0.1.x) has no `p2pc/device/1`: a web build whose floor lets one in is not an H2 build (§14.3).
        for floor in ["0.1.0", "0.1.9", "0.1.99-rc.1", "0.0.1"] {
            let web = manifest("0.2.0", floor);
            let err = make_plan(&inputs("v0.2.0-beta.1", &pair.pk, &web), root.path()).unwrap_err();
            assert!(
                matches!(&err, PlanError::WebAcceptsH1Hub { min_hub_version } if *min_hub_version == v(floor)),
                "{floor}: {err}"
            );
            assert!(err.to_string().contains("apps/web/package.json"), "{err}");
        }
        // The first H2 hub, its pre-releases included: the beta's hubs are 0.2.0-beta.N.
        for floor in [WEB_MIN_HUB, "0.2.0-beta.1", "0.2.0-alpha"] {
            let web = manifest("0.2.0", floor);
            let plan = make_plan(&inputs("v0.2.0-beta.1", &pair.pk, &web), root.path()).unwrap();
            assert_eq!(plan.web.min_hub_version, v(floor));
        }
        // The repository's own web build passes: its floor is the first H2 hub.
        assert_eq!(repository_web_floor(), WEB_MIN_HUB);

        // plan.json changed by hand to an H1 floor is refused too.
        let web = manifest("0.2.0", WEB_MIN_HUB);
        let plan = make_plan(&inputs("v0.2.0-beta.1", &pair.pk, &web), root.path()).unwrap();
        let text = String::from_utf8(plan.to_json().unwrap()).unwrap();
        let tampered = text.replace(
            &format!("\"min_hub_version\": \"{WEB_MIN_HUB}\""),
            "\"min_hub_version\": \"0.1.0\"",
        );
        assert_ne!(tampered, text);
        assert!(matches!(
            Plan::from_json(tampered.as_bytes()),
            Err(PlanError::WebAcceptsH1Hub { .. })
        ));
    }

    /// `p2pc.minHubVersion` in the repository's `apps/web/package.json`.
    fn repository_web_floor() -> String {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../apps/web/package.json");
        let package: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        package["p2pc"]["minHubVersion"].as_str().unwrap().to_owned()
    }

    #[test]
    fn a_plan_reads_back_as_it_was_written() {
        let pair = KeyPair::generate_unencrypted_keypair().unwrap();
        let web = manifest("0.1.0", WEB_MIN_HUB);
        let root = repo("0.2.0-beta.1");
        let plan = make_plan(&inputs("v0.2.0-beta.1", &pair.pk, &web), root.path()).unwrap();
        let json = plan.to_json().unwrap();
        assert!(json.ends_with(b"}\n"));
        assert_eq!(Plan::from_json(&json).unwrap(), plan);

        // A value changed by hand is checked again.
        let text = String::from_utf8(json).unwrap();
        let tampered = text.replace(
            &format!("{BASE}/channel-beta/latest.json"),
            "http://x.example.invalid/l.json",
        );
        assert!(Plan::from_json(tampered.as_bytes()).is_err());
        let extra = text.replacen('{', "{\n  \"extra\": 1,", 1);
        assert!(Plan::from_json(extra.as_bytes()).is_err());
    }
}
