// SPDX-License-Identifier: Apache-2.0

//! A release's version, tag and channel (H2 §14.1).
//!
//! A release is one tag, `v<version>`, and one version: the workspace's (`scripts/release.sh` builds the hub, the agent
//! and the CLI with it) and the desktop app's (`apps/desktop/src-tauri`, its own workspace). Both must be the tag's, so
//! the version the updater signs is the version the installed app reports.
//!
//! The channel follows from the version: one with a pre-release part (`0.2.0-beta.1`) goes to `beta`, one without to
//! `stable`. A public release requires Authenticode signing (§14.4), so [`crate::plan`] refuses `stable` while the
//! installer is not code-signed.

use std::fmt;
use std::path::Path;

use semver::Version;
use serde::{Deserialize, Serialize};

/// An update channel: each has its own `latest.json` and `templates-latest.json` (§14.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Channel {
    Beta,
    Stable,
}

impl Channel {
    /// The channel of a version: `beta` with a pre-release part, `stable` without.
    #[must_use]
    pub fn of(version: &Version) -> Self {
        if version.pre.is_empty() {
            Self::Stable
        } else {
            Self::Beta
        }
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Beta => "beta",
            Self::Stable => "stable",
        }
    }

    /// The tag of the GitHub release that holds the channel's `latest.json` and `templates-latest.json`, replaced at
    /// every release of the channel.
    #[must_use]
    pub fn pointer_tag(self) -> String {
        format!("channel-{}", self.as_str())
    }
}

impl fmt::Display for Channel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why a tag or the repository's versions do not make a release.
#[derive(Debug, thiserror::Error)]
pub enum VersionError {
    #[error("{0:?} is not a release tag: it must be `v` and a semantic version without build metadata (v0.2.0-beta.1)")]
    BadTag(String),
    #[error(
        "{file} says version {found}, but the tag is v{tag}: set {file} to {tag} (and its Cargo.lock) before tagging"
    )]
    Mismatch { file: String, found: String, tag: Version },
    #[error("cannot read {file}: {reason}")]
    Unreadable { file: String, reason: String },
    #[error("{file} must hold one version, MAJOR.MINOR.PATCH, and a newline; it starts with {found:?}")]
    BadImageVersion { file: String, found: String },
}

/// The version of a release tag.
pub fn from_tag(tag: &str) -> Result<Version, VersionError> {
    let bad = || VersionError::BadTag(tag.to_owned());
    let text = tag.strip_prefix('v').ok_or_else(bad)?;
    let version = Version::parse(text).map_err(|_| bad())?;
    // Build metadata does not order versions (semver), and the tag must read back as exactly this version.
    if !version.build.is_empty() || version.to_string() != text {
        return Err(bad());
    }
    Ok(version)
}

/// The workspace manifest: `[workspace.package] version`.
pub const WORKSPACE_MANIFEST: &str = "Cargo.toml";
/// The desktop app's manifest: `[package] version`.
pub const APP_MANIFEST: &str = "apps/desktop/src-tauri/Cargo.toml";
/// The desktop app's Tauri configuration: a `version` there would override the crate's.
pub const TAURI_CONF: &str = "apps/desktop/src-tauri/tauri.conf.json";
/// The version of the node image a release builds (`deploy/wsl/build-rootfs.sh --version`). The app keeps a distro
/// whose version is the one it pins (`update/distro.rs`, §14.2), and every release builds its image with its own agent
/// and hub: every release raises this version.
pub const IMAGE_VERSION_FILE: &str = "deploy/wsl/image-version";
/// The largest manifest read.
const MAX_MANIFEST_BYTES: u64 = 1 << 20;

fn read_text(root: &Path, file: &str) -> Result<String, VersionError> {
    let unreadable = |reason: String| VersionError::Unreadable {
        file: file.to_owned(),
        reason,
    };
    let path = root.join(file);
    let len = std::fs::metadata(&path).map_err(|e| unreadable(e.to_string()))?.len();
    if len > MAX_MANIFEST_BYTES {
        return Err(unreadable(format!("over {MAX_MANIFEST_BYTES} bytes")));
    }
    std::fs::read_to_string(&path).map_err(|e| unreadable(e.to_string()))
}

/// The string at `path` (a list of keys) in a TOML document.
fn toml_version(root: &Path, file: &str, path: &[&str]) -> Result<String, VersionError> {
    let doc: toml::Table = read_text(root, file)?
        .parse()
        .map_err(|e: toml::de::Error| VersionError::Unreadable {
            file: file.to_owned(),
            reason: e.to_string(),
        })?;
    let mut value = None;
    let mut table = &doc;
    for (i, key) in path.iter().enumerate() {
        let item = table.get(*key);
        if i + 1 == path.len() {
            value = item.and_then(toml::Value::as_str);
        } else {
            match item.and_then(toml::Value::as_table) {
                Some(t) => table = t,
                None => break,
            }
        }
    }
    value.map(str::to_owned).ok_or_else(|| VersionError::Unreadable {
        file: file.to_owned(),
        reason: format!("no {} string", path.join(".")),
    })
}

fn same(file: &str, found: &str, version: &Version) -> Result<(), VersionError> {
    if Version::parse(found).is_ok_and(|v| &v == version) {
        Ok(())
    } else {
        Err(VersionError::Mismatch {
            file: file.to_owned(),
            found: found.to_owned(),
            tag: version.clone(),
        })
    }
}

/// Checks that the workspace, the desktop app and (when it names one) its Tauri configuration carry `version`.
pub fn check_repository(root: &Path, version: &Version) -> Result<(), VersionError> {
    let workspace = toml_version(root, WORKSPACE_MANIFEST, &["workspace", "package", "version"])?;
    same(WORKSPACE_MANIFEST, &workspace, version)?;
    let app = toml_version(root, APP_MANIFEST, &["package", "version"])?;
    same(APP_MANIFEST, &app, version)?;
    let conf: serde_json::Value =
        serde_json::from_str(&read_text(root, TAURI_CONF)?).map_err(|e| VersionError::Unreadable {
            file: TAURI_CONF.to_owned(),
            reason: e.to_string(),
        })?;
    match conf.get("version") {
        None => Ok(()),
        Some(serde_json::Value::String(found)) => same(TAURI_CONF, found, version),
        Some(other) => same(TAURI_CONF, &other.to_string(), version),
    }
}

/// The node image version the repository tracks ([`IMAGE_VERSION_FILE`]): `MAJOR.MINOR.PATCH`, as the image's file name
/// carries it.
pub fn tracked_image_version(root: &Path) -> Result<Version, VersionError> {
    let text = read_text(root, IMAGE_VERSION_FILE)?;
    let line = text.strip_suffix('\n').unwrap_or(&text);
    Version::parse(line)
        .ok()
        .filter(|v| v.pre.is_empty() && v.build.is_empty() && v.to_string() == line)
        .ok_or_else(|| VersionError::BadImageVersion {
            file: IMAGE_VERSION_FILE.to_owned(),
            found: text.chars().take(32).collect(),
        })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    fn v(text: &str) -> Version {
        Version::parse(text).unwrap()
    }

    #[test]
    fn a_tag_is_v_and_a_semantic_version() {
        assert_eq!(from_tag("v0.2.0-beta.1").unwrap(), v("0.2.0-beta.1"));
        assert_eq!(from_tag("v1.0.0").unwrap(), v("1.0.0"));
        for bad in [
            "0.2.0",
            "v0.2",
            "v0.2.0+build.5",
            "vx",
            "",
            "v",
            " v0.2.0",
            "v0.2.0\n",
            "refs/tags/v0.2.0",
        ] {
            assert!(matches!(from_tag(bad), Err(VersionError::BadTag(_))), "{bad:?}");
        }
    }

    #[test]
    fn a_pre_release_goes_to_beta_and_a_release_to_stable() {
        assert_eq!(Channel::of(&v("0.2.0-beta.1")), Channel::Beta);
        assert_eq!(Channel::of(&v("0.2.0-rc.1")), Channel::Beta);
        assert_eq!(Channel::of(&v("0.2.0")), Channel::Stable);
        assert_eq!(Channel::Beta.pointer_tag(), "channel-beta");
        assert_eq!(Channel::Stable.pointer_tag(), "channel-stable");
    }

    fn repo(workspace: &str, app: &str, tauri_conf: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(
            root.join("Cargo.toml"),
            format!("[workspace]\nmembers = []\n\n[workspace.package]\nversion = \"{workspace}\"\n"),
        )
        .unwrap();
        std::fs::create_dir_all(root.join("apps/desktop/src-tauri")).unwrap();
        std::fs::write(
            root.join("apps/desktop/src-tauri/Cargo.toml"),
            format!("[package]\nname = \"p2pc-desktop\"\nversion = \"{app}\"\n"),
        )
        .unwrap();
        std::fs::write(root.join(TAURI_CONF), tauri_conf).unwrap();
        dir
    }

    #[test]
    fn the_workspace_and_the_app_must_carry_the_tags_version() {
        let ok = repo("0.2.0-beta.1", "0.2.0-beta.1", "{\"productName\":\"P2PC\"}");
        check_repository(ok.path(), &v("0.2.0-beta.1")).unwrap();

        let workspace = repo("0.1.0", "0.2.0-beta.1", "{}");
        let err = check_repository(workspace.path(), &v("0.2.0-beta.1")).unwrap_err();
        assert!(
            matches!(&err, VersionError::Mismatch { file, found, .. } if file == "Cargo.toml" && found == "0.1.0"),
            "{err}"
        );

        let app = repo("0.2.0-beta.1", "0.2.0-beta.2", "{}");
        let err = check_repository(app.path(), &v("0.2.0-beta.1")).unwrap_err();
        assert!(
            matches!(&err, VersionError::Mismatch { file, .. } if file == "apps/desktop/src-tauri/Cargo.toml"),
            "{err}"
        );

        let conf = repo("0.2.0-beta.1", "0.2.0-beta.1", "{\"version\":\"0.1.0\"}");
        let err = check_repository(conf.path(), &v("0.2.0-beta.1")).unwrap_err();
        assert!(
            matches!(&err, VersionError::Mismatch { file, .. } if file == TAURI_CONF),
            "{err}"
        );
    }

    #[test]
    fn the_tracked_node_image_version_is_one_plain_version_on_one_line() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let err = tracked_image_version(root).unwrap_err();
        assert!(
            matches!(&err, VersionError::Unreadable { file, .. } if file == IMAGE_VERSION_FILE),
            "{err}"
        );

        std::fs::create_dir_all(root.join("deploy/wsl")).unwrap();
        for (text, version) in [("0.3.0\n", "0.3.0"), ("12.0.7", "12.0.7")] {
            std::fs::write(root.join(IMAGE_VERSION_FILE), text).unwrap();
            assert_eq!(tracked_image_version(root).unwrap(), v(version), "{text:?}");
        }
        // As the image's file name takes it (`plan::image_version`): no pre-release, no build, nothing else.
        for text in [
            "",
            "\n",
            "0.3\n",
            "v0.3.0\n",
            "0.3.0-beta.1\n",
            "0.3.0+1\n",
            " 0.3.0\n",
            "0.3.0\r\n",
            "0.3.0\n\n",
            "0.3.0\n0.3.1\n",
            "00.3.0\n",
        ] {
            std::fs::write(root.join(IMAGE_VERSION_FILE), text).unwrap();
            let err = tracked_image_version(root).unwrap_err();
            assert!(
                matches!(&err, VersionError::BadImageVersion { file, .. } if file == IMAGE_VERSION_FILE),
                "{text:?}: {err}"
            );
        }
    }

    #[test]
    fn a_missing_version_file_is_named() {
        let dir = tempfile::tempdir().unwrap();
        let err = check_repository(dir.path(), &v("0.2.0")).unwrap_err();
        assert!(
            matches!(&err, VersionError::Unreadable { file, .. } if file == "Cargo.toml"),
            "{err}"
        );
    }
}
