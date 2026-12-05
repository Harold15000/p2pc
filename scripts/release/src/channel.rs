// SPDX-License-Identifier: Apache-2.0

//! A channel's files on GitHub Releases (H2 §14.1): `latest.json`, in the format of Tauri's updater, and
//! `templates-latest.json`, which names the current template bundle. Neither is signed: the installer and the bundle
//! are, and the app checks those signatures (and the version inside them) before it trusts what these files name.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::plan::Plan;

/// The `platforms` keys `latest.json` carries for the Windows installer. Tauri's plugin looks up
/// `<os>-<arch>-<installer>` first, then `<os>-<arch>`; both name the same NSIS installer.
pub const PLATFORM_KEYS: [&str; 2] = ["windows-x86_64-nsis", "windows-x86_64"];

/// The largest `templates-latest.json` the app reads (`MAX_LATEST_BYTES` in `update/templates.rs`).
pub const MAX_TEMPLATES_LATEST_BYTES: usize = 64 * 1024;
/// The largest `latest.json` this pipeline reads back.
pub const MAX_LATEST_BYTES: usize = 64 * 1024;

/// One platform's installer in `latest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Platform {
    /// The base64 updater signature (the `.sig` file's text).
    pub signature: String,
    pub url: String,
}

/// `latest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LatestJson {
    pub version: String,
    /// RFC 3339.
    pub pub_date: String,
    pub platforms: BTreeMap<String, Platform>,
}

/// `templates-latest.json`: the signature is at `<url>.minisig`, where the app looks for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TemplatesLatest {
    pub bundle_version: u64,
    pub url: String,
}

/// Why a channel file could not be written or read.
#[derive(Debug, thiserror::Error)]
pub enum ChannelError {
    #[error("{0}")]
    Json(String),
    #[error("the commit time {0} is not a date")]
    BadTime(i64),
    #[error("latest.json names no Windows installer (platforms {0:?})")]
    NoInstaller(Vec<String>),
}

/// The channel's `latest.json` for a plan's installer and its updater signature. `pub_date` is the release commit's
/// time, so that signing twice gives the same file.
pub fn latest_json(plan: &Plan, signature: &str) -> Result<LatestJson, ChannelError> {
    let date = time::OffsetDateTime::from_unix_timestamp(plan.source_date_epoch)
        .ok()
        .and_then(|t| t.format(&time::format_description::well_known::Rfc3339).ok())
        .ok_or(ChannelError::BadTime(plan.source_date_epoch))?;
    let installer = Platform {
        signature: signature.to_owned(),
        url: plan.asset_url(&plan.installer),
    };
    Ok(LatestJson {
        version: plan.version.to_string(),
        pub_date: date,
        platforms: PLATFORM_KEYS
            .iter()
            .map(|key| ((*key).to_owned(), installer.clone()))
            .collect(),
    })
}

/// The channel's `templates-latest.json` for this release's bundle.
#[must_use]
pub fn templates_latest(plan: &Plan, bundle_version: u64) -> TemplatesLatest {
    TemplatesLatest {
        bundle_version,
        url: plan.asset_url(crate::plan::TEMPLATES_JSON),
    }
}

impl LatestJson {
    /// The installer Tauri's plugin picks for a Windows NSIS app.
    pub fn windows_installer(&self) -> Result<&Platform, ChannelError> {
        PLATFORM_KEYS
            .iter()
            .find_map(|key| self.platforms.get(*key))
            .ok_or_else(|| ChannelError::NoInstaller(self.platforms.keys().cloned().collect()))
    }
}

/// A channel file's bytes: two-space indents and a final newline.
pub fn to_json<T: Serialize>(value: &T) -> Result<Vec<u8>, ChannelError> {
    let mut bytes = serde_json::to_vec_pretty(value).map_err(|e| ChannelError::Json(e.to_string()))?;
    bytes.push(b'\n');
    Ok(bytes)
}

/// Reads a channel file.
pub fn from_json<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T, ChannelError> {
    serde_json::from_slice(bytes).map_err(|e| ChannelError::Json(e.to_string()))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use minisign::KeyPair;

    use super::*;
    use crate::plan::tests::{BASE, WEB_MIN_HUB, inputs, manifest, repo};
    use crate::plan::{TEMPLATES_LATEST_JSON, make_plan};

    fn plan() -> Plan {
        let pair = KeyPair::generate_unencrypted_keypair().unwrap();
        let web = manifest("0.1.0", WEB_MIN_HUB);
        let root = repo("0.2.0-beta.1");
        make_plan(&inputs("v0.2.0-beta.1", &pair.pk, &web), root.path()).unwrap()
    }

    #[test]
    fn latest_json_is_tauris_format_with_both_windows_keys() {
        let plan = plan();
        let latest = latest_json(&plan, "c2lnbmF0dXJl").unwrap();
        let text = String::from_utf8(to_json(&latest).unwrap()).unwrap();
        let url = format!("{BASE}/v0.2.0-beta.1/P2PC_0.2.0-beta.1_x64-setup.exe");
        assert_eq!(
            text,
            format!(
                "{{\n  \"version\": \"0.2.0-beta.1\",\n  \"pub_date\": \"2025-12-05T02:00:00Z\",\n  \"platforms\": {{\n    \
                 \"windows-x86_64\": {{\n      \"signature\": \"c2lnbmF0dXJl\",\n      \"url\": \"{url}\"\n    }},\n    \
                 \"windows-x86_64-nsis\": {{\n      \"signature\": \"c2lnbmF0dXJl\",\n      \"url\": \"{url}\"\n    \
                 }}\n  }}\n}}\n"
            )
        );
        let back: LatestJson = from_json(text.as_bytes()).unwrap();
        assert_eq!(back, latest);
        assert_eq!(back.windows_installer().unwrap().url, url);
    }

    #[test]
    fn the_updater_prefers_the_nsis_key_and_needs_one_of_the_two() {
        let mut latest = latest_json(&plan(), "c2ln").unwrap();
        latest.platforms.get_mut("windows-x86_64-nsis").unwrap().url = "https://a.example.invalid/nsis.exe".to_owned();
        assert_eq!(
            latest.windows_installer().unwrap().url,
            "https://a.example.invalid/nsis.exe"
        );
        latest.platforms.remove("windows-x86_64-nsis");
        assert!(latest.windows_installer().is_ok());
        latest.platforms.remove("windows-x86_64");
        assert!(matches!(latest.windows_installer(), Err(ChannelError::NoInstaller(_))));
    }

    #[test]
    fn templates_latest_names_this_releases_bundle_whose_signature_is_beside_it() {
        let plan = plan();
        let latest = templates_latest(&plan, 7);
        assert_eq!(
            latest,
            TemplatesLatest {
                bundle_version: 7,
                url: format!("{BASE}/v0.2.0-beta.1/templates.json"),
            }
        );
        // The app fetches the signature at `<url>.minisig` when no `signature_url` is named.
        assert_eq!(
            format!("{}.minisig", latest.url),
            plan.asset_url("templates.json.minisig")
        );
        let bytes = to_json(&latest).unwrap();
        assert!(bytes.len() <= MAX_TEMPLATES_LATEST_BYTES);
        assert_eq!(
            String::from_utf8(bytes).unwrap(),
            format!("{{\n  \"bundle_version\": 7,\n  \"url\": \"{BASE}/v0.2.0-beta.1/templates.json\"\n}}\n")
        );
        assert_eq!(plan.channel_url(TEMPLATES_LATEST_JSON), plan.templates_endpoint);
    }
}
