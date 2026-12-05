// SPDX-License-Identifier: Apache-2.0

//! Signing a staged release with the release key (`sign`), on the release manager's machine (spec §5.1: the private
//! half stays offline with the release manager).
//!
//! Before anything is signed, the release directory must be exactly what was staged ([`Release::load`]) and the key
//! must be the one the release's app compiles in. Then the key signs, each with its own trusted comment:
//!
//! - the installer, for Tauri's updater (`<installer>.sig`; `version:` in the trusted comment, §14.1);
//! - the web build's `web-manifest.json` (`web-manifest.json.minisig`, beside the build and among the assets, §9.6);
//! - the template bundle (`templates.json.minisig`, §7.6);
//!
//! and the channel's `latest.json` and `templates-latest.json` are written. The installer's trusted comment carries the
//! release commit's time, not the signing time, so signing a staged release again signs the same statements (minisign's
//! signatures themselves are randomized). Last, the signed release is verified as the app and the hub will verify it
//! ([`crate::verify`]).

use std::fs;
use std::path::Path;

use minisign::{PublicKey, SecretKey};
use web_manifest::manifest::{MANIFEST_PATH, SIGNATURE_PATH};

use crate::channel::{ChannelError, latest_json, templates_latest, to_json};
use crate::plan::{LATEST_JSON, TEMPLATES_JSON, TEMPLATES_LATEST_JSON};
use crate::staging::{ASSETS, CHANNEL, Release, StageError, WEB, signature_names, write_sums};
use crate::updater::sign_artifact;
use crate::verify::{Verified, VerifyError, verify_release};

/// Why a release was not signed.
#[derive(Debug, thiserror::Error)]
pub enum SignError {
    #[error(transparent)]
    Stage(#[from] StageError),
    #[error("the release is signed already: sign a newly staged copy")]
    AlreadySigned,
    #[error(
        "this is not the release key the app of this release compiles in (it trusts {expected}, this key is \
         {found}): a dry-run key, or the wrong file?"
    )]
    WrongKey { expected: String, found: String },
    #[error("the installer: {0}")]
    Installer(#[from] crate::updater::SignError),
    #[error("the web build: {0}")]
    Web(#[from] web_manifest::sign::SignError),
    #[error("the template bundle: {0}")]
    Templates(#[from] templates_bundle::sign::SignError),
    #[error(transparent)]
    Channel(#[from] ChannelError),
    #[error("the signed release does not verify: {0}")]
    Verify(#[from] VerifyError),
    #[error("{0}")]
    Io(String),
}

fn read(path: &Path) -> Result<Vec<u8>, SignError> {
    fs::read(path).map_err(|e| SignError::Io(format!("{}: {e}", path.display())))
}

fn write(path: &Path, bytes: &[u8]) -> Result<(), SignError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| SignError::Io(format!("{}: {e}", parent.display())))?;
    }
    fs::write(path, bytes).map_err(|e| SignError::Io(format!("{}: {e}", path.display())))
}

/// Signs the release staged in `dir` with `key`; returns what was verified afterwards.
pub fn sign_release(dir: &Path, key: &SecretKey) -> Result<Verified, SignError> {
    let mut release = Release::load(dir)?;
    let plan = release.plan.clone();
    let signed_names = signature_names(&plan);
    if dir.join(CHANNEL).exists()
        || signed_names
            .iter()
            .any(|name| release.files.contains_key(&format!("{ASSETS}/{name}")))
    {
        return Err(SignError::AlreadySigned);
    }
    let public = PublicKey::from_secret_key(key).map_err(|e| SignError::Io(format!("the secret key: {e}")))?;
    if public.to_base64() != plan.release_public_key {
        return Err(SignError::WrongKey {
            expected: plan.release_public_key.clone(),
            found: public.to_base64(),
        });
    }

    // Everything is signed before anything is written.
    let assets = dir.join(ASSETS);
    let installer = read(&assets.join(&plan.installer))?;
    let installer_sig = sign_artifact(key, &installer, &plan.installer, &plan.version, plan.source_date_epoch)?;
    let web_sig = web_manifest::sign::sign_build(&dir.join(WEB), key)?;
    let bundle = read(&assets.join(TEMPLATES_JSON))?;
    let bundle_sig = templates_bundle::sign::sign_bundle(&bundle, key)?;
    let latest = to_json(&latest_json(&plan, &installer_sig)?)?;
    let templates = to_json(&templates_latest(&plan, release.templates.bundle_version))?;

    let [installer_sig_name, bundle_sig_name, web_sig_name] = &signed_names;
    write(&assets.join(installer_sig_name), installer_sig.as_bytes())?;
    write(&assets.join(bundle_sig_name), bundle_sig.as_bytes())?;
    write(&assets.join(web_sig_name), web_sig.as_bytes())?;
    write(&dir.join(WEB).join(SIGNATURE_PATH), web_sig.as_bytes())?;
    write(&dir.join(CHANNEL).join(LATEST_JSON), &latest)?;
    write(&dir.join(CHANNEL).join(TEMPLATES_LATEST_JSON), &templates)?;
    debug_assert_eq!(web_sig_name, SIGNATURE_PATH);
    debug_assert!(dir.join(WEB).join(MANIFEST_PATH).is_file());
    write_sums(dir)?;
    release.rehash(dir)?;
    release.write(dir)?;
    Ok(verify_release(dir, Some(&public))?)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use minisign::KeyPair;
    use web_manifest::manifest::sha256_hex;

    use super::*;
    use crate::channel::{LatestJson, TemplatesLatest, from_json};
    use crate::staging::SHA256SUMS;
    use crate::staging::tests::Fixture;

    #[test]
    fn signing_writes_the_signatures_and_the_channel_files() {
        let f = Fixture::new();
        let (dir, _) = f.staged("staging");
        let verified = sign_release(&dir, &f.key.sk).unwrap();
        assert_eq!(verified.version, f.plan.version);
        assert_eq!(verified.bundle_version, 1);

        let installer_sig = fs::read_to_string(dir.join("assets/P2PC_0.2.0-beta.1_x64-setup.exe.sig")).unwrap();
        let latest: LatestJson = from_json(&fs::read(dir.join("channel/latest.json")).unwrap()).unwrap();
        assert_eq!(latest.version, "0.2.0-beta.1");
        for platform in latest.platforms.values() {
            assert_eq!(platform.signature, installer_sig);
        }
        let templates: TemplatesLatest =
            from_json(&fs::read(dir.join("channel/templates-latest.json")).unwrap()).unwrap();
        assert_eq!(templates.url, f.plan.asset_url("templates.json"));
        assert!(dir.join("assets/templates.json.minisig").is_file());
        assert_eq!(
            fs::read(dir.join("web/web-manifest.json.minisig")).unwrap(),
            fs::read(dir.join("assets/web-manifest.json.minisig")).unwrap()
        );

        // SHA256SUMS and release.json cover the new files too.
        let sums = fs::read_to_string(dir.join("assets").join(SHA256SUMS)).unwrap();
        let sig_line = format!(
            "{}  P2PC_0.2.0-beta.1_x64-setup.exe.sig",
            sha256_hex(installer_sig.as_bytes())
        );
        assert!(sums.lines().any(|l| l == sig_line), "{sums}");
        let release = Release::load(&dir).unwrap();
        assert!(release.files.contains_key("channel/latest.json"));
        assert!(release.files.contains_key("web/web-manifest.json.minisig"));
    }

    /// The trusted comment of a minisign signature text.
    fn trusted_comment(text: &str) -> String {
        text.lines()
            .find_map(|l| l.strip_prefix("trusted comment: "))
            .unwrap()
            .to_owned()
    }

    #[test]
    fn signing_the_same_release_twice_signs_the_same_statements() {
        let f = Fixture::new();
        let (one, _) = f.staged("one");
        let (two, _) = f.staged("two");
        sign_release(&one, &f.key.sk).unwrap();
        sign_release(&two, &f.key.sk).unwrap();
        let a = Release::load(&one).unwrap().files;
        let b = Release::load(&two).unwrap().files;
        assert_eq!(a.keys().collect::<Vec<_>>(), b.keys().collect::<Vec<_>>());

        // minisign's signatures are randomized: they and the files that carry them differ, nothing else does.
        let carries_a_signature = |p: &str| {
            p.ends_with(".sig") || p.ends_with(".minisig") || p == "channel/latest.json" || p == "assets/SHA256SUMS"
        };
        for (path, sha) in &a {
            if !carries_a_signature(path) {
                assert_eq!(Some(sha), b.get(path), "{path}");
            }
        }
        let installer_sig = |dir: &Path| {
            let text = fs::read_to_string(dir.join("assets/P2PC_0.2.0-beta.1_x64-setup.exe.sig")).unwrap();
            String::from_utf8(data_encoding::BASE64.decode(text.as_bytes()).unwrap()).unwrap()
        };
        let comment = trusted_comment(&installer_sig(&one));
        assert_eq!(comment, trusted_comment(&installer_sig(&two)));
        assert_eq!(
            comment,
            format!(
                "timestamp:{}\tfile:P2PC_0.2.0-beta.1_x64-setup.exe\tversion:0.2.0-beta.1",
                f.plan.source_date_epoch
            )
        );
        for rel in ["assets/templates.json.minisig", "web/web-manifest.json.minisig"] {
            let read = |dir: &Path| trusted_comment(&fs::read_to_string(dir.join(rel)).unwrap());
            assert_eq!(read(&one), read(&two), "{rel}");
        }
    }

    #[test]
    fn a_key_other_than_the_plans_is_refused_and_nothing_is_written() {
        let f = Fixture::new();
        let (dir, staged) = f.staged("staging");
        let other = KeyPair::generate_unencrypted_keypair().unwrap();
        let err = sign_release(&dir, &other.sk).unwrap_err();
        assert!(matches!(err, SignError::WrongKey { .. }), "{err}");
        assert_eq!(Release::load(&dir).unwrap(), staged);
        assert!(!dir.join("channel").exists());
    }

    #[test]
    fn a_changed_staged_file_is_never_signed() {
        let f = Fixture::new();
        let (dir, _) = f.staged("staging");
        fs::write(dir.join("assets/P2PC_0.2.0-beta.1_x64-setup.exe"), b"another installer").unwrap();
        let err = sign_release(&dir, &f.key.sk).unwrap_err();
        assert!(matches!(err, SignError::Stage(StageError::Integrity(_))), "{err}");
        assert!(!dir.join("assets/P2PC_0.2.0-beta.1_x64-setup.exe.sig").exists());
    }

    #[test]
    fn a_signed_release_is_not_signed_again() {
        let f = Fixture::new();
        let (dir, _) = f.staged("staging");
        sign_release(&dir, &f.key.sk).unwrap();
        let signed = Release::load(&dir).unwrap();
        assert!(matches!(sign_release(&dir, &f.key.sk), Err(SignError::AlreadySigned)));
        assert_eq!(Release::load(&dir).unwrap(), signed);
    }
}
