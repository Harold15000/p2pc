// SPDX-License-Identifier: Apache-2.0

//! Verifying a signed release as its consumers will (`verify`): Tauri's updater and the app's own gate (§14.1,
//! SI-H2-15), the app's template bundle check and the hub's (§7.6, §14.1), the app's web app check (§9.6), and the
//! node image pin (§14.2). Every key is the one the release's app compiles in, decoded from the encoding it compiles in.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use data_encoding::BASE64;
use minisign::{PublicKey, PublicKeyBox};
use semver::Version;
use web_manifest::manifest::{MANIFEST_PATH, SIGNATURE_PATH, WebManifest, read_bounded, sha256_hex};

use crate::channel::{
    LatestJson, MAX_LATEST_BYTES, MAX_TEMPLATES_LATEST_BYTES, PLATFORM_KEYS, TemplatesLatest, from_json,
};
use crate::plan::{LATEST_JSON, TEMPLATES_JSON, TEMPLATES_LATEST_JSON};
use crate::staging::{ASSETS, CHANNEL, Release, SHA256SUMS, StageError, WEB, walk_files};
use crate::updater::{MAX_SIGNATURE_TEXT, verify_artifact};

/// What a verified release carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub version: Version,
    pub web_version: Version,
    pub bundle_version: u64,
    pub image_sha256: String,
}

/// Why a release did not verify.
#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
    #[error(transparent)]
    Stage(#[from] StageError),
    #[error("the release is not signed: run `sign` first")]
    NotSigned,
    #[error("the key given is not the release key the app of this release compiles in")]
    WrongKey,
    #[error("latest.json: {0}")]
    Latest(String),
    #[error("the installer's signature: {0}")]
    Installer(#[from] crate::updater::VerifyError),
    #[error("the template bundle: {0}")]
    Templates(String),
    #[error("the web build: {0}")]
    Web(String),
    #[error("the node image: {0}")]
    Image(String),
    #[error("SHA256SUMS: {0}")]
    Sums(String),
}

/// The largest signature file read (minisign's are a few hundred bytes).
const MAX_SIG_FILE: usize = 2 * MAX_SIGNATURE_TEXT;

fn read_text(path: &Path, limit: usize) -> Result<String, String> {
    let bytes = read_bounded(path, limit).map_err(|e| e.to_string())?;
    String::from_utf8(bytes).map_err(|_| format!("{} is not UTF-8", path.display()))
}

/// The keys as the app compiles them in: the updater key from `P2PC_UPDATER_PUBKEY` (base64 of the `.pub` text), the
/// release key from `P2PC_RELEASE_PUBKEY` (the one-line base64).
pub(crate) fn app_keys(release: &Release) -> Result<(PublicKey, PublicKey), VerifyError> {
    let env = release.plan.app_env().map_err(StageError::from)?;
    let value = |name: &str| {
        env.iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };
    let bad = |m: String| VerifyError::Stage(StageError::Json(m));
    let text = BASE64
        .decode(value("P2PC_UPDATER_PUBKEY").as_bytes())
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .ok_or_else(|| bad("P2PC_UPDATER_PUBKEY is not base64 of a key file".to_owned()))?;
    let updater = PublicKeyBox::from_string(&text)
        .and_then(PublicKeyBox::into_public_key)
        .map_err(|e| bad(format!("P2PC_UPDATER_PUBKEY: {e}")))?;
    let release_key =
        PublicKey::from_base64(&value("P2PC_RELEASE_PUBKEY")).map_err(|e| bad(format!("P2PC_RELEASE_PUBKEY: {e}")))?;
    Ok((updater, release_key))
}

/// `latest.json`: this release's version, both Windows keys naming the installer at its URL with its signature, which
/// the updater key verifies with the announced version inside.
fn check_latest(dir: &Path, release: &Release, updater: &PublicKey) -> Result<(), VerifyError> {
    let plan = &release.plan;
    let latest_err = |m: String| VerifyError::Latest(m);
    let bytes =
        read_bounded(&dir.join(CHANNEL).join(LATEST_JSON), MAX_LATEST_BYTES).map_err(|e| latest_err(e.to_string()))?;
    let latest: LatestJson = from_json(&bytes).map_err(|e| latest_err(e.to_string()))?;
    if latest.version != plan.version.to_string() {
        return Err(latest_err(format!(
            "it announces {:?}, the release is {}",
            latest.version, plan.version
        )));
    }
    time::OffsetDateTime::parse(&latest.pub_date, &time::format_description::well_known::Rfc3339)
        .map_err(|e| latest_err(format!("pub_date {:?}: {e}", latest.pub_date)))?;
    let installer = latest.windows_installer().map_err(|e| latest_err(e.to_string()))?;
    let keys: BTreeSet<&str> = latest.platforms.keys().map(String::as_str).collect();
    if keys != PLATFORM_KEYS.into_iter().collect::<BTreeSet<&str>>() {
        return Err(latest_err(format!(
            "it names the platforms {keys:?}, not {PLATFORM_KEYS:?}"
        )));
    }
    for key in PLATFORM_KEYS {
        if latest.platforms.get(key) != Some(installer) {
            return Err(latest_err(format!("{key} does not name the same installer")));
        }
    }
    let url = plan.asset_url(&plan.installer);
    if installer.url != url {
        return Err(latest_err(format!(
            "it names {}, the release publishes the installer at {url}",
            installer.url
        )));
    }
    let sig_path = dir.join(ASSETS).join(format!("{}.sig", plan.installer));
    let sig = read_text(&sig_path, MAX_SIG_FILE).map_err(latest_err)?;
    if installer.signature != sig {
        return Err(latest_err(format!("its signature is not {}", sig_path.display())));
    }
    let bytes =
        fs::read(dir.join(ASSETS).join(&plan.installer)).map_err(|e| latest_err(format!("{}: {e}", plan.installer)))?;
    let signed = verify_artifact(updater, &bytes, &installer.signature, &latest.version)?;
    if signed != plan.version {
        return Err(latest_err(format!("the installer is signed as {signed}")));
    }
    Ok(())
}

/// `templates-latest.json`: this release's bundle at its URL, its signature beside it, both verified as the app and
/// the hub verify them.
fn check_templates(dir: &Path, release: &Release, key: &PublicKey) -> Result<u64, VerifyError> {
    let plan = &release.plan;
    let templates_err = |m: String| VerifyError::Templates(m);
    let bytes = read_bounded(
        &dir.join(CHANNEL).join(TEMPLATES_LATEST_JSON),
        MAX_TEMPLATES_LATEST_BYTES,
    )
    .map_err(|e| templates_err(e.to_string()))?;
    let latest: TemplatesLatest = from_json(&bytes).map_err(|e| templates_err(e.to_string()))?;
    let url = plan.asset_url(TEMPLATES_JSON);
    if latest.url != url {
        return Err(templates_err(format!(
            "templates-latest.json names {}, not {url}",
            latest.url
        )));
    }
    if latest.bundle_version != release.templates.bundle_version {
        return Err(templates_err(format!(
            "templates-latest.json names bundle_version {}, the release's is {}",
            latest.bundle_version, release.templates.bundle_version
        )));
    }
    let bundle = fs::read(dir.join(ASSETS).join(TEMPLATES_JSON)).map_err(|e| templates_err(e.to_string()))?;
    let sig = read_text(
        &dir.join(ASSETS).join(format!("{TEMPLATES_JSON}.minisig")),
        MAX_SIG_FILE,
    )
    .map_err(templates_err)?;
    let verified =
        templates_bundle::sign::verify_bundle(&bundle, &sig, key).map_err(|e| templates_err(e.to_string()))?;
    if verified.bundle_version != latest.bundle_version || sha256_hex(&bundle) != release.templates.sha256 {
        return Err(templates_err("the signed bundle is not the staged one".to_owned()));
    }
    Ok(latest.bundle_version)
}

/// The web build: signed, every file matching, the same manifest and signature among the assets, and the archive on
/// the release page holding the same build.
fn check_web(dir: &Path, release: &Release, key: &PublicKey) -> Result<(), VerifyError> {
    let plan = &release.plan;
    let web_err = |m: String| VerifyError::Web(m);
    let web = dir.join(WEB);
    let manifest = web_manifest::sign::verify_build(&web, key).map_err(|e| web_err(e.to_string()))?;
    if manifest.web_version != plan.web.version.to_string()
        || manifest.min_hub_version != plan.web.min_hub_version.to_string()
    {
        return Err(web_err(format!(
            "it is web_version {} (min_hub_version {}), the plan says {} ({})",
            manifest.web_version, manifest.min_hub_version, plan.web.version, plan.web.min_hub_version
        )));
    }
    let manifest_bytes = fs::read(web.join(MANIFEST_PATH)).map_err(|e| web_err(e.to_string()))?;
    if sha256_hex(&manifest_bytes) != plan.web.manifest_sha256 {
        return Err(web_err(
            "its manifest is not the one the app was planned with".to_owned(),
        ));
    }
    for name in [MANIFEST_PATH, SIGNATURE_PATH] {
        let asset = fs::read(dir.join(ASSETS).join(name)).map_err(|e| web_err(format!("{name}: {e}")))?;
        let deployed = fs::read(web.join(name)).map_err(|e| web_err(format!("{name}: {e}")))?;
        if asset != deployed {
            return Err(web_err(format!("the release page's {name} is not the build's")));
        }
    }
    check_web_archive(dir, plan, &manifest_bytes).map_err(web_err)
}

/// Unpacks the release page's archive of the web build and checks it is the build its manifest lists.
fn check_web_archive(dir: &Path, plan: &crate::plan::Plan, manifest_bytes: &[u8]) -> Result<(), String> {
    let tarball = dir.join(ASSETS).join(&plan.web.tarball);
    let top = plan.web.tarball.strip_suffix(".tar.gz").unwrap_or(&plan.web.tarball);
    let scratch = tempfile::tempdir().map_err(|e| e.to_string())?;
    let status = crate::staging::tool("tar")
        .arg("-xzf")
        .arg(&tarball)
        .arg("-C")
        .arg(scratch.path())
        .args(["--no-same-owner", "--no-same-permissions"])
        .status()
        .map_err(|e| format!("tar: {e}"))?;
    if !status.success() {
        return Err(format!("{} does not unpack: tar {status}", plan.web.tarball));
    }
    let entries = walk_files(scratch.path()).map_err(|e| e.to_string())?;
    if entries.iter().any(|e| !e.starts_with(&format!("{top}/"))) {
        return Err(format!("{} has files outside {top}/", plan.web.tarball));
    }
    let unpacked = scratch.path().join(top);
    let inside = fs::read(unpacked.join(MANIFEST_PATH)).map_err(|e| format!("{}: {e}", plan.web.tarball))?;
    if inside != manifest_bytes {
        return Err(format!("{} holds another web build", plan.web.tarball));
    }
    let manifest = WebManifest::from_canonical_json(&inside).map_err(|e| e.to_string())?;
    manifest
        .check_build(&unpacked)
        .map_err(|e| format!("{}: {e}", plan.web.tarball))
}

/// The node image: the bytes the app pins, at the URL the app pins.
fn check_image(dir: &Path, release: &Release) -> Result<(), VerifyError> {
    let pin = &release.plan.image;
    let image_err = |m: String| VerifyError::Image(m);
    if pin.url != release.plan.asset_url(&pin.file) {
        return Err(image_err(format!(
            "the app pins {}, the release publishes it elsewhere",
            pin.url
        )));
    }
    p2pc_wsl::image::ImagePin::new(pin.url.clone(), &pin.sha256).map_err(|e| image_err(e.to_string()))?;
    let sha = crate::staging::sha256_file(&dir.join(ASSETS).join(&pin.file))?;
    if sha != pin.sha256 {
        return Err(image_err(format!("its SHA-256 is {sha}, the app pins {}", pin.sha256)));
    }
    Ok(())
}

/// `SHA256SUMS` lists every other asset, with its hash, and nothing else.
fn check_sums(dir: &Path, release: &Release) -> Result<(), VerifyError> {
    let sums_err = |m: String| VerifyError::Sums(m);
    let text = read_text(&dir.join(ASSETS).join(SHA256SUMS), crate::staging::MAX_SUMS_BYTES).map_err(sums_err)?;
    let mut listed = BTreeMap::new();
    for line in text.lines() {
        let (sha, name) = line
            .split_once("  ")
            .ok_or_else(|| sums_err(format!("{line:?} is not a SHA256SUMS line")))?;
        listed.insert(name.to_owned(), sha.to_owned());
    }
    let mut assets = BTreeMap::new();
    for (path, sha) in &release.files {
        if let Some(name) = path.strip_prefix(&format!("{ASSETS}/"))
            && name != SHA256SUMS
        {
            assets.insert(name.to_owned(), sha.clone());
        }
    }
    if listed != assets {
        let missing: Vec<&String> = assets.keys().filter(|n| listed.get(*n) != assets.get(*n)).collect();
        let extra: Vec<&String> = listed.keys().filter(|n| !assets.contains_key(*n)).collect();
        return Err(sums_err(format!(
            "wrong or missing: {missing:?}; not assets: {extra:?}"
        )));
    }
    Ok(())
}

/// Verifies the signed release in `dir`. With `key`, it must be the plan's release key.
pub fn verify_release(dir: &Path, key: Option<&PublicKey>) -> Result<Verified, VerifyError> {
    let release = Release::load(dir)?;
    if !dir.join(CHANNEL).is_dir() {
        return Err(VerifyError::NotSigned);
    }
    if key.is_some_and(|k| k.to_base64() != release.plan.release_public_key) {
        return Err(VerifyError::WrongKey);
    }
    let (updater, release_key) = app_keys(&release)?;
    check_latest(dir, &release, &updater)?;
    let bundle_version = check_templates(dir, &release, &release_key)?;
    check_web(dir, &release, &release_key)?;
    check_image(dir, &release)?;
    check_sums(dir, &release)?;
    Ok(Verified {
        version: release.plan.version.clone(),
        web_version: release.plan.web.version.clone(),
        bundle_version,
        image_sha256: release.plan.image.sha256.clone(),
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use std::process::Command;

    use minisign::KeyPair;

    use super::*;
    use crate::channel::to_json;
    use crate::sign::sign_release;
    use crate::staging::tests::Fixture;

    /// A signed release in `<fixture>/staging`.
    fn signed() -> (Fixture, std::path::PathBuf) {
        let f = Fixture::new();
        let (dir, _) = f.staged("staging");
        sign_release(&dir, &f.key.sk).unwrap();
        (f, dir)
    }

    /// Changes a file of the release and records the change in `release.json`, as someone who controls the directory
    /// could: the integrity check passes, and the signatures are what is left to catch it.
    fn forge(dir: &Path, rel: &str, bytes: &[u8]) {
        fs::write(dir.join(rel), bytes).unwrap();
        let mut release = Release::load_unchecked(dir).unwrap();
        release.rehash(dir).unwrap();
        release.write(dir).unwrap();
    }

    #[test]
    fn a_signed_release_verifies_with_the_plans_key() {
        let (f, dir) = signed();
        let verified = verify_release(&dir, Some(&f.key.pk)).unwrap();
        assert_eq!(
            verified,
            Verified {
                version: f.plan.version.clone(),
                web_version: f.plan.web.version.clone(),
                bundle_version: 1,
                image_sha256: f.plan.image.sha256.clone(),
            }
        );
        assert_eq!(verify_release(&dir, None).unwrap(), verified);
        let other = KeyPair::generate_unencrypted_keypair().unwrap();
        assert!(matches!(
            verify_release(&dir, Some(&other.pk)),
            Err(VerifyError::WrongKey)
        ));
    }

    #[test]
    fn an_unsigned_release_does_not_verify() {
        let f = Fixture::new();
        let (dir, _) = f.staged("staging");
        assert!(matches!(verify_release(&dir, None), Err(VerifyError::NotSigned)));
    }

    #[test]
    fn latest_json_must_announce_this_release_signed_and_at_its_url() {
        let (_fixture, dir) = signed();
        let path = "channel/latest.json";
        let latest: LatestJson = from_json(&fs::read(dir.join(path)).unwrap()).unwrap();

        // Another version announced.
        let mut other = latest.clone();
        other.version = "0.2.0-beta.2".to_owned();
        forge(&dir, path, &to_json(&other).unwrap());
        let err = verify_release(&dir, None).unwrap_err();
        assert!(
            matches!(&err, VerifyError::Latest(m) if m.contains("0.2.0-beta.2")),
            "{err}"
        );

        // One platform key only, or a third one.
        let mut other = latest.clone();
        other.platforms.remove("windows-x86_64");
        forge(&dir, path, &to_json(&other).unwrap());
        assert!(matches!(verify_release(&dir, None), Err(VerifyError::Latest(_))));
        let mut other = latest.clone();
        let nsis = other.platforms["windows-x86_64-nsis"].clone();
        other.platforms.insert("windows-x86_64-msi".to_owned(), nsis);
        forge(&dir, path, &to_json(&other).unwrap());
        assert!(matches!(verify_release(&dir, None), Err(VerifyError::Latest(_))));

        // An installer elsewhere.
        let mut other = latest.clone();
        for p in other.platforms.values_mut() {
            p.url = "https://elsewhere.example.invalid/P2PC.exe".to_owned();
        }
        forge(&dir, path, &to_json(&other).unwrap());
        assert!(matches!(verify_release(&dir, None), Err(VerifyError::Latest(_))));

        // A signature over other bytes.
        let mut other = latest.clone();
        let pair = KeyPair::generate_unencrypted_keypair().unwrap();
        let foreign = crate::updater::sign_artifact(
            &pair.sk,
            b"x",
            "P2PC_0.2.0-beta.1_x64-setup.exe",
            &Version::parse("0.2.0-beta.1").unwrap(),
            1,
        )
        .unwrap();
        for p in other.platforms.values_mut() {
            p.signature = foreign.clone();
        }
        forge(&dir, path, &to_json(&other).unwrap());
        // ...that is not the release page's `.sig`,
        let err = verify_release(&dir, None).unwrap_err();
        assert!(matches!(&err, VerifyError::Latest(m) if m.contains(".sig")), "{err}");
        // ...or is, and another key made it.
        let sig = "assets/P2PC_0.2.0-beta.1_x64-setup.exe.sig";
        let signed_sig = fs::read(dir.join(sig)).unwrap();
        forge(&dir, sig, foreign.as_bytes());
        let err = verify_release(&dir, None).unwrap_err();
        assert!(
            matches!(
                err,
                VerifyError::Installer(crate::updater::VerifyError::BadSignature(_))
            ),
            "{err}"
        );

        // The installer replaced.
        forge(&dir, sig, &signed_sig);
        forge(&dir, path, &to_json(&latest).unwrap());
        verify_release(&dir, None).unwrap();
        forge(&dir, "assets/P2PC_0.2.0-beta.1_x64-setup.exe", b"another installer");
        assert!(matches!(
            verify_release(&dir, None),
            Err(VerifyError::Installer(crate::updater::VerifyError::BadSignature(_)))
        ));
    }

    #[test]
    fn the_image_must_be_the_one_the_app_pins() {
        let (_fixture, dir) = signed();
        forge(&dir, "assets/p2pc-node-0.3.0.tar.gz", b"another image");
        let err = verify_release(&dir, None).unwrap_err();
        assert!(matches!(&err, VerifyError::Image(m) if m.contains("SHA-256")), "{err}");
    }

    #[test]
    fn the_template_bundle_must_be_this_releases_and_signed() {
        let (_fixture, dir) = signed();
        let path = "channel/templates-latest.json";
        let latest: TemplatesLatest = from_json(&fs::read(dir.join(path)).unwrap()).unwrap();

        let mut other = latest.clone();
        other.bundle_version = 9;
        forge(&dir, path, &to_json(&other).unwrap());
        assert!(matches!(verify_release(&dir, None), Err(VerifyError::Templates(_))));

        forge(&dir, path, &to_json(&latest).unwrap());
        let bundle = fs::read(dir.join("assets/templates.json")).unwrap();
        let mut changed: templates_bundle::bundle::Bundle = serde_json::from_slice(&bundle).unwrap();
        changed.min_hub_version = "0.0.1".to_owned();
        forge(&dir, "assets/templates.json", &changed.to_canonical_json().unwrap());
        assert!(matches!(verify_release(&dir, None), Err(VerifyError::Templates(_))));
    }

    #[test]
    fn the_web_build_must_be_its_signed_manifest_everywhere_it_is_published() {
        let (_fixture, dir) = signed();
        forge(&dir, "web/index.html", b"<script>steal()</script>");
        assert!(matches!(verify_release(&dir, None), Err(VerifyError::Web(_))));

        let (_fixture, dir) = signed();
        forge(&dir, "assets/web-manifest.json.minisig", b"untrusted comment: x\n");
        assert!(matches!(verify_release(&dir, None), Err(VerifyError::Web(_))));

        // The archive on the release page holds another build.
        let (_fixture, dir) = signed();
        let tarball = "assets/p2pc-web-0.1.0.tar.gz";
        let empty = Command::new("sh")
            .arg("-c")
            .arg("tar -cf - --files-from /dev/null | gzip -n")
            .output()
            .unwrap()
            .stdout;
        forge(&dir, tarball, &empty);
        assert!(matches!(verify_release(&dir, None), Err(VerifyError::Web(_))));
    }

    #[test]
    fn sha256sums_must_list_every_asset() {
        let (_fixture, dir) = signed();
        forge(&dir, "assets/SHA256SUMS", b"");
        assert!(matches!(verify_release(&dir, None), Err(VerifyError::Sums(_))));
    }
}
