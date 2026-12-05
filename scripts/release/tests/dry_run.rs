// SPDX-License-Identifier: Apache-2.0

//! The dry run end to end (`scripts/release/dry-run.sh`): every step of a release with a throwaway key into a local
//! directory, then of the next release into the same channel, then the published world checked here again, apart
//! from the pipeline's own checks, with the code the app and the hub verify with.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use minisign::PublicKey;
use release_pipeline::channel::{LatestJson, TemplatesLatest, from_json};
use release_pipeline::plan::Plan;
use release_pipeline::staging::{Release, walk_files};
use release_pipeline::updater::verify_artifact;
use web_manifest::manifest::sha256_hex;
use web_manifest::sign::{read_public_key, verify_build};

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

fn dry_run(args: &[&std::ffi::OsStr]) -> Output {
    Command::new("bash")
        .arg(repo().join("scripts/release/dry-run.sh"))
        .args(args)
        .env("RELEASE_PIPELINE", env!("CARGO_BIN_EXE_release-pipeline"))
        .env("SOURCE_DATE_EPOCH", "1764900000")
        .output()
        .unwrap()
}

/// Checks a published release's page as its consumers will: the installer with its updater signature (the one the
/// channel's `latest.json` carried while the release was the channel's), the template bundle, the web manifest, and
/// the image the app built with `app_env` pins.
fn check_page(out: &Path, plan: &Plan, key: &PublicKey, app_env: &Path) {
    let page = out.join("world/releases").join(&plan.tag);
    let bytes = fs::read(page.join(&plan.installer)).unwrap();
    let signature = fs::read_to_string(page.join(format!("{}.sig", plan.installer))).unwrap();
    assert_eq!(
        verify_artifact(key, &bytes, &signature, &plan.version.to_string()).unwrap(),
        plan.version
    );

    let bundle = fs::read(page.join("templates.json")).unwrap();
    let signature = fs::read_to_string(page.join("templates.json.minisig")).unwrap();
    templates_bundle::sign::verify_bundle(&bundle, &signature, key).unwrap();

    // The web build at the origin, as the desktop app verifies it, has the manifest on the release page.
    let manifest = verify_build(&out.join("world/web"), key).unwrap();
    assert_eq!(manifest.web_version, plan.web.version.to_string());
    assert_eq!(
        fs::read(page.join("web-manifest.json")).unwrap(),
        fs::read(out.join("world/web/web-manifest.json")).unwrap()
    );

    // The app is built with the pin of the image on the release page.
    let env = fs::read_to_string(app_env).unwrap();
    let image_sha = sha256_hex(&fs::read(page.join(&plan.image.file)).unwrap());
    assert!(
        env.lines().any(|l| l == format!("P2PC_NODE_IMAGE_SHA256={image_sha}")),
        "{env}"
    );
    assert!(
        env.lines()
            .any(|l| l == format!("P2PC_NODE_IMAGE_URL={}", plan.asset_url(&plan.image.file))),
        "{env}"
    );
}

#[test]
fn the_dry_run_publishes_two_releases_into_one_channel_with_a_throwaway_key() {
    let scratch = tempfile::tempdir().unwrap();
    let out = scratch.path().join("dry-run");
    let run = dry_run(&["--out".as_ref(), out.as_os_str()]);
    let log = String::from_utf8_lossy(&run.stderr);
    assert!(run.status.success(), "{log}");
    assert!(log.contains("ok: v"), "{log}");

    let first = Plan::from_json(&fs::read(out.join("plan.json")).unwrap()).unwrap();
    let second = Plan::from_json(&fs::read(out.join("second/plan.json")).unwrap()).unwrap();
    for plan in [&first, &second] {
        assert_eq!(plan.channel.as_str(), "beta");
        assert!(plan.version.pre.as_str().starts_with("dryrun"), "{}", plan.version);
        // The commit its tag names in the dry run's repository, which `sign` checked; no CI run built it.
        let tagged = Command::new("git")
            .arg("-C")
            .arg(out.join("repo"))
            .args(["rev-parse", "--verify", &format!("refs/tags/{}^{{commit}}", plan.tag)])
            .output()
            .unwrap();
        assert!(tagged.status.success(), "{}", plan.tag);
        assert_eq!(String::from_utf8(tagged.stdout).unwrap().trim(), plan.commit);
        assert_eq!(plan.ci_run_id, None);
    }
    assert!(second.version > first.version);
    assert_ne!(second.commit, first.commit);
    // Each release builds its image, with its own agent and hub, at a higher version: the app keeps a distro whose
    // version is the one it pins (§14.2). The gate refused the second release while it kept the first one's.
    assert!(
        second.image.version > first.image.version,
        "{} after {}",
        second.image.version,
        first.image.version
    );
    assert_ne!(second.image.sha256, first.image.sha256);
    assert!(
        log.contains(&format!("Raise deploy/wsl/image-version above {}", first.image.version)),
        "{log}"
    );

    let key = read_public_key(&fs::read_to_string(out.join("key/release.pub")).unwrap()).unwrap();
    let channel = out.join("world/releases/channel-beta");

    // The channel is the second release's: its record...
    let record: Release = serde_json::from_slice(&fs::read(channel.join("release.json")).unwrap()).unwrap();
    assert_eq!(record.plan, second);
    // ...the update, as Tauri's updater takes it: latest.json names the installer on the release page, signed by the
    // throwaway key with the version in the trusted comment...
    let latest: LatestJson = from_json(&fs::read(channel.join("latest.json")).unwrap()).unwrap();
    assert_eq!(latest.version, second.version.to_string());
    let installer = latest.windows_installer().unwrap();
    assert_eq!(installer.url, second.asset_url(&second.installer));
    let page = out.join("world/releases").join(&second.tag);
    let bytes = fs::read(page.join(&second.installer)).unwrap();
    assert_eq!(
        verify_artifact(&key, &bytes, &installer.signature, &latest.version).unwrap(),
        second.version
    );
    // ...and the template bundle, as the app and the hub verify it.
    let templates: TemplatesLatest = from_json(&fs::read(channel.join("templates-latest.json")).unwrap()).unwrap();
    assert_eq!(templates.url, second.asset_url("templates.json"));
    let bundle = fs::read(page.join("templates.json")).unwrap();
    let signature = fs::read_to_string(page.join("templates.json.minisig")).unwrap();
    let verified = templates_bundle::sign::verify_bundle(&bundle, &signature, &key).unwrap();
    assert_eq!(verified.bundle_version, templates.bundle_version);

    // Both release pages, as published.
    check_page(&out, &first, &key, &out.join("app.env"));
    check_page(&out, &second, &key, &out.join("second/app.env"));

    // The secret key stays in its file: nothing staged or published holds it.
    let secret = fs::read_to_string(out.join("key/release.key")).unwrap();
    let secret_line = secret.lines().nth(1).unwrap();
    assert!(secret_line.len() > 100);
    for dir in [out.join("release"), out.join("second/release"), out.join("world")] {
        for rel in walk_files(&dir).unwrap() {
            let bytes = fs::read(dir.join(&rel)).unwrap();
            assert!(
                !String::from_utf8_lossy(&bytes).contains(secret_line),
                "{} holds the secret key",
                dir.join(rel).display()
            );
        }
    }
}

#[test]
fn the_dry_run_never_writes_into_a_directory_that_exists_or_into_the_repository() {
    let scratch = tempfile::tempdir().unwrap();
    let run = dry_run(&["--out".as_ref(), scratch.path().as_os_str()]);
    assert!(!run.status.success());
    assert!(String::from_utf8_lossy(&run.stderr).contains("exists"));

    let inside = repo().join("scripts/release/dry-run-output");
    let run = dry_run(&["--out".as_ref(), inside.as_os_str()]);
    assert!(!run.status.success());
    assert!(String::from_utf8_lossy(&run.stderr).contains("not ignored"));
    assert!(!inside.exists());
}
