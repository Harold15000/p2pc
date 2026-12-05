// SPDX-License-Identifier: Apache-2.0

//! The dry run end to end (`scripts/release/dry-run.sh`): every step of a release with a throwaway key into a local
//! directory, then the published world checked here again, apart from the pipeline's own checks, with the code the
//! app and the hub verify with.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use release_pipeline::channel::{LatestJson, TemplatesLatest, from_json};
use release_pipeline::plan::Plan;
use release_pipeline::staging::walk_files;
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

#[test]
fn the_dry_run_publishes_a_whole_release_with_a_throwaway_key() {
    let scratch = tempfile::tempdir().unwrap();
    let out = scratch.path().join("dry-run");
    let run = dry_run(&["--out".as_ref(), out.as_os_str()]);
    let log = String::from_utf8_lossy(&run.stderr);
    assert!(run.status.success(), "{log}");
    assert!(log.contains("ok: v"), "{log}");

    let plan = Plan::from_json(&fs::read(out.join("plan.json")).unwrap()).unwrap();
    assert_eq!(plan.channel.as_str(), "beta");
    assert!(plan.version.pre.as_str().starts_with("dryrun"), "{}", plan.version);
    let key = read_public_key(&fs::read_to_string(out.join("key/release.pub")).unwrap()).unwrap();
    let pages = out.join("world/releases");
    let page = pages.join(&plan.tag);
    let channel = pages.join("channel-beta");

    // The update, as Tauri's updater takes it: the channel's latest.json names the installer on the release page,
    // signed by the throwaway key with the version in the trusted comment.
    let latest: LatestJson = from_json(&fs::read(channel.join("latest.json")).unwrap()).unwrap();
    assert_eq!(latest.version, plan.version.to_string());
    let installer = latest.windows_installer().unwrap();
    assert_eq!(installer.url, plan.asset_url(&plan.installer));
    let bytes = fs::read(page.join(&plan.installer)).unwrap();
    assert_eq!(
        verify_artifact(&key, &bytes, &installer.signature, &latest.version).unwrap(),
        plan.version
    );

    // The template bundle, as the app and the hub verify it.
    let templates: TemplatesLatest = from_json(&fs::read(channel.join("templates-latest.json")).unwrap()).unwrap();
    assert_eq!(templates.url, plan.asset_url("templates.json"));
    let bundle = fs::read(page.join("templates.json")).unwrap();
    let signature = fs::read_to_string(page.join("templates.json.minisig")).unwrap();
    let verified = templates_bundle::sign::verify_bundle(&bundle, &signature, &key).unwrap();
    assert_eq!(verified.bundle_version, templates.bundle_version);

    // The web build at the origin, as the desktop app verifies it, and the same manifest on the release page.
    let manifest = verify_build(&out.join("world/web"), &key).unwrap();
    assert_eq!(manifest.web_version, plan.web.version.to_string());
    assert_eq!(
        fs::read(page.join("web-manifest.json")).unwrap(),
        fs::read(out.join("world/web/web-manifest.json")).unwrap()
    );

    // The app is built with the pin of the image on the release page.
    let env = fs::read_to_string(out.join("app.env")).unwrap();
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

    // The secret key stays in its file: nothing staged or published holds it.
    let secret = fs::read_to_string(out.join("key/release.key")).unwrap();
    let secret_line = secret.lines().nth(1).unwrap();
    assert!(secret_line.len() > 100);
    for dir in [out.join("release"), out.join("world")] {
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
