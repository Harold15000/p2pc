// SPDX-License-Identifier: Apache-2.0

//! The `web-manifest` command as scripts/build-web.sh and the release manager run it: write, sign, verify. The
//! password of an encrypted key comes only from an environment variable, never from the command line.

// Helpers and fixtures unwrap freely: a panic is the failure message of a test.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::fs;
use std::path::Path;

use assert_cmd::Command;
use common::{FILES, build, package_json, write};
use minisign::KeyPair;
use predicates::str::contains;
use web_manifest::manifest::{MANIFEST_PATH, SIGNATURE_PATH};

const PASSWORD: &str = "a throwaway password for this test"; // gitleaks:allow

fn web_manifest() -> Command {
    Command::cargo_bin("web-manifest").unwrap()
}

/// Writes an encrypted throwaway key pair into `dir`: `release.key` and `release.pub`.
fn key_files(dir: &Path) {
    let kp = KeyPair::generate_encrypted_keypair(Some(PASSWORD.to_owned())).unwrap();
    fs::write(dir.join("release.key"), kp.sk.to_box(None).unwrap().into_string()).unwrap();
    fs::write(dir.join("release.pub"), kp.pk.to_box().unwrap().into_string()).unwrap();
}

#[test]
fn writes_signs_and_verifies_a_build() {
    let dist = build();
    let keys = tempfile::tempdir().unwrap();
    key_files(keys.path());
    write(keys.path(), "package.json", package_json("0.3.0", "0.2.0").as_bytes());

    web_manifest()
        .args(["write", "--dist"])
        .arg(dist.path())
        .arg("--package")
        .arg(keys.path().join("package.json"))
        .assert()
        .success()
        .stderr(contains(format!("wrote {} files", FILES.len())))
        .stderr(contains("web_version 0.3.0, min_hub_version 0.2.0, sha256 "));
    assert!(dist.path().join(MANIFEST_PATH).is_file());

    web_manifest()
        .args(["sign", "--dist"])
        .arg(dist.path())
        .arg("--secret-key")
        .arg(keys.path().join("release.key"))
        .args(["--password-env", "P2PC_TEST_RELEASE_KEY_PASSWORD"])
        .env("P2PC_TEST_RELEASE_KEY_PASSWORD", PASSWORD)
        .assert()
        .success();
    assert!(dist.path().join(SIGNATURE_PATH).is_file());

    web_manifest()
        .args(["verify", "--dist"])
        .arg(dist.path())
        .arg("--public-key")
        .arg(keys.path().join("release.pub"))
        .assert()
        .success()
        .stderr(contains("ok: web_version 0.3.0, min_hub_version 0.2.0"));

    write(dist.path(), "assets/index-1a2b3c.js", b"tampered");
    web_manifest()
        .args(["verify", "--dist"])
        .arg(dist.path())
        .arg("--public-key")
        .arg(keys.path().join("release.pub"))
        .assert()
        .failure()
        .stderr(contains(
            "changed since the manifest was written: assets/index-1a2b3c.js",
        ));
}

#[test]
fn sign_takes_the_password_from_the_environment_only() {
    let dist = build();
    let keys = tempfile::tempdir().unwrap();
    key_files(keys.path());
    write(keys.path(), "package.json", package_json("0.3.0", "0.2.0").as_bytes());
    web_manifest()
        .args(["write", "--dist"])
        .arg(dist.path())
        .arg("--package")
        .arg(keys.path().join("package.json"))
        .assert()
        .success();
    let sign = |extra: &[&str]| {
        let mut cmd = web_manifest();
        cmd.args(["sign", "--dist"])
            .arg(dist.path())
            .arg("--secret-key")
            .arg(keys.path().join("release.key"))
            .args(extra)
            .env_remove("P2PC_TEST_RELEASE_KEY_PASSWORD");
        cmd
    };
    // There is no flag that takes the password itself.
    sign(&["--password", PASSWORD])
        .assert()
        .failure()
        .stderr(contains("unexpected argument '--password'"));
    sign(&[])
        .assert()
        .failure()
        .stderr(contains("the secret key is encrypted: pass --password-env <VAR>"));
    sign(&["--password-env", "P2PC_TEST_RELEASE_KEY_PASSWORD"])
        .assert()
        .failure()
        .stderr(contains("$P2PC_TEST_RELEASE_KEY_PASSWORD is not set"));
    assert!(!dist.path().join(SIGNATURE_PATH).exists());
}

#[test]
fn write_refuses_a_package_json_without_the_versions() {
    let dist = build();
    let other = tempfile::tempdir().unwrap();
    write(other.path(), "package.json", br#"{"version": "0.3.0"}"#);
    web_manifest()
        .args(["write", "--dist"])
        .arg(dist.path())
        .arg("--package")
        .arg(other.path().join("package.json"))
        .assert()
        .failure()
        .stderr(contains("minHubVersion"));
    assert!(!dist.path().join(MANIFEST_PATH).exists());
}
