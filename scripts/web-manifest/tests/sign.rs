// SPDX-License-Identifier: Apache-2.0

//! Signing a web build with the release key, and verifying it (H2 spec §5.1, §9.6). The signer signs only the manifest
//! `write` wrote, and only while the build directory is what it lists; the signature is what the desktop app accepts
//! (prehashed: it refuses legacy signatures).

// Helpers and fixtures unwrap freely: a panic is the failure message of a test.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::fs;
use std::io::Cursor;

use common::{build, keys, versions, write};
use data_encoding::BASE64;
use minisign::{KeyPair, SignatureBox};
use web_manifest::manifest::{MANIFEST_PATH, ManifestError, SIGNATURE_PATH, WebManifest, write_build_manifest};
use web_manifest::sign::{
    KeyError, SignError, VerifyError, read_public_key, read_secret_key, sign_build, trusted_comment, verify_build,
    verify_manifest,
};

/// A built and listed web app, signed with `kp`.
fn signed(kp: &KeyPair) -> tempfile::TempDir {
    let dir = build();
    write_build_manifest(dir.path(), versions()).unwrap();
    let signature = sign_build(dir.path(), &kp.sk).unwrap();
    fs::write(dir.path().join(SIGNATURE_PATH), signature).unwrap();
    dir
}

fn manifest_bytes(dir: &tempfile::TempDir) -> Vec<u8> {
    fs::read(dir.path().join(MANIFEST_PATH)).unwrap()
}

#[test]
fn a_listed_build_signs_and_verifies() {
    let kp = keys();
    let dir = signed(&kp);
    let m = verify_build(dir.path(), &kp.pk).unwrap();
    assert_eq!(m.web_version, "0.3.0");
    assert_eq!(m, WebManifest::from_canonical_json(&manifest_bytes(&dir)).unwrap());
}

#[test]
fn the_signature_is_one_the_desktop_app_accepts() {
    let kp = keys();
    let dir = signed(&kp);
    let text = fs::read_to_string(dir.path().join(SIGNATURE_PATH)).unwrap();
    assert!(text.len() <= 4096);
    let sig = SignatureBox::from_string(&text).unwrap();
    // Prehashed (Ed25519 over BLAKE2b-512): the desktop app's verifier refuses the legacy form.
    assert!(sig.is_prehashed());
    let pk = minisign::PublicKey::from_base64(&kp.pk.to_base64()).unwrap();
    minisign::verify(&pk, &sig, Cursor::new(manifest_bytes(&dir)), true, false, false).unwrap();
    assert_eq!(
        sig.trusted_comment().unwrap(),
        "p2pc-web web_version=0.3.0 min_hub_version=0.2.0"
    );
    assert_eq!(
        trusted_comment(&WebManifest::from_json(&manifest_bytes(&dir)).unwrap()),
        sig.trusted_comment().unwrap()
    );
}

#[test]
fn a_build_that_changed_after_write_is_not_signed() {
    let kp = keys();
    let dir = build();
    write_build_manifest(dir.path(), versions()).unwrap();
    write(dir.path(), "assets/index-1a2b3c.js", b"console.log(2);\n");
    let err = sign_build(dir.path(), &kp.sk).unwrap_err();
    assert!(
        matches!(&err, SignError::Manifest(ManifestError::Mismatch(m)) if m.contains("assets/index-1a2b3c.js")),
        "{err}"
    );
}

#[test]
fn a_manifest_not_as_write_wrote_it_is_not_signed() {
    let kp = keys();
    let dir = build();
    let m = write_build_manifest(dir.path(), versions()).unwrap();
    let compact = serde_json::to_vec(&m).unwrap();
    write(dir.path(), MANIFEST_PATH, &compact);
    assert!(matches!(
        sign_build(dir.path(), &kp.sk),
        Err(SignError::Manifest(ManifestError::NotCanonical))
    ));
}

#[test]
fn a_build_without_a_manifest_is_not_signed() {
    let kp = keys();
    assert!(matches!(
        sign_build(build().path(), &kp.sk),
        Err(SignError::Manifest(ManifestError::Io { .. }))
    ));
}

#[test]
fn verify_refuses_another_keys_signature() {
    let dir = signed(&keys());
    assert!(matches!(
        verify_build(dir.path(), &keys().pk),
        Err(VerifyError::BadSignature(_))
    ));
}

#[test]
fn verify_refuses_a_manifest_changed_after_signing() {
    let kp = keys();
    let dir = signed(&kp);
    let mut m = WebManifest::from_json(&manifest_bytes(&dir)).unwrap();
    m.min_hub_version = "0.1.0".to_owned();
    write(dir.path(), MANIFEST_PATH, &m.to_json().unwrap());
    assert!(matches!(
        verify_build(dir.path(), &kp.pk),
        Err(VerifyError::BadSignature(_))
    ));
}

#[test]
fn verify_refuses_a_file_changed_after_signing() {
    let kp = keys();
    let dir = signed(&kp);
    write(
        dir.path(),
        "index.html",
        b"<!doctype html><script src=//evil.example.invalid/x.js></script>\n",
    );
    let err = verify_build(dir.path(), &kp.pk).unwrap_err();
    assert!(
        matches!(&err, VerifyError::Manifest(ManifestError::Mismatch(m)) if m.contains("index.html")),
        "{err}"
    );
}

#[test]
fn verify_refuses_a_signature_whose_comment_names_other_versions() {
    let kp = keys();
    let dir = build();
    let m = write_build_manifest(dir.path(), versions()).unwrap();
    let bytes = m.to_json().unwrap();
    let other = minisign::sign(
        None,
        &kp.sk,
        Cursor::new(&bytes),
        Some("p2pc-web web_version=9.9.9 min_hub_version=0.2.0"),
        None,
    )
    .unwrap()
    .into_string();
    let err = verify_manifest(&bytes, &other, &kp.pk).unwrap_err();
    assert!(matches!(err, VerifyError::CommentMismatch { .. }), "{err}");
}

#[test]
fn verify_refuses_a_signature_too_large_or_not_minisign() {
    let kp = keys();
    let dir = signed(&kp);
    let bytes = manifest_bytes(&dir);
    for bad in ["".to_owned(), "not a signature".to_owned(), "x".repeat(4097)] {
        assert!(verify_manifest(&bytes, &bad, &kp.pk).is_err());
    }
}

#[test]
fn reads_minisign_and_tauri_secret_keys_and_refuses_a_wrong_password() {
    let password = "correct horse battery staple"; // gitleaks:allow (a throwaway test password)
    let kp = KeyPair::generate_encrypted_keypair(Some(password.to_owned())).unwrap();
    let text = kp.sk.to_box(None).unwrap().into_string();
    let tauri = BASE64.encode(text.as_bytes());
    for form in [&text, &tauri] {
        let sk = read_secret_key(form, Some(password.to_owned())).unwrap();
        let dir = build();
        write_build_manifest(dir.path(), versions()).unwrap();
        let sig = sign_build(dir.path(), &sk).unwrap();
        verify_manifest(&manifest_bytes(&dir), &sig, &kp.pk).unwrap();
    }
    assert!(matches!(read_secret_key(&text, None), Err(KeyError::Encrypted)));
    assert!(matches!(
        read_secret_key(&text, Some("wrong".to_owned())),
        Err(KeyError::Decrypt(_))
    ));
    assert!(matches!(read_secret_key("not a key", None), Err(KeyError::NotAKey(_))));
}

#[test]
fn reads_a_public_key_as_a_pub_file_as_one_line_and_in_tauris_form() {
    let kp = keys();
    let file = kp.pk.to_box().unwrap().into_string();
    let line = kp.pk.to_base64();
    let tauri = BASE64.encode(file.as_bytes());
    for form in [&file, &line, &tauri, &format!("{line}\n")] {
        assert_eq!(read_public_key(form).unwrap().to_base64(), line, "{form}");
    }
    for bad in ["", "RWQ", "not base64!", "dW50cnVzdGVkIGNvbW1lbnQ6"] {
        assert!(read_public_key(bad).is_err(), "{bad}");
    }
}
