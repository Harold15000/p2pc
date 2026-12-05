// SPDX-License-Identifier: Apache-2.0

//! What `web-manifest.json` lists and how it is written (H2 spec §9.6 item 1): every file of the build with its
//! SHA-256, sorted, in one form only, and nothing the desktop app (T2-45) would refuse or fail to fetch.

// Helpers and fixtures unwrap freely: a panic is the failure message of a test.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::fs;

use common::{FILES, build, listed, package_json, sha256, versions, write};
use web_manifest::manifest::{
    MANIFEST_PATH, MAX_FILE_BYTES, MAX_FILES, ManifestError, ManifestFile, SIGNATURE_PATH, Versions, WebManifest,
    is_safe_path, sha256_hex, write_build_manifest,
};

fn manifest(files: Vec<ManifestFile>) -> WebManifest {
    WebManifest {
        web_version: "0.3.0".to_owned(),
        min_hub_version: "0.2.0".to_owned(),
        files,
    }
}

fn file(path: &str) -> ManifestFile {
    ManifestFile {
        path: path.to_owned(),
        sha256: "0".repeat(64),
    }
}

#[test]
fn hashes_with_sha256_in_lowercase_hex() {
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn lists_every_file_of_the_build_sorted_but_the_manifest_its_signature_and_the_host_configs() {
    let dir = build();
    write(dir.path(), MANIFEST_PATH, b"{}");
    write(dir.path(), SIGNATURE_PATH, b"old");
    write(dir.path(), "vercel.json", b"{}");
    let m = WebManifest::of_build(dir.path(), versions()).unwrap();
    assert_eq!(m.web_version, "0.3.0");
    assert_eq!(m.min_hub_version, "0.2.0");
    assert_eq!(m.files, listed());
    // Byte order: `assets.js` before `assets/…`, as `.` is before `/`.
    let paths: Vec<&str> = m.files.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(paths[0], "assets.js");
}

#[test]
fn lists_a_host_config_name_below_the_top_as_any_other_file() {
    let dir = build();
    write(dir.path(), "assets/_headers", b"x");
    let m = WebManifest::of_build(dir.path(), versions()).unwrap();
    assert!(m.files.iter().any(|f| f.path == "assets/_headers"));
}

#[test]
fn the_same_build_gives_the_same_bytes() {
    let one = build();
    let two = tempfile::tempdir().unwrap();
    for (path, bytes) in FILES.iter().rev() {
        write(two.path(), path, bytes);
    }
    let a = WebManifest::of_build(one.path(), versions())
        .unwrap()
        .to_json()
        .unwrap();
    let b = WebManifest::of_build(two.path(), versions())
        .unwrap()
        .to_json()
        .unwrap();
    assert_eq!(a, b);
    assert!(a.ends_with(b"}\n"));
    assert_eq!(WebManifest::from_canonical_json(&a).unwrap().files, listed());
}

#[test]
fn reads_the_versions_from_the_web_apps_package_json() {
    let v = Versions::from_package_json(package_json("0.4.0-beta.1", "0.3.2").as_bytes()).unwrap();
    assert_eq!(v.web_version, "0.4.0-beta.1");
    assert_eq!(v.min_hub_version, "0.3.2");
    // The repository's own.
    let ours = fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../../apps/web/package.json")).unwrap();
    assert!(Versions::from_package_json(&ours).is_ok());
}

#[test]
fn refuses_a_package_json_without_semantic_versions() {
    for text in [
        r#"{"version": "0.1.0"}"#.to_owned(),
        r#"{"p2pc": {"minHubVersion": "0.1.0"}}"#.to_owned(),
        package_json("one", "0.1.0"),
        package_json("0.1.0", "0.1"),
        "not json".to_owned(),
    ] {
        assert!(Versions::from_package_json(text.as_bytes()).is_err(), "{text}");
    }
}

#[test]
fn a_path_is_safe_only_as_the_desktop_app_fetches_it() {
    for ok in ["index.html", "pair/index.html", "assets/a-B_c~1.wasm", "a/b/c/d.e"] {
        assert!(is_safe_path(ok), "{ok}");
    }
    let long = format!("{}.js", "a".repeat(510));
    for bad in [
        "",
        "/index.html",
        "a//b",
        "a/",
        "./a",
        "a/../b",
        "..",
        "a b.js",
        "é.js",
        "a\\b",
        "a?b",
        "a#b",
        "%2e%2e",
        long.as_str(),
    ] {
        assert!(!is_safe_path(bad), "{bad}");
    }
    assert!(is_safe_path(&"a".repeat(512)));
}

#[test]
fn refuses_a_file_name_the_desktop_app_cannot_fetch() {
    for name in ["a b.js", "é.js", "a#b.js"] {
        let dir = build();
        write(dir.path(), &format!("assets/{name}"), b"x");
        let err = WebManifest::of_build(dir.path(), versions()).unwrap_err();
        assert!(
            matches!(&err, ManifestError::UnsafePath(p) if p.ends_with(name)),
            "{err}"
        );
    }
}

#[cfg(unix)]
#[test]
fn refuses_a_symbolic_link() {
    let dir = build();
    std::os::unix::fs::symlink("../index.html", dir.path().join("assets/link.txt")).unwrap();
    let err = WebManifest::of_build(dir.path(), versions()).unwrap_err();
    assert!(
        matches!(&err, ManifestError::NotAFile(p) if p == "assets/link.txt"),
        "{err}"
    );
}

#[test]
fn refuses_a_file_larger_than_the_desktop_app_reads() {
    let dir = build();
    let big = fs::File::create(dir.path().join("assets/big.bin")).unwrap();
    // Sparse: nothing is written.
    big.set_len(MAX_FILE_BYTES + 1).unwrap();
    let err = WebManifest::of_build(dir.path(), versions()).unwrap_err();
    assert!(
        matches!(&err, ManifestError::FileTooLarge(p) if p == "assets/big.bin"),
        "{err}"
    );
}

#[test]
fn refuses_a_build_with_no_file_or_with_bad_versions() {
    let empty = tempfile::tempdir().unwrap();
    write(empty.path(), "_headers", b"x");
    assert!(matches!(
        WebManifest::of_build(empty.path(), versions()),
        Err(ManifestError::Empty)
    ));
    let mut bad = versions();
    bad.web_version = "latest".to_owned();
    assert!(matches!(
        WebManifest::of_build(build().path(), bad),
        Err(ManifestError::Version { .. })
    ));
}

#[test]
fn check_refuses_every_manifest_the_desktop_app_would_refuse() {
    assert!(manifest(vec![file("a"), file("b")]).check().is_ok());
    let cases: Vec<(&str, WebManifest)> = vec![
        ("no file", manifest(vec![])),
        ("unsafe path", manifest(vec![file("../a")])),
        ("unsorted", manifest(vec![file("b"), file("a")])),
        ("twice", manifest(vec![file("a"), file("a")])),
        (
            "upper-case hex",
            manifest(vec![ManifestFile {
                path: "a".to_owned(),
                sha256: "A".repeat(64),
            }]),
        ),
        (
            "short digest",
            manifest(vec![ManifestFile {
                path: "a".to_owned(),
                sha256: "0".repeat(63),
            }]),
        ),
        ("a host config", manifest(vec![file("_headers")])),
        ("the manifest", manifest(vec![file(MANIFEST_PATH)])),
        (
            "too many",
            manifest((0..=MAX_FILES).map(|i| file(&format!("f{i:05}"))).collect()),
        ),
        (
            "not semver",
            WebManifest {
                min_hub_version: "2".to_owned(),
                ..manifest(vec![file("a")])
            },
        ),
    ];
    for (why, m) in cases {
        assert!(m.check().is_err(), "{why}");
        assert!(m.to_json().is_err(), "{why}: to_json writes only a valid manifest");
    }
}

#[test]
fn reads_only_the_bytes_write_gives_a_manifest() {
    let m = WebManifest::of_build(build().path(), versions()).unwrap();
    let bytes = m.to_json().unwrap();
    assert_eq!(WebManifest::from_canonical_json(&bytes).unwrap(), m);
    let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let compact = serde_json::to_vec(&value).unwrap();
    assert_eq!(WebManifest::from_json(&compact).unwrap(), m);
    assert!(matches!(
        WebManifest::from_canonical_json(&compact),
        Err(ManifestError::NotCanonical)
    ));
    let mut extra = value.clone();
    extra["note"] = serde_json::Value::String("x".to_owned());
    let extra = serde_json::to_vec_pretty(&extra).unwrap();
    assert!(matches!(WebManifest::from_json(&extra), Err(ManifestError::Json(_))));
    let mut no_newline = bytes.clone();
    no_newline.pop();
    assert!(WebManifest::from_canonical_json(&no_newline).is_err());
}

#[test]
fn refuses_a_manifest_larger_than_the_desktop_app_reads_before_parsing_it() {
    let huge = vec![b' '; (1 << 20) + 1];
    assert!(matches!(WebManifest::from_json(&huge), Err(ManifestError::TooLarge)));
}

#[test]
fn check_build_names_every_file_that_differs() {
    let dir = build();
    let m = WebManifest::of_build(dir.path(), versions()).unwrap();
    m.check_build(dir.path()).unwrap();
    // A new host config, the manifest and its signature change nothing.
    write(dir.path(), "_headers", b"other");
    write(dir.path(), "vercel.json", b"{}");
    write(dir.path(), MANIFEST_PATH, &m.to_json().unwrap());
    write(dir.path(), SIGNATURE_PATH, b"sig");
    m.check_build(dir.path()).unwrap();

    write(dir.path(), "index.html", b"changed");
    write(dir.path(), "assets/new.js", b"new");
    fs::remove_file(dir.path().join("icons/icon-192.png")).unwrap();
    let err = m.check_build(dir.path()).unwrap_err().to_string();
    assert!(
        err.contains("changed since the manifest was written: index.html"),
        "{err}"
    );
    assert!(err.contains("in the build but not listed: assets/new.js"), "{err}");
    assert!(err.contains("listed but not in the build: icons/icon-192.png"), "{err}");
}

#[test]
fn write_build_manifest_writes_the_manifest_and_drops_a_stale_signature() {
    let dir = build();
    write(dir.path(), SIGNATURE_PATH, b"a signature of another manifest");
    let m = write_build_manifest(dir.path(), versions()).unwrap();
    assert_eq!(fs::read(dir.path().join(MANIFEST_PATH)).unwrap(), m.to_json().unwrap());
    assert!(!dir.path().join(SIGNATURE_PATH).exists());
    assert_eq!(m.files.len(), FILES.len());
    assert_eq!(m.files[0].sha256, sha256(FILES[5].1));
}
