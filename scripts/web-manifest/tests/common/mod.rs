// SPDX-License-Identifier: Apache-2.0

//! A web build on disk for the tests: a few files as the Vite build writes them, with Cloudflare Pages' `_headers`.

// Helpers unwrap freely: a panic is the failure message of a test. Not every test file uses every helper.
#![allow(clippy::unwrap_used, clippy::expect_used, dead_code)]

use std::fs;
use std::path::Path;

use minisign::KeyPair;
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use web_manifest::manifest::{ManifestFile, Versions};

/// The files of the build, out of order.
pub const FILES: [(&str, &[u8]); 6] = [
    ("pair/index.html", b"<!doctype html><title>P2PC</title>\n"),
    ("index.html", b"<!doctype html><title>P2PC</title>\n"),
    ("assets/index-1a2b3c.js", b"console.log(1);\n"),
    ("assets/p2pc_device_wasm_bg-4d5e6f.wasm", b"\0asm\x01\0\0\0"),
    ("icons/icon-192.png", b"\x89PNG\r\n\x1a\n"),
    ("assets.js", b"// sorts before assets/ byte by byte\n"),
];

pub const HEADERS: &[u8] = b"/*\n  X-Content-Type-Options: nosniff\n";

pub fn write(root: &Path, path: &str, bytes: &[u8]) {
    let file = root.join(path);
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    fs::write(file, bytes).unwrap();
}

/// A build directory with [`FILES`] and `_headers`.
pub fn build() -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    for (path, bytes) in FILES {
        write(dir.path(), path, bytes);
    }
    write(dir.path(), "_headers", HEADERS);
    dir
}

pub fn versions() -> Versions {
    Versions {
        web_version: "0.3.0".to_owned(),
        min_hub_version: "0.2.0".to_owned(),
    }
}

pub fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// [`FILES`] as the manifest lists them: sorted by path, byte by byte.
pub fn listed() -> Vec<ManifestFile> {
    let mut files: Vec<ManifestFile> = FILES
        .iter()
        .map(|(path, bytes)| ManifestFile {
            path: (*path).to_owned(),
            sha256: sha256(bytes),
        })
        .collect();
    files.sort_by(|a, b| a.path.cmp(&b.path));
    files
}

/// A throwaway key pair; no key lives in the repository.
pub fn keys() -> KeyPair {
    KeyPair::generate_unencrypted_keypair().unwrap()
}

/// A package.json with the web app's versions.
pub fn package_json(version: &str, min_hub: &str) -> String {
    format!(
        r#"{{"name": "p2pc-web", "version": "{version}", "p2pc": {{"minHubVersion": "{min_hub}"}}, "private": true}}"#
    )
}
