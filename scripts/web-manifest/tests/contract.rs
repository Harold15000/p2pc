// SPDX-License-Identifier: Apache-2.0

//! The manifest's contract with the desktop app that reads it (`apps/desktop/src-tauri/src/update/web.rs`, T2-45):
//! the same paths at the origin and the same limits. The desktop app is its own workspace, so this test reads its
//! source: a change on either side fails here until both agree.

// Helpers and fixtures unwrap freely: a panic is the failure message of a test.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use web_manifest::manifest::{
    MANIFEST_PATH, MAX_FILE_BYTES, MAX_FILES, MAX_MANIFEST_BYTES, MAX_SIGNATURE_BYTES, SIGNATURE_PATH,
};

const DESKTOP: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../apps/desktop/src-tauri/src/update/web.rs"
);

/// The value of `pub const <name>: <type> = <value>;` in the desktop's source.
fn desktop_const(source: &str, name: &str) -> String {
    let prefix = format!("pub const {name}: ");
    let line = source
        .lines()
        .find(|line| line.starts_with(&prefix))
        .unwrap_or_else(|| panic!("{DESKTOP} has no `pub const {name}`"));
    let value = line.split_once(" = ").unwrap().1;
    value.strip_suffix(';').unwrap().trim().to_owned()
}

/// An integer as the desktop writes it: `4096`, `10_000`, `1 << 20`, `64 << 20`.
fn int(text: &str) -> u64 {
    match text.split_once(" << ") {
        Some((base, shift)) => int(base) << int(shift),
        None => text.replace('_', "").parse().unwrap(),
    }
}

#[test]
fn the_paths_and_the_limits_are_the_desktop_apps() {
    let source = std::fs::read_to_string(DESKTOP).unwrap();
    assert_eq!(desktop_const(&source, "MANIFEST_PATH"), format!("{MANIFEST_PATH:?}"));
    assert_eq!(desktop_const(&source, "SIGNATURE_PATH"), format!("{SIGNATURE_PATH:?}"));
    assert_eq!(
        int(&desktop_const(&source, "MAX_MANIFEST_BYTES")),
        MAX_MANIFEST_BYTES as u64
    );
    assert_eq!(
        int(&desktop_const(&source, "MAX_SIGNATURE_BYTES")),
        MAX_SIGNATURE_BYTES as u64
    );
    assert_eq!(int(&desktop_const(&source, "MAX_FILE_BYTES")), MAX_FILE_BYTES);
    assert_eq!(int(&desktop_const(&source, "MAX_FILES")), MAX_FILES as u64);
}
