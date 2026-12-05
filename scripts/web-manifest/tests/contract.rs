// SPDX-License-Identifier: Apache-2.0

//! The manifest's contract with the desktop app that reads it (`apps/desktop/src-tauri/src/update/web.rs`, T2-45):
//! the same paths at the origin, the same limits, and the same rule for a listed path (`is_safe_manifest_path`). The
//! desktop app is its own workspace, so this test reads its source: a change on either side fails here until both
//! agree.

// Helpers and fixtures unwrap freely: a panic is the failure message of a test.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;

use web_manifest::manifest::{
    MANIFEST_PATH, MAX_FILE_BYTES, MAX_FILES, MAX_MANIFEST_BYTES, MAX_PATH_BYTES, MAX_SIGNATURE_BYTES, SIGNATURE_PATH,
    is_safe_path,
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

/// The desktop's `is_safe_manifest_path`, read from its source: the longest path, and the bytes a segment may hold
/// besides ASCII letters and digits.
#[derive(Debug)]
struct DesktopPathRule {
    max_len: usize,
    extra: BTreeSet<u8>,
}

/// The body of `pub fn is_safe_manifest_path`, up to the `}` that closes it at the start of a line.
fn desktop_path_rule_body(source: &str) -> &str {
    let start = source
        .find("pub fn is_safe_manifest_path(path: &str) -> bool {")
        .unwrap_or_else(|| panic!("{DESKTOP} has no `pub fn is_safe_manifest_path(path: &str) -> bool`"));
    let body = &source[start..];
    &body[..body.find("\n}\n").expect("the end of is_safe_manifest_path")]
}

/// The rule of that body, or what in it this test cannot read: a desktop rule of another shape must be compared again
/// by hand, and this test changed with it.
fn desktop_path_rule(source: &str) -> Result<DesktopPathRule, String> {
    let body = desktop_path_rule_body(source);
    for needed in [
        "!path.is_empty()",
        "path.split('/').all(",
        ".is_empty()",
        "!= \".\"",
        "!= \"..\"",
        ".bytes()",
        "b.is_ascii_alphanumeric() || matches!(b, ",
    ] {
        if !body.contains(needed) {
            return Err(format!("is_safe_manifest_path no longer has `{needed}`"));
        }
    }
    let len = body
        .split_once("path.len() <= ")
        .ok_or("is_safe_manifest_path no longer has `path.len() <= `")?
        .1;
    let digits: String = len.chars().take_while(|c| c.is_ascii_digit() || *c == '_').collect();
    let max_len = digits
        .replace('_', "")
        .parse()
        .map_err(|_| format!("`path.len() <= {digits}`"))?;
    let class = body.split_once("matches!(b, ").ok_or("no `matches!(b, `")?.1;
    let class = class.split_once(')').ok_or("no `)` after `matches!(b, `")?.0;
    let mut extra = BTreeSet::new();
    for literal in class.split('|').map(str::trim) {
        match literal.as_bytes() {
            [b'b', b'\'', byte, b'\''] if *byte != b'\\' => {
                extra.insert(*byte);
            }
            _ => {
                return Err(format!(
                    "`{literal}` in `matches!(b, {class})` is not a plain byte literal"
                ));
            }
        }
    }
    Ok(DesktopPathRule { max_len, extra })
}

/// Where `is_safe_path` and the desktop's rule disagree: its length limit, and each of the 256 bytes in a segment.
fn path_rule_differences(rule: &DesktopPathRule) -> Vec<String> {
    let mut differences = Vec::new();
    if rule.max_len != MAX_PATH_BYTES {
        differences.push(format!(
            "the desktop takes paths of up to {} bytes, web-manifest up to {MAX_PATH_BYTES}",
            rule.max_len
        ));
    }
    // `/` separates the segments on both sides (the desktop's `split('/')` is checked by `desktop_path_rule`).
    for byte in (0..=u8::MAX).filter(|b| *b != b'/') {
        // A byte above 0x7f is not a `char` of one byte: as U+0080..U+00FF it is two bytes, both above 0x7f, which
        // neither rule takes.
        let c = char::from(byte);
        let desktop = c
            .to_string()
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || rule.extra.contains(&b));
        let ours = is_safe_path(&format!("a{c}b"));
        if desktop != ours {
            differences.push(format!(
                "byte {byte:#04x}: the desktop takes it: {desktop}, web-manifest: {ours}"
            ));
        }
    }
    differences
}

#[test]
fn the_paths_web_manifest_lists_are_the_paths_the_desktop_app_fetches() {
    let source = std::fs::read_to_string(DESKTOP).unwrap();
    let rule = desktop_path_rule(&source).unwrap();
    assert_eq!(path_rule_differences(&rule), Vec::<String>::new());
    // The length limit itself, on both sides of it.
    assert!(is_safe_path(&"a".repeat(rule.max_len)));
    assert!(!is_safe_path(&"a".repeat(rule.max_len + 1)));
}

/// The comparison itself can fail: a desktop rule changed in either part is found.
#[test]
fn a_desktop_path_rule_that_changed_is_found() {
    let source = std::fs::read_to_string(DESKTOP).unwrap();
    let shorter = source.replace("path.len() <= 512", "path.len() <= 256");
    assert_ne!(
        shorter, source,
        "the desktop's length limit is no longer written `path.len() <= 512`"
    );
    let differences = path_rule_differences(&desktop_path_rule(&shorter).unwrap());
    assert_eq!(
        differences,
        ["the desktop takes paths of up to 256 bytes, web-manifest up to 512"]
    );

    let no_tilde = source.replace("b'.' | b'_' | b'~' | b'-'", "b'.' | b'_' | b'-'");
    assert_ne!(
        no_tilde, source,
        "the desktop's byte class is no longer written `b'.' | b'_' | b'~' | b'-'`"
    );
    let differences = path_rule_differences(&desktop_path_rule(&no_tilde).unwrap());
    assert_eq!(
        differences,
        ["byte 0x7e: the desktop takes it: false, web-manifest: true"]
    );

    let plus = source.replace("b'.' | b'_' | b'~' | b'-'", "b'.' | b'_' | b'~' | b'-' | b'+'");
    let differences = path_rule_differences(&desktop_path_rule(&plus).unwrap());
    assert_eq!(
        differences,
        ["byte 0x2b: the desktop takes it: true, web-manifest: false"]
    );

    let other_shape = source.replace("path.split('/').all(", "path.split('/').any(");
    assert!(desktop_path_rule(&other_shape).is_err());
}
