// SPDX-License-Identifier: Apache-2.0

//! The pipeline against the code that consumes what it makes: the names of the values the desktop app compiles in
//! are read from the desktop app's own source. A name changed on one side only would build an app that silently
//! checks nothing (`update/release.rs`: a build without its release values checks nothing).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};

use release_pipeline::plan::APP_ENV;

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The names of every `option_env!("…")` in a source file, in order.
fn option_env_names(file: &str) -> Vec<String> {
    let text = fs::read_to_string(repo().join(file)).unwrap();
    text.split("option_env!(\"")
        .skip(1)
        .map(|rest| rest.split('"').next().unwrap().to_owned())
        .collect()
}

#[test]
fn the_app_env_is_what_the_desktop_app_compiles_in() {
    let mut desktop = option_env_names("apps/desktop/src-tauri/src/update/release.rs");
    desktop.extend(option_env_names("apps/desktop/src-tauri/src/setup/wsl_host.rs"));
    assert_eq!(desktop, APP_ENV);
}
