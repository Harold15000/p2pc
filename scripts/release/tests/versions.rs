// SPDX-License-Identifier: Apache-2.0

//! One version in the whole tree (H2 §14): a release is one tag, and the hub, the agent, the CLI, the desktop app and
//! the web app it ships all carry that tag's version. [`version::check_repository`] checks the workspace and the desktop
//! app against the tag when a release is made; this test keeps every other place in step with the workspace on every
//! change, so a version raised in one place only fails here rather than at the release:
//!
//! - every workspace member's `version` (or `version.workspace = true`);
//! - the `version` of every internal `path` dependency, in the workspace and in the desktop app (its own workspace);
//! - the local packages of both `Cargo.lock` files (`cargo update -w` after a raise);
//! - the desktop app's `Cargo.toml` and `tauri.conf.json` ([`version::check_repository`]);
//! - `apps/web/package.json` and its `package-lock.json`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};

use release_pipeline::version::{self, APP_MANIFEST, WORKSPACE_MANIFEST};

const APP_LOCK: &str = "apps/desktop/src-tauri/Cargo.lock";
const WORKSPACE_LOCK: &str = "Cargo.lock";
const WEB_PACKAGE: &str = "apps/web/package.json";
const WEB_LOCK: &str = "apps/web/package-lock.json";

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Every place in the tree whose version differs from the workspace's, one line each, starting with the file.
fn problems(root: &Path) -> Vec<String> {
    let mut found = Vec::new();
    let Some(workspace) = toml_file(root, WORKSPACE_MANIFEST, &mut found) else {
        return found;
    };
    let Some(want) = workspace
        .get("workspace")
        .and_then(|w| w.get("package"))
        .and_then(|p| p.get("version"))
        .and_then(toml::Value::as_str)
        .map(str::to_owned)
    else {
        found.push(format!("{WORKSPACE_MANIFEST}: no [workspace.package] version"));
        return found;
    };
    let differs =
        |file: &str, what: &str, version: &str| format!("{file}: {what} is {version:?}, not the workspace's {want:?}");

    // The workspace's own dependencies, then each member's version and dependencies.
    path_dependencies(WORKSPACE_MANIFEST, &workspace, &want, &mut found);
    let members = workspace
        .get("workspace")
        .and_then(|w| w.get("members"))
        .and_then(toml::Value::as_array)
        .map(|m| {
            m.iter()
                .filter_map(toml::Value::as_str)
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    for member in members {
        let file = format!("{member}/Cargo.toml");
        let Some(manifest) = toml_file(root, &file, &mut found) else {
            continue;
        };
        match manifest.get("package").and_then(|p| p.get("version")) {
            Some(toml::Value::String(version)) if *version != want => {
                found.push(differs(&file, "the package version", version));
            }
            Some(toml::Value::String(_)) => {}
            Some(toml::Value::Table(t)) if t.get("workspace").and_then(toml::Value::as_bool) == Some(true) => {}
            _ => found.push(format!("{file}: no package version")),
        }
        path_dependencies(&file, &manifest, &want, &mut found);
    }

    // The desktop app (its own workspace): its version and Tauri configuration as the release checks them, then its
    // dependencies on the workspace's crates.
    match semver::Version::parse(&want) {
        Ok(version) => match version::check_repository(root, &version) {
            Ok(()) => {}
            Err(version::VersionError::Mismatch { file, found: was, .. }) => {
                found.push(differs(&file, "the version", &was));
            }
            Err(other) => found.push(other.to_string()),
        },
        Err(e) => found.push(format!("{WORKSPACE_MANIFEST}: {want:?} is not a version: {e}")),
    }
    if let Some(app) = toml_file(root, APP_MANIFEST, &mut found) {
        path_dependencies(APP_MANIFEST, &app, &want, &mut found);
    }

    // The lock files: a package without a `source` is one of ours (`cargo update -w` after a raise).
    for lock in [WORKSPACE_LOCK, APP_LOCK] {
        let Some(doc) = toml_file(root, lock, &mut found) else {
            continue;
        };
        let packages = doc
            .get("package")
            .and_then(toml::Value::as_array)
            .cloned()
            .unwrap_or_default();
        for package in packages.iter().filter(|p| p.get("source").is_none()) {
            let name = package.get("name").and_then(toml::Value::as_str).unwrap_or("?");
            let version = package.get("version").and_then(toml::Value::as_str).unwrap_or("");
            if version != want {
                found.push(differs(lock, &format!("{name}'s locked version"), version));
            }
        }
    }

    // The web app: its package and the lock file's copy of it.
    if let Some(package) = json_file(root, WEB_PACKAGE, &mut found) {
        let version = package.get("version").and_then(serde_json::Value::as_str).unwrap_or("");
        if version != want {
            found.push(differs(WEB_PACKAGE, "the version", version));
        }
    }
    if let Some(lock) = json_file(root, WEB_LOCK, &mut found) {
        let top = lock.get("version").and_then(serde_json::Value::as_str).unwrap_or("");
        if top != want {
            found.push(differs(WEB_LOCK, "the version", top));
        }
        let root_package = lock
            .pointer("/packages/")
            .and_then(|p| p.get("version"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        if root_package != want {
            found.push(differs(WEB_LOCK, "packages[\"\"].version", root_package));
        }
    }
    found
}

/// The `version` of each `path` dependency in `manifest`, in every dependency table: `[workspace.dependencies]`,
/// `[dependencies]`, `[dev-dependencies]`, `[build-dependencies]` and their `[target.'cfg(…)'.…]` forms.
fn path_dependencies(file: &str, manifest: &toml::Table, want: &str, found: &mut Vec<String>) {
    fn add<'a>(tables: &mut Vec<(String, &'a toml::Table)>, prefix: &str, table: &'a toml::Table) {
        for kind in ["dependencies", "dev-dependencies", "build-dependencies"] {
            if let Some(deps) = table.get(kind).and_then(toml::Value::as_table) {
                tables.push((format!("{prefix}{kind}"), deps));
            }
        }
    }
    let mut tables = Vec::new();
    add(&mut tables, "", manifest);
    if let Some(targets) = manifest.get("target").and_then(toml::Value::as_table) {
        for (cfg, table) in targets {
            if let Some(table) = table.as_table() {
                add(&mut tables, &format!("target.{cfg}."), table);
            }
        }
    }
    if let Some(deps) = manifest
        .get("workspace")
        .and_then(|w| w.get("dependencies"))
        .and_then(toml::Value::as_table)
    {
        tables.push(("workspace.dependencies".to_owned(), deps));
    }
    for (section, deps) in tables {
        for (name, dep) in deps {
            let Some(dep) = dep.as_table().filter(|d| d.contains_key("path")) else {
                continue;
            };
            if let Some(version) = dep.get("version").and_then(toml::Value::as_str)
                && version != want
            {
                found.push(format!(
                    "{file}: [{section}] {name} asks for version {version:?}, not the workspace's {want:?}"
                ));
            }
        }
    }
}

fn read(root: &Path, file: &str, found: &mut Vec<String>) -> Option<String> {
    fs::read_to_string(root.join(file))
        .map_err(|e| found.push(format!("{file}: cannot read it: {e}")))
        .ok()
}

fn toml_file(root: &Path, file: &str, found: &mut Vec<String>) -> Option<toml::Table> {
    read(root, file, found)?
        .parse::<toml::Table>()
        .map_err(|e| found.push(format!("{file}: not TOML: {e}")))
        .ok()
}

fn json_file(root: &Path, file: &str, found: &mut Vec<String>) -> Option<serde_json::Value> {
    serde_json::from_str(&read(root, file, found)?)
        .map_err(|e| found.push(format!("{file}: not JSON: {e}")))
        .ok()
}

#[test]
fn this_tree_carries_one_version() {
    let found = problems(&repo());
    assert!(
        found.is_empty(),
        "versions differ from the workspace's:\n{}",
        found.join("\n")
    );
}

/// A tree whose versions all agree, at `0.2.0-beta.1`.
struct Tree(tempfile::TempDir);

impl Tree {
    fn new() -> Self {
        let tree = Self(tempfile::tempdir().unwrap());
        tree.write(
            WORKSPACE_MANIFEST,
            "[workspace]\nmembers = [\"crates/a\", \"crates/b\"]\nexclude = [\"apps/desktop/src-tauri\"]\n\n\
             [workspace.package]\nversion = \"0.2.0-beta.1\"\n\n\
             [workspace.dependencies]\nserde = \"1\"\n",
        );
        tree.write(
            "crates/a/Cargo.toml",
            "[package]\nname = \"a\"\nversion.workspace = true\n\n[dependencies]\nserde.workspace = true\n",
        );
        tree.write(
            "crates/b/Cargo.toml",
            "[package]\nname = \"b\"\nversion = \"0.2.0-beta.1\"\n\n\
             [dependencies]\na = { version = \"0.2.0-beta.1\", path = \"../a\" }\n\n\
             [dev-dependencies]\nb = { path = \".\", version = \"0.2.0-beta.1\", features = [\"x\"] }\n\n\
             [target.'cfg(windows)'.dependencies]\na = { path = \"../a\", version = \"0.2.0-beta.1\" }\n",
        );
        tree.write(
            WORKSPACE_LOCK,
            "version = 4\n\n\
             [[package]]\nname = \"a\"\nversion = \"0.2.0-beta.1\"\n\n\
             [[package]]\nname = \"b\"\nversion = \"0.2.0-beta.1\"\n\n\
             [[package]]\nname = \"serde\"\nversion = \"1.0.0\"\n\
             source = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
        );
        tree.write(
            APP_MANIFEST,
            "[package]\nname = \"p2pc-desktop\"\nversion = \"0.2.0-beta.1\"\n\n\
             [dependencies]\na = { version = \"0.2.0-beta.1\", path = \"../../../crates/a\" }\n",
        );
        tree.write(version::TAURI_CONF, "{\"productName\": \"P2PC\"}\n");
        tree.write(
            APP_LOCK,
            "version = 4\n\n\
             [[package]]\nname = \"a\"\nversion = \"0.2.0-beta.1\"\n\n\
             [[package]]\nname = \"p2pc-desktop\"\nversion = \"0.2.0-beta.1\"\n",
        );
        tree.write(
            WEB_PACKAGE,
            "{\n  \"name\": \"p2pc-web\",\n  \"version\": \"0.2.0-beta.1\",\n  \"p2pc\": {\"minHubVersion\": \"0.2.0-0\"}\n}\n",
        );
        tree.write(
            WEB_LOCK,
            "{\"name\": \"p2pc-web\", \"version\": \"0.2.0-beta.1\", \"lockfileVersion\": 3,\n\
             \"packages\": {\"\": {\"name\": \"p2pc-web\", \"version\": \"0.2.0-beta.1\"},\n\
             \"node_modules/x\": {\"version\": \"1.0.0\"}}}\n",
        );
        tree
    }

    fn root(&self) -> &Path {
        self.0.path()
    }

    fn write(&self, file: &str, text: &str) {
        let path = self.root().join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    /// Replaces the one `from` in `file` with `to`.
    fn edit(&self, file: &str, from: &str, to: &str) {
        let path = self.root().join(file);
        let text = fs::read_to_string(&path).unwrap();
        assert_eq!(text.matches(from).count(), 1, "{file}: {from:?}");
        fs::write(path, text.replacen(from, to, 1)).unwrap();
    }
}

#[test]
fn a_tree_with_one_version_passes() {
    let tree = Tree::new();
    assert_eq!(problems(tree.root()), Vec::<String>::new());
}

#[test]
fn each_place_that_differs_is_named() {
    let old = "\"0.1.0\"";
    let cases: [(&str, &str, &str); 11] = [
        (
            "crates/b/Cargo.toml",
            "version = \"0.2.0-beta.1\"\n\n[dependencies]",
            "version = \"0.1.0\"\n\n[dependencies]",
        ),
        (
            "crates/b/Cargo.toml",
            "a = { version = \"0.2.0-beta.1\"",
            "a = { version = \"0.1.0\"",
        ),
        (
            "crates/b/Cargo.toml",
            "b = { path = \".\", version = \"0.2.0-beta.1\"",
            "b = { path = \".\", version = \"0.1.0\"",
        ),
        (
            "crates/b/Cargo.toml",
            "a = { path = \"../a\", version = \"0.2.0-beta.1\"",
            "a = { path = \"../a\", version = \"0.1.0\"",
        ),
        (
            WORKSPACE_LOCK,
            "name = \"b\"\nversion = \"0.2.0-beta.1\"",
            "name = \"b\"\nversion = \"0.1.0\"",
        ),
        (
            APP_MANIFEST,
            "name = \"p2pc-desktop\"\nversion = \"0.2.0-beta.1\"",
            "name = \"p2pc-desktop\"\nversion = \"0.1.0\"",
        ),
        (
            APP_MANIFEST,
            "a = { version = \"0.2.0-beta.1\"",
            "a = { version = \"0.1.0\"",
        ),
        (
            APP_LOCK,
            "name = \"p2pc-desktop\"\nversion = \"0.2.0-beta.1\"",
            "name = \"p2pc-desktop\"\nversion = \"0.1.0\"",
        ),
        (WEB_PACKAGE, "\"version\": \"0.2.0-beta.1\"", "\"version\": \"0.1.0\""),
        (
            WEB_LOCK,
            "\"version\": \"0.2.0-beta.1\", \"lockfileVersion\"",
            "\"version\": \"0.1.0\", \"lockfileVersion\"",
        ),
        (
            WEB_LOCK,
            "{\"name\": \"p2pc-web\", \"version\": \"0.2.0-beta.1\"}",
            "{\"name\": \"p2pc-web\", \"version\": \"0.1.0\"}",
        ),
    ];
    for (file, from, to) in cases {
        let tree = Tree::new();
        tree.edit(file, from, to);
        let found = problems(tree.root());
        assert_eq!(found.len(), 1, "{file}: {to:?}: {found:?}");
        assert!(
            found[0].starts_with(file) && found[0].contains(old),
            "{file}: {to:?}: {found:?}"
        );
    }

    // A Tauri configuration that names a version names this one too.
    let tree = Tree::new();
    tree.write(
        version::TAURI_CONF,
        "{\"productName\": \"P2PC\", \"version\": \"0.1.0\"}\n",
    );
    let found = problems(tree.root());
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains(version::TAURI_CONF), "{found:?}");
}

#[test]
fn a_registry_package_or_an_external_dependency_is_not_ours() {
    let tree = Tree::new();
    // serde 1.0.0 in the lock, `serde = "1"` and a registry `x` 1.0.0 in the web lock stay as they are.
    tree.edit(
        "crates/a/Cargo.toml",
        "serde.workspace = true",
        "serde = { version = \"1\" }",
    );
    assert_eq!(problems(tree.root()), Vec::<String>::new());
}

#[test]
fn a_missing_or_unreadable_file_is_named() {
    for file in [WORKSPACE_LOCK, APP_LOCK, WEB_PACKAGE, WEB_LOCK, "crates/a/Cargo.toml"] {
        let tree = Tree::new();
        fs::remove_file(tree.root().join(file)).unwrap();
        let found = problems(tree.root());
        assert!(found.iter().any(|p| p.starts_with(file)), "{file}: {found:?}");
    }
    let tree = Tree::new();
    tree.write(WEB_PACKAGE, "{");
    let found = problems(tree.root());
    assert!(found.iter().any(|p| p.starts_with(WEB_PACKAGE)), "{found:?}");
}
