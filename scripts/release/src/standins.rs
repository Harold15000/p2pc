// SPDX-License-Identifier: Apache-2.0

//! Stand-ins for the builds a dry run cannot make on its host: the Windows installer (Windows only), the node image
//! (root only), the Linux release (a musl C compiler) and the web build (clang for wasm32). Each is small and plainly
//! not the real thing, named and laid out as the real build names and lays out its output, so that every later step of
//! the pipeline runs for real on it. The template bundle is the real one, compiled from `templates/` with the release
//! rules, when a directory is given.
//!
//! Only `dry-run.sh --stand-ins` and the tests use them; nothing here is ever staged by the release workflow.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::Context;
use semver::Version;
use templates_bundle::bundle::compile_dir;
use templates_bundle::check::Mode;
use web_manifest::manifest::{Versions, sha256_hex, write_build_manifest};

use crate::plan::{TEMPLATES_JSON, installer_name};

/// Where the stand-ins were written.
#[derive(Debug, Clone)]
pub struct StandIns {
    pub installer: PathBuf,
    pub image: PathBuf,
    pub linux_dist: PathBuf,
    pub web_dist: PathBuf,
    pub templates: PathBuf,
}

/// The versions the stand-ins carry.
#[derive(Debug, Clone)]
pub struct StandInVersions {
    /// The release's version (the installer's and the Linux binaries').
    pub release: Version,
    pub image: Version,
    pub web: Version,
    pub web_min_hub: Version,
}

/// The four binaries of a Linux release (`scripts/release.sh`), as they are named in its tarballs.
pub const LINUX_BINARIES: [&str; 4] = ["p2pc-server", "p2pc", "p2pc-agent", "p2pc-shim"];
/// The Linux release's target the image builder takes its binaries from.
pub const LINUX_TARGET: &str = "x86_64-unknown-linux-musl";

/// Writes the stand-ins into `out`, which must not exist; the bundle is compiled from `templates_dir` in release mode.
pub fn write_stand_ins(out: &Path, versions: &StandInVersions, templates_dir: &Path) -> anyhow::Result<StandIns> {
    anyhow::ensure!(
        !out.exists(),
        "{} already exists: write the stand-ins into a new directory",
        out.display()
    );
    let write = |path: &Path, bytes: &[u8]| -> anyhow::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).with_context(|| format!("cannot create {}", parent.display()))?;
        }
        fs::write(path, bytes).with_context(|| format!("cannot write {}", path.display()))
    };
    let release = &versions.release;

    let installer = out.join("app").join(installer_name(release));
    write(
        &installer,
        format!("P2PC {release}: a dry-run stand-in for the Windows installer, not a program.\n").as_bytes(),
    )?;

    let image_name = format!("p2pc-node-{}.tar.gz", versions.image);
    let image = out.join("image").join(&image_name);
    // As the real image does, it carries the release's agent and hub: another release, another image.
    let image_bytes = format!(
        "P2PC node image {}, with the agent and the hub of {release}: a dry-run stand-in, not an image.\n",
        versions.image
    );
    write(&image, image_bytes.as_bytes())?;
    write(
        &out.join("image").join(format!("{image_name}.sha256")),
        format!("{}  {image_name}\n", sha256_hex(image_bytes.as_bytes())).as_bytes(),
    )?;

    // As scripts/release.sh lays it out: a tarball per binary, the deploy files, and SHA256SUMS of them all.
    let linux_dist = out.join("linux");
    let mut files: Vec<(String, Vec<u8>)> = LINUX_BINARIES
        .iter()
        .map(|bin| {
            (
                format!("{bin}-{release}-{LINUX_TARGET}.tar.gz"),
                format!("{bin} {release} ({LINUX_TARGET}): a dry-run stand-in, not an archive.\n").into_bytes(),
            )
        })
        .collect();
    files.push((
        "install-server.sh".to_owned(),
        b"#!/bin/sh\n# A dry-run stand-in for deploy/linux/install-server.sh.\nexit 1\n".to_vec(),
    ));
    files.sort();
    let mut sums = String::new();
    for (name, bytes) in &files {
        write(&linux_dist.join(name), bytes)?;
        sums.push_str(&format!("{}  {name}\n", sha256_hex(bytes)));
    }
    write(&linux_dist.join("SHA256SUMS"), sums.as_bytes())?;

    // A web build as the Vite build lays it out, with the manifest `web-manifest write` writes.
    let web_dist = out.join("web");
    write(
        &web_dist.join("index.html"),
        b"<!doctype html>\n<title>P2PC dry run</title>\n",
    )?;
    write(
        &web_dist.join("assets/app.js"),
        b"// A dry-run stand-in for the web app.\n",
    )?;
    write(&web_dist.join("_headers"), b"/*\n  X-Content-Type-Options: nosniff\n")?;
    write_build_manifest(
        &web_dist,
        Versions {
            web_version: versions.web.to_string(),
            min_hub_version: versions.web_min_hub.to_string(),
        },
    )?;

    let (_, bundle) = compile_dir(templates_dir, Mode::Release)
        .with_context(|| format!("cannot compile {} with the release rules", templates_dir.display()))?;
    let templates = out.join(TEMPLATES_JSON);
    write(&templates, &bundle)?;

    Ok(StandIns {
        installer,
        image,
        linux_dist,
        web_dist,
        templates,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use web_manifest::manifest::{MANIFEST_PATH, WebManifest};

    use super::*;

    /// The repository's `templates/`.
    pub(crate) fn templates_dir() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../templates")
    }

    pub(crate) fn versions() -> StandInVersions {
        StandInVersions {
            release: Version::parse("0.2.0-beta.1").unwrap(),
            image: Version::parse("0.3.0").unwrap(),
            web: Version::parse("0.1.0").unwrap(),
            web_min_hub: Version::parse(crate::plan::tests::WEB_MIN_HUB).unwrap(),
        }
    }

    #[test]
    fn the_stand_ins_are_named_and_laid_out_as_the_real_builds() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("inputs");
        let s = write_stand_ins(&out, &versions(), &templates_dir()).unwrap();

        assert_eq!(s.installer, out.join("app/P2PC_0.2.0-beta.1_x64-setup.exe"));
        assert_eq!(s.image, out.join("image/p2pc-node-0.3.0.tar.gz"));
        let sha = web_manifest::manifest::sha256_hex(&fs::read(&s.image).unwrap());
        assert_eq!(
            fs::read_to_string(out.join("image/p2pc-node-0.3.0.tar.gz.sha256")).unwrap(),
            format!("{sha}  p2pc-node-0.3.0.tar.gz\n")
        );

        // The Linux release: one tarball per binary, listed in SHA256SUMS like `scripts/release.sh` lists them.
        let sums = fs::read_to_string(s.linux_dist.join("SHA256SUMS")).unwrap();
        for bin in LINUX_BINARIES {
            let name = format!("{bin}-0.2.0-beta.1-x86_64-unknown-linux-musl.tar.gz");
            let bytes = fs::read(s.linux_dist.join(&name)).unwrap();
            let line = format!("{}  {name}", web_manifest::manifest::sha256_hex(&bytes));
            assert!(sums.lines().any(|l| l == line), "{name} in\n{sums}");
        }

        // The web build: a manifest that `web-manifest write` would write, for the build beside it.
        let manifest = WebManifest::from_canonical_json(&fs::read(s.web_dist.join(MANIFEST_PATH)).unwrap()).unwrap();
        assert_eq!(manifest.web_version, "0.1.0");
        manifest.check_build(&s.web_dist).unwrap();

        // Every stand-in says what it is.
        let installer = fs::read_to_string(&s.installer).unwrap();
        assert!(installer.contains("stand-in"), "{installer}");

        // `out` must be new.
        assert!(write_stand_ins(&out, &versions(), &templates_dir()).is_err());
    }

    #[test]
    fn a_stand_in_image_is_its_releases_own_build() {
        // As the real image carries its release's agent and hub, two releases' images differ at one image version.
        let dir = tempfile::tempdir().unwrap();
        let first = write_stand_ins(&dir.path().join("first"), &versions(), &templates_dir()).unwrap();
        let next = StandInVersions {
            release: Version::parse("0.2.0-beta.2").unwrap(),
            ..versions()
        };
        let second = write_stand_ins(&dir.path().join("second"), &next, &templates_dir()).unwrap();
        assert_eq!(first.image.file_name(), second.image.file_name());
        assert_ne!(fs::read(&first.image).unwrap(), fs::read(&second.image).unwrap());
    }

    #[test]
    fn the_bundle_is_compiled_from_the_repositorys_templates_with_the_release_rules() {
        let templates = templates_dir();
        let dir = tempfile::tempdir().unwrap();
        let s = write_stand_ins(&dir.path().join("inputs"), &versions(), &templates).unwrap();
        let (_, expected) =
            templates_bundle::bundle::compile_dir(&templates, templates_bundle::check::Mode::Release).unwrap();
        assert_eq!(fs::read(&s.templates).unwrap(), expected);
    }
}
