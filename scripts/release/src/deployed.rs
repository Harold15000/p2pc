// SPDX-License-Identifier: Apache-2.0

//! The deploy order (§9.6 item 1, `deploy/web/README.md`): a release's web build is deployed before its app update is
//! published. On every update the desktop app raises its high-water mark to the web version of its own release, so an
//! app update published first would find an older build at the origin and warn the user about a rollback.
//!
//! [`check_deployed_web`] reads the origin as the desktop app verifies it (`update/web.rs`): the manifest and its
//! signature, checked with the release key, then every listed file. It passes when the origin serves this release's
//! build, or a newer signed build (one deployed between releases); it refuses anything else, and says what to do.

use minisign::PublicKey;
use semver::Version;
use web_manifest::manifest::{MANIFEST_PATH, SIGNATURE_PATH, sha256_hex};
use web_manifest::sign::verify_manifest;

use crate::staging::Release;
use crate::world::{FetchError, RangeFetch, get};

/// The caps of the desktop app's check (`update/web.rs`).
pub const MAX_MANIFEST_BYTES: u64 = 1 << 20;
pub const MAX_SIGNATURE_BYTES: u64 = 4096;
pub const MAX_FILE_BYTES: u64 = 64 << 20;

/// What the origin serves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeployedWeb {
    pub web_version: Version,
    pub min_hub_version: Version,
    /// The number of files checked.
    pub files: usize,
    /// A build newer than this release's (deployed between releases).
    pub newer: bool,
}

/// Why the origin does not serve this release's web build (or a newer one).
#[derive(Debug, thiserror::Error)]
pub enum DeployedError {
    #[error("could not read the web app at {origin}, so nothing is concluded: {source}")]
    Unreachable { origin: String, source: FetchError },
    #[error(
        "no web build is deployed at {origin} ({what} is missing): deploy this release's web build first \
         (deploy/web/README.md, \"A release, in this order\")"
    )]
    NotDeployed { origin: String, what: String },
    #[error("the web app at {origin} is not a build signed with the release key: {reason}")]
    NotSigned { origin: String, reason: String },
    #[error(
        "the web app at {origin} is web_version {deployed}, older than this release's {release}: deploy this \
         release's web build first (deploy/web/README.md, \"A release, in this order\")"
    )]
    Older {
        origin: String,
        deployed: Version,
        release: Version,
    },
    #[error(
        "the web app at {origin} is a build of web_version {version}, but not this release's: one web_version names \
         one build"
    )]
    OtherBuild { origin: String, version: Version },
    #[error("the web app at {origin} serves {path} unlike its signed manifest: {reason}")]
    Mismatch {
        origin: String,
        path: String,
        reason: String,
    },
}

/// Checks that the origin of `release` serves its web build, or a newer signed one.
pub fn check_deployed_web(
    fetch: &dyn RangeFetch,
    release: &Release,
    key: &PublicKey,
) -> Result<DeployedWeb, DeployedError> {
    let plan = &release.plan;
    let origin = plan.web.origin.as_str();
    let read = |path: &str, max: u64| match get(fetch, &format!("{origin}/{path}"), max) {
        Ok(body) => Ok(body),
        Err(FetchError::NotFound { .. }) => Err(DeployedError::NotDeployed {
            origin: origin.to_owned(),
            what: path.to_owned(),
        }),
        Err(source) => Err(DeployedError::Unreachable {
            origin: origin.to_owned(),
            source,
        }),
    };
    let not_signed = |reason: String| DeployedError::NotSigned {
        origin: origin.to_owned(),
        reason,
    };

    let manifest_bytes = read(MANIFEST_PATH, MAX_MANIFEST_BYTES)?;
    let signature = read(SIGNATURE_PATH, MAX_SIGNATURE_BYTES)?;
    let signature = String::from_utf8(signature).map_err(|_| not_signed("the signature is not UTF-8".to_owned()))?;
    let manifest = verify_manifest(&manifest_bytes, &signature, key).map_err(|e| not_signed(e.to_string()))?;
    let version = |text: &str| Version::parse(text).map_err(|e| not_signed(format!("{text:?}: {e}")));
    let web_version = version(&manifest.web_version)?;
    let min_hub_version = version(&manifest.min_hub_version)?;

    if web_version < plan.web.version {
        return Err(DeployedError::Older {
            origin: origin.to_owned(),
            deployed: web_version,
            release: plan.web.version.clone(),
        });
    }
    if web_version == plan.web.version && sha256_hex(&manifest_bytes) != plan.web.manifest_sha256 {
        return Err(DeployedError::OtherBuild {
            origin: origin.to_owned(),
            version: web_version,
        });
    }
    for file in &manifest.files {
        let mismatch = |reason: String| DeployedError::Mismatch {
            origin: origin.to_owned(),
            path: file.path.clone(),
            reason,
        };
        let body = match get(fetch, &format!("{origin}/{}", file.path), MAX_FILE_BYTES) {
            Ok(body) => body,
            Err(FetchError::NotFound { .. }) => return Err(mismatch("it is not served".to_owned())),
            Err(source) => {
                return Err(DeployedError::Unreachable {
                    origin: origin.to_owned(),
                    source,
                });
            }
        };
        let sha = sha256_hex(&body);
        if sha != file.sha256 {
            return Err(mismatch(format!(
                "its SHA-256 is {sha}, the manifest says {}",
                file.sha256
            )));
        }
    }
    let newer = web_version > plan.web.version;
    Ok(DeployedWeb {
        web_version,
        min_hub_version,
        files: manifest.files.len(),
        newer,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use std::fs;
    use std::path::{Path, PathBuf};

    use minisign::KeyPair;
    use web_manifest::manifest::{SIGNATURE_PATH, Versions, write_build_manifest};
    use web_manifest::sign::sign_build;

    use super::*;
    use crate::sign::sign_release;
    use crate::staging::tests::Fixture;
    use crate::world::{LocalWorld, WEB_DIR};

    /// A signed release, and a world for its plan.
    pub(crate) fn signed_release() -> (Fixture, PathBuf, Release) {
        let f = Fixture::new();
        let (dir, _) = f.staged("release");
        sign_release(&dir, &f.key.sk).unwrap();
        let release = Release::load(&dir).unwrap();
        (f, dir, release)
    }

    /// Copies a directory as `deploy-web` would.
    pub(crate) fn copy_dir(from: &Path, to: &Path) {
        for entry in fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let dest = to.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                fs::create_dir_all(&dest).unwrap();
                copy_dir(&entry.path(), &dest);
            } else {
                fs::create_dir_all(to).unwrap();
                fs::copy(entry.path(), &dest).unwrap();
            }
        }
    }

    /// A small web build of `web_version`, signed with `key`, at `dir`.
    pub(crate) fn build(dir: &Path, web_version: &str, key: &minisign::SecretKey) {
        fs::create_dir_all(dir.join("assets")).unwrap();
        fs::write(
            dir.join("index.html"),
            format!("<!doctype html><title>{web_version}</title>"),
        )
        .unwrap();
        fs::write(dir.join("assets/app.js"), b"export const x = 2;\n").unwrap();
        write_build_manifest(
            dir,
            Versions {
                web_version: web_version.to_owned(),
                min_hub_version: "0.1.0".to_owned(),
            },
        )
        .unwrap();
        let sig = sign_build(dir, key).unwrap();
        fs::write(dir.join(SIGNATURE_PATH), sig).unwrap();
    }

    fn world_of(f: &Fixture) -> (PathBuf, LocalWorld) {
        let dir = f.out("world");
        let world = LocalWorld::new(&dir, &f.plan);
        (dir.join(WEB_DIR), world)
    }

    #[test]
    fn the_releases_build_deployed_passes() {
        let (f, dir, release) = signed_release();
        let (web, world) = world_of(&f);
        copy_dir(&dir.join("web"), &web);
        let deployed = check_deployed_web(&world, &release, &f.key.pk).unwrap();
        assert_eq!(deployed.web_version, f.plan.web.version);
        assert!(!deployed.newer);
        assert_eq!(deployed.files, 2);
    }

    #[test]
    fn nothing_deployed_or_an_older_build_says_to_deploy_first() {
        let (f, _, release) = signed_release();
        let (web, world) = world_of(&f);
        let err = check_deployed_web(&world, &release, &f.key.pk).unwrap_err();
        assert!(matches!(err, DeployedError::NotDeployed { .. }), "{err}");
        assert!(
            err.to_string().contains("deploy this release's web build first"),
            "{err}"
        );

        build(&web, "0.0.9", &f.key.sk);
        let err = check_deployed_web(&world, &release, &f.key.pk).unwrap_err();
        assert!(
            matches!(&err, DeployedError::Older { deployed, .. } if deployed.to_string() == "0.0.9"),
            "{err}"
        );
        assert!(
            err.to_string().contains("deploy this release's web build first"),
            "{err}"
        );
    }

    #[test]
    fn a_newer_signed_build_passes() {
        let (f, _, release) = signed_release();
        let (web, world) = world_of(&f);
        build(&web, "0.2.0", &f.key.sk);
        let deployed = check_deployed_web(&world, &release, &f.key.pk).unwrap();
        assert_eq!(deployed.web_version.to_string(), "0.2.0");
        assert!(deployed.newer);
    }

    #[test]
    fn another_build_of_the_same_web_version_is_refused() {
        let (f, _, release) = signed_release();
        let (web, world) = world_of(&f);
        build(&web, &f.plan.web.version.to_string(), &f.key.sk);
        let err = check_deployed_web(&world, &release, &f.key.pk).unwrap_err();
        assert!(matches!(err, DeployedError::OtherBuild { .. }), "{err}");
    }

    #[test]
    fn a_build_without_the_release_keys_signature_is_refused() {
        let (f, dir, release) = signed_release();
        let (web, world) = world_of(&f);
        copy_dir(&dir.join("web"), &web);
        let other = KeyPair::generate_unencrypted_keypair().unwrap();
        let foreign = sign_build(&web, &other.sk).unwrap();
        fs::write(web.join(SIGNATURE_PATH), foreign).unwrap();
        let err = check_deployed_web(&world, &release, &f.key.pk).unwrap_err();
        assert!(matches!(err, DeployedError::NotSigned { .. }), "{err}");

        fs::remove_file(web.join(SIGNATURE_PATH)).unwrap();
        let err = check_deployed_web(&world, &release, &f.key.pk).unwrap_err();
        assert!(
            matches!(err, DeployedError::NotDeployed { .. } | DeployedError::NotSigned { .. }),
            "{err}"
        );
    }

    #[test]
    fn a_changed_or_missing_file_is_refused_by_name() {
        let (f, dir, release) = signed_release();
        let (web, world) = world_of(&f);
        copy_dir(&dir.join("web"), &web);
        fs::write(web.join("index.html"), b"<script>steal()</script>").unwrap();
        let err = check_deployed_web(&world, &release, &f.key.pk).unwrap_err();
        assert!(
            matches!(&err, DeployedError::Mismatch { path, .. } if path == "index.html"),
            "{err}"
        );

        fs::copy(dir.join("web/index.html"), web.join("index.html")).unwrap();
        check_deployed_web(&world, &release, &f.key.pk).unwrap();
        fs::remove_file(web.join("assets/app.js")).unwrap();
        let err = check_deployed_web(&world, &release, &f.key.pk).unwrap_err();
        assert!(
            matches!(&err, DeployedError::Mismatch { path, .. } if path == "assets/app.js"),
            "{err}"
        );
    }
}
