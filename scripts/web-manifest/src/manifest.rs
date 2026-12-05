// SPDX-License-Identifier: Apache-2.0

//! `web-manifest.json`: what it lists, how it is written, and the rules every manifest keeps.
//!
//! A manifest lists every regular file under the build directory, but the ones in [`NOT_LISTED`] at its top: the
//! manifest and its signature, and the config files a static host reads and does not serve. The files are sorted by
//! path, byte by byte, and the JSON is written in one form only (two-space indents and a final newline), so the same
//! build always gives the same bytes. The rules are the desktop app's (T2-45): it refuses a manifest that breaks one,
//! so `write` refuses to write it and `sign` refuses to sign it.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use data_encoding::HEXLOWER;
use semver::Version;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// The manifest's path in the build directory and at the origin.
pub const MANIFEST_PATH: &str = "web-manifest.json";
/// Its signature's.
pub const SIGNATURE_PATH: &str = "web-manifest.json.minisig";
/// The largest manifest the desktop app reads.
pub const MAX_MANIFEST_BYTES: usize = 1 << 20;
/// The largest signature the desktop app reads.
pub const MAX_SIGNATURE_BYTES: usize = 4096;
/// The largest file the desktop app reads.
pub const MAX_FILE_BYTES: u64 = 64 << 20;
/// The most files a manifest may list.
pub const MAX_FILES: usize = 10_000;
/// The longest listed path.
pub const MAX_PATH_BYTES: usize = 512;
/// The files at the top of a build directory that are not listed: the manifest and its signature, and the config files
/// a host reads and does not serve (the desktop app would find a listed one missing and call the build tampered).
pub const NOT_LISTED: [&str; 4] = [MANIFEST_PATH, SIGNATURE_PATH, "_headers", "vercel.json"];

/// How many differences [`WebManifest::check_build`] names before it counts the rest.
const MAX_NAMED_DIFFERENCES: usize = 20;

/// One listed file: its path under the origin and the SHA-256 of its bytes, in lowercase hex.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestFile {
    pub path: String,
    pub sha256: String,
}

/// `web-manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebManifest {
    pub web_version: String,
    pub min_hub_version: String,
    pub files: Vec<ManifestFile>,
}

/// The versions of a web build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Versions {
    pub web_version: String,
    pub min_hub_version: String,
}

/// Why a manifest could not be written or read.
#[derive(Debug, thiserror::Error)]
pub enum ManifestError {
    /// A file or a directory could not be read.
    #[error("cannot read {}: {source}", .path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    /// `package.json` does not hold the versions.
    #[error("package.json has no {0}: it needs \"version\" and \"p2pc\": {{\"minHubVersion\"}}")]
    Package(String),
    /// A version is not a semantic version.
    #[error("{field} {value:?} is not a semantic version")]
    Version { field: &'static str, value: String },
    /// A path the desktop app would refuse to fetch.
    #[error(
        "{0:?} cannot be listed: a path is `/`-separated segments of A-Z a-z 0-9 . _ ~ -, none empty, `.` or `..`, \
         at most {MAX_PATH_BYTES} bytes long"
    )]
    UnsafePath(String),
    /// A host config file or the manifest itself, listed.
    #[error("{0} is not a file of the web app and cannot be listed")]
    NotListable(String),
    /// A symbolic link, a socket, a device…
    #[error("{0} is not a regular file; a web build has regular files only")]
    NotAFile(String),
    /// A file larger than the desktop app reads.
    #[error("{0} is larger than the {MAX_FILE_BYTES} bytes the desktop app reads")]
    FileTooLarge(String),
    /// No file at all.
    #[error("the build lists no file")]
    Empty,
    /// More files than a manifest may list.
    #[error("the build has {0} files; a manifest lists at most {MAX_FILES}")]
    TooManyFiles(usize),
    /// A digest that is not 64 lowercase hex digits.
    #[error("{path}: {sha256:?} is not a SHA-256 in lowercase hex")]
    BadDigest { path: String, sha256: String },
    /// The files are out of order, or one is listed twice.
    #[error("the files are not sorted by path, or {0} is listed twice")]
    NotSorted(String),
    /// Over [`MAX_MANIFEST_BYTES`].
    #[error("the manifest is over the {MAX_MANIFEST_BYTES} bytes the desktop app reads")]
    TooLarge,
    /// Not JSON of the manifest's shape.
    #[error("not a web manifest: {0}")]
    Json(String),
    /// A valid manifest, but not in the bytes `write` gives it.
    #[error("the bytes are not the manifest as `web-manifest write` writes it")]
    NotCanonical,
    /// The build directory is not what the manifest lists.
    #[error("the build directory is not what the manifest lists:\n{0}")]
    Mismatch(String),
}

fn io_error(path: &Path) -> impl FnOnce(io::Error) -> ManifestError + '_ {
    move |source| ManifestError::Io {
        path: path.to_owned(),
        source,
    }
}

/// Whether the desktop app fetches `path` as it is under the origin: relative, `/`-separated, of `[A-Za-z0-9._~-]`
/// segments, none empty, `.` or `..`, at most [`MAX_PATH_BYTES`] long.
#[must_use]
pub fn is_safe_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= MAX_PATH_BYTES
        && path.split('/').all(|segment| {
            !segment.is_empty()
                && segment != "."
                && segment != ".."
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-'))
        })
}

/// The SHA-256 of `bytes`, in lowercase hex.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    HEXLOWER.encode(&Sha256::digest(bytes))
}

fn is_digest(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn check_version(field: &'static str, value: &str) -> Result<(), ManifestError> {
    Version::parse(value).map(|_| ()).map_err(|_| ManifestError::Version {
        field,
        value: value.to_owned(),
    })
}

/// Reads a file of at most `limit` bytes.
pub fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>, ManifestError> {
    let file = fs::File::open(path).map_err(io_error(path))?;
    let mut bytes = Vec::new();
    let cap = u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1);
    file.take(cap).read_to_end(&mut bytes).map_err(io_error(path))?;
    if bytes.len() > limit {
        return Err(ManifestError::Io {
            path: path.to_owned(),
            source: io::Error::other(format!("over {limit} bytes")),
        });
    }
    Ok(bytes)
}

/// The SHA-256 of a file, read once, at most [`MAX_FILE_BYTES`] of it.
fn sha256_file(path: &Path, listed: &str) -> Result<String, ManifestError> {
    let file = fs::File::open(path).map_err(io_error(path))?;
    let mut reader = file.take(MAX_FILE_BYTES + 1);
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = reader.read(&mut buffer).map_err(io_error(path))?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > MAX_FILE_BYTES {
            return Err(ManifestError::FileTooLarge(listed.to_owned()));
        }
        hasher.update(&buffer[..n]);
    }
    Ok(HEXLOWER.encode(&hasher.finalize()))
}

/// Lists the regular files under `dir`, whose path from the build directory starts with `prefix`.
fn walk(dir: &Path, prefix: &str, files: &mut Vec<ManifestFile>) -> Result<(), ManifestError> {
    let mut entries = fs::read_dir(dir)
        .map_err(io_error(dir))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(io_error(dir))?;
    entries.sort_by_key(fs::DirEntry::file_name);
    for entry in entries {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            return Err(ManifestError::UnsafePath(format!("{prefix}{}", name.to_string_lossy())));
        };
        if prefix.is_empty() && NOT_LISTED.contains(&name) {
            continue;
        }
        let path = format!("{prefix}{name}");
        if files.len() > MAX_FILES {
            return Err(ManifestError::TooManyFiles(files.len()));
        }
        // The type of the entry itself: a symbolic link is not followed.
        let kind = entry.file_type().map_err(io_error(&entry.path()))?;
        if kind.is_dir() {
            walk(&entry.path(), &format!("{path}/"), files)?;
        } else if kind.is_file() {
            if !is_safe_path(&path) {
                return Err(ManifestError::UnsafePath(path));
            }
            let len = entry.metadata().map_err(io_error(&entry.path()))?.len();
            if len > MAX_FILE_BYTES {
                return Err(ManifestError::FileTooLarge(path));
            }
            let sha256 = sha256_file(&entry.path(), &path)?;
            files.push(ManifestFile { path, sha256 });
        } else {
            return Err(ManifestError::NotAFile(path));
        }
    }
    Ok(())
}

#[derive(Deserialize)]
struct PackageJson {
    version: Option<String>,
    p2pc: Option<PackageP2pc>,
}

#[derive(Deserialize)]
struct PackageP2pc {
    #[serde(rename = "minHubVersion")]
    min_hub_version: Option<String>,
}

impl Versions {
    /// The versions in `apps/web/package.json`: `version`, and `p2pc.minHubVersion`.
    pub fn from_package_json(bytes: &[u8]) -> Result<Self, ManifestError> {
        let package: PackageJson =
            serde_json::from_slice(bytes).map_err(|e| ManifestError::Package(format!("versions ({e})")))?;
        let web_version = package
            .version
            .ok_or_else(|| ManifestError::Package("\"version\"".to_owned()))?;
        let min_hub_version = package
            .p2pc
            .and_then(|p2pc| p2pc.min_hub_version)
            .ok_or_else(|| ManifestError::Package("\"p2pc\": {\"minHubVersion\"}".to_owned()))?;
        check_version("version", &web_version)?;
        check_version("p2pc.minHubVersion", &min_hub_version)?;
        Ok(Self {
            web_version,
            min_hub_version,
        })
    }
}

impl WebManifest {
    /// The manifest of the build in `dist`.
    pub fn of_build(dist: &Path, versions: Versions) -> Result<Self, ManifestError> {
        let mut files = Vec::new();
        walk(dist, "", &mut files)?;
        files.sort_by(|a, b| a.path.cmp(&b.path));
        let manifest = Self {
            web_version: versions.web_version,
            min_hub_version: versions.min_hub_version,
            files,
        };
        manifest.check()?;
        Ok(manifest)
    }

    /// The rules every manifest keeps: semantic versions; between one and [`MAX_FILES`] files, sorted by path and each
    /// listed once; paths the desktop app fetches as they are, none of them [`NOT_LISTED`]; lowercase hex SHA-256s.
    pub fn check(&self) -> Result<(), ManifestError> {
        check_version("web_version", &self.web_version)?;
        check_version("min_hub_version", &self.min_hub_version)?;
        if self.files.is_empty() {
            return Err(ManifestError::Empty);
        }
        if self.files.len() > MAX_FILES {
            return Err(ManifestError::TooManyFiles(self.files.len()));
        }
        let mut previous: Option<&str> = None;
        for file in &self.files {
            if !is_safe_path(&file.path) {
                return Err(ManifestError::UnsafePath(file.path.clone()));
            }
            if NOT_LISTED.contains(&file.path.as_str()) {
                return Err(ManifestError::NotListable(file.path.clone()));
            }
            if !is_digest(&file.sha256) {
                return Err(ManifestError::BadDigest {
                    path: file.path.clone(),
                    sha256: file.sha256.clone(),
                });
            }
            if previous.is_some_and(|previous| previous >= file.path.as_str()) {
                return Err(ManifestError::NotSorted(file.path.clone()));
            }
            previous = Some(&file.path);
        }
        Ok(())
    }

    /// The bytes of `web-manifest.json`: two-space indents and a final newline. Only a valid manifest is written.
    pub fn to_json(&self) -> Result<Vec<u8>, ManifestError> {
        self.check()?;
        let mut bytes = serde_json::to_vec_pretty(self).map_err(|e| ManifestError::Json(e.to_string()))?;
        bytes.push(b'\n');
        if bytes.len() > MAX_MANIFEST_BYTES {
            return Err(ManifestError::TooLarge);
        }
        Ok(bytes)
    }

    /// Reads a manifest and checks its rules. The size is checked before anything is parsed.
    pub fn from_json(bytes: &[u8]) -> Result<Self, ManifestError> {
        if bytes.len() > MAX_MANIFEST_BYTES {
            return Err(ManifestError::TooLarge);
        }
        let manifest: Self = serde_json::from_slice(bytes).map_err(|e| ManifestError::Json(e.to_string()))?;
        manifest.check()?;
        Ok(manifest)
    }

    /// Reads a manifest, requiring the bytes [`WebManifest::to_json`] gives it: what is signed is what was written.
    pub fn from_canonical_json(bytes: &[u8]) -> Result<Self, ManifestError> {
        let manifest = Self::from_json(bytes)?;
        if manifest.to_json()? != bytes {
            return Err(ManifestError::NotCanonical);
        }
        Ok(manifest)
    }

    /// Its versions.
    #[must_use]
    pub fn versions(&self) -> Versions {
        Versions {
            web_version: self.web_version.clone(),
            min_hub_version: self.min_hub_version.clone(),
        }
    }

    /// Whether the build in `dist` is exactly what the manifest lists. The error names the files that differ.
    pub fn check_build(&self, dist: &Path) -> Result<(), ManifestError> {
        let actual = Self::of_build(dist, self.versions())?;
        if actual.files == self.files {
            return Ok(());
        }
        let listed: BTreeMap<&str, &str> = self
            .files
            .iter()
            .map(|f| (f.path.as_str(), f.sha256.as_str()))
            .collect();
        let found: BTreeMap<&str, &str> = actual
            .files
            .iter()
            .map(|f| (f.path.as_str(), f.sha256.as_str()))
            .collect();
        let mut differences = Vec::new();
        for (path, sha256) in &listed {
            match found.get(path) {
                None => differences.push(format!("listed but not in the build: {path}")),
                Some(other) if other != sha256 => {
                    differences.push(format!("changed since the manifest was written: {path}"));
                }
                Some(_) => {}
            }
        }
        for path in found.keys().filter(|path| !listed.contains_key(*path)) {
            differences.push(format!("in the build but not listed: {path}"));
        }
        let more = differences.len().saturating_sub(MAX_NAMED_DIFFERENCES);
        differences.truncate(MAX_NAMED_DIFFERENCES);
        if more > 0 {
            differences.push(format!("and {more} more"));
        }
        Err(ManifestError::Mismatch(differences.join("\n")))
    }
}

/// Writes the manifest of the build in `dist` to `dist/web-manifest.json`, and removes a signature left from before:
/// it would be another manifest's.
pub fn write_build_manifest(dist: &Path, versions: Versions) -> Result<WebManifest, ManifestError> {
    let manifest = WebManifest::of_build(dist, versions)?;
    let bytes = manifest.to_json()?;
    let path = dist.join(MANIFEST_PATH);
    fs::write(&path, bytes).map_err(io_error(&path))?;
    let signature = dist.join(SIGNATURE_PATH);
    match fs::remove_file(&signature) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(io_error(&signature)(e)),
    }
    Ok(manifest)
}
