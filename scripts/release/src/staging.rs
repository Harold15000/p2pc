// SPDX-License-Identifier: Apache-2.0

//! The release directory (`stage`): the release's files, collected from the builds, checked against the plan and
//! hashed before anyone signs them.
//!
//! ```text
//! <dir>/release.json   the plan, the template bundle's versions, and the SHA-256 of every file below
//! <dir>/assets/        the files of the GitHub release <tag>, flat: the installer, the node image and its .sha256,
//!                      the Linux release (scripts/release.sh), templates.json, the web build's archive and
//!                      web-manifest.json, and SHA256SUMS of them all (the installers of deploy/linux/ read it)
//! <dir>/web/           the web build, as it is deployed at the origin
//! <dir>/channel/       written by `sign`: the channel's latest.json and templates-latest.json, which `publish` puts
//!                      on the pointer release `channel-<channel>` with release.json
//! ```
//!
//! The release workflow stages on a build machine without the release key; the release manager signs the directory
//! offline (`sign`). [`Release::load`] checks every recorded hash and refuses a file that is not recorded, so what is
//! signed and published is exactly what was staged.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use data_encoding::HEXLOWER;
use semver::Version;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use templates_bundle::bundle::{Bundle, MAX_BUNDLE_BYTES};
use templates_bundle::check::{Mode, check_bundle};
use web_manifest::manifest::{
    MANIFEST_PATH, MAX_MANIFEST_BYTES, SIGNATURE_PATH, WebManifest, read_bounded, sha256_hex,
};

use crate::authenticode::{HEADER_BYTES, certificate_table};
use crate::plan::{Plan, PlanError, TEMPLATES_JSON};
use crate::standins::{LINUX_BINARIES, LINUX_TARGET};

/// The release record.
pub const RELEASE_JSON: &str = "release.json";
/// The files of the GitHub release `<tag>`.
pub const ASSETS: &str = "assets";
/// The web build as it is deployed.
pub const WEB: &str = "web";
/// The channel's files.
pub const CHANNEL: &str = "channel";
/// The checksums file of the release page, in `sha256sum -c` format.
pub const SHA256SUMS: &str = "SHA256SUMS";
/// The largest installer staged (Tauri's NSIS installers are tens of MiB).
pub const MAX_INSTALLER_BYTES: u64 = 512 << 20;
/// The largest file of the Linux release staged.
pub const MAX_LINUX_FILE_BYTES: u64 = 512 << 20;
/// The largest `SHA256SUMS` or `.sha256` file read.
pub const MAX_SUMS_BYTES: usize = 1 << 20;

/// The template bundle of a release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleInfo {
    pub bundle_version: u64,
    pub min_hub_version: String,
    pub sha256: String,
}

/// `release.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Release {
    pub plan: Plan,
    pub templates: BundleInfo,
    /// Every file of the release directory but `release.json`, by its `/`-separated path, with its SHA-256.
    pub files: BTreeMap<String, String>,
}

/// Why a release could not be staged or loaded.
#[derive(Debug, thiserror::Error)]
pub enum StageError {
    #[error("{0} already exists: stage into a new directory")]
    Exists(PathBuf),
    #[error("{path}: {reason}")]
    Io { path: PathBuf, reason: String },
    #[error("the app was not built with this plan: {0}")]
    AppEnv(String),
    #[error("the installer: {0}")]
    Installer(String),
    #[error(
        "the plan says the installer is Authenticode-signed (a stable release, §14.4), but it carries no signature"
    )]
    NotCodeSigned,
    #[error("the node image: {0}")]
    Image(String),
    #[error("the Linux release: {0}")]
    Linux(String),
    #[error("the web build: {0}")]
    Web(String),
    #[error("the template bundle: {0}")]
    Templates(String),
    #[error("cannot pack the web build: {0}")]
    Pack(String),
    #[error("the release directory is not what release.json records: {0}")]
    Integrity(String),
    #[error(transparent)]
    Plan(#[from] PlanError),
    #[error("release.json: {0}")]
    Json(String),
}

/// What is staged.
#[derive(Debug, Clone, Copy)]
pub struct StageInputs<'a> {
    pub plan: &'a Plan,
    /// The `KEY=VALUE` lines the app was built with (`app-env`).
    pub app_env: &'a str,
    pub installer: &'a Path,
    /// `p2pc-node-<version>.tar.gz`, with its `.sha256` beside it.
    pub image: &'a Path,
    /// `scripts/release.sh`'s output directory.
    pub linux_dist: &'a Path,
    /// The web build, with the `web-manifest.json` `web-manifest write` wrote and no signature.
    pub web_dist: &'a Path,
    pub templates: &'a Path,
}

/// The largest `release.json` read.
const MAX_RELEASE_JSON_BYTES: usize = 4 << 20;

/// The app build's environment as `KEY=VALUE` lines.
#[must_use]
pub fn render_env(env: &[(&str, String)]) -> String {
    env.iter().map(|(name, value)| format!("{name}={value}\n")).collect()
}

fn io_error(path: &Path) -> impl FnOnce(io::Error) -> StageError + '_ {
    move |e| StageError::Io {
        path: path.to_owned(),
        reason: e.to_string(),
    }
}

/// The SHA-256 of a file, read in pieces (an image is gigabytes).
pub fn sha256_file(path: &Path) -> Result<String, StageError> {
    let mut file = fs::File::open(path).map_err(io_error(path))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = file.read(&mut buf).map_err(io_error(path))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(HEXLOWER.encode(&hasher.finalize()))
}

/// The size of a regular file (a symbolic link is refused) of at most `max` bytes.
fn regular_file(path: &Path, max: u64) -> Result<u64, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    if meta.len() > max {
        return Err(format!("{} is over {max} bytes", path.display()));
    }
    Ok(meta.len())
}

fn copy(from: &Path, to: &Path) -> Result<(), StageError> {
    if let Some(parent) = to.parent() {
        fs::create_dir_all(parent).map_err(io_error(parent))?;
    }
    fs::copy(from, to).map_err(io_error(from))?;
    Ok(())
}

/// Every regular file under `dir`, by its `/`-separated path; a symbolic link or anything else is refused.
pub fn walk_files(dir: &Path) -> Result<Vec<String>, StageError> {
    fn walk(dir: &Path, prefix: &str, out: &mut Vec<String>) -> Result<(), StageError> {
        for entry in fs::read_dir(dir).map_err(io_error(dir))? {
            let entry = entry.map_err(io_error(dir))?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|name| StageError::Integrity(format!("{prefix}{name:?} is not a UTF-8 name")))?;
            let path = entry.path();
            let kind = entry.file_type().map_err(io_error(&path))?;
            let rel = format!("{prefix}{name}");
            if kind.is_dir() {
                walk(&path, &format!("{rel}/"), out)?;
            } else if kind.is_file() {
                out.push(rel);
            } else {
                return Err(StageError::Integrity(format!(
                    "{rel} is not a regular file or a directory"
                )));
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    walk(dir, "", &mut out)?;
    out.sort();
    Ok(out)
}

/// The `KEY=VALUE` lines of an environment file.
fn parse_env(text: &str) -> Result<BTreeMap<String, String>, StageError> {
    let mut values = BTreeMap::new();
    for (i, line) in text.lines().enumerate().filter(|(_, l)| !l.is_empty()) {
        let (name, value) = line
            .split_once('=')
            .ok_or_else(|| StageError::AppEnv(format!("line {} is not KEY=VALUE", i + 1)))?;
        if values.insert(name.to_owned(), value.to_owned()).is_some() {
            return Err(StageError::AppEnv(format!("{name} is set twice")));
        }
    }
    Ok(values)
}

fn check_app_env(plan: &Plan, text: &str) -> Result<(), StageError> {
    let built = parse_env(text)?;
    let planned = plan.app_env()?;
    for (name, value) in &planned {
        match built.get(*name) {
            Some(found) if found == value => {}
            Some(found) => {
                return Err(StageError::AppEnv(format!(
                    "{name} was {found:?}, the plan says {value:?}"
                )));
            }
            None => return Err(StageError::AppEnv(format!("{name} was not set"))),
        }
    }
    if let Some(extra) = built.keys().find(|k| !planned.iter().any(|(name, _)| name == k)) {
        return Err(StageError::AppEnv(format!("{extra} is not a value the plan sets")));
    }
    Ok(())
}

/// The names `sign` adds to the assets.
#[must_use]
pub fn signature_names(plan: &Plan) -> [String; 3] {
    [
        format!("{}.sig", plan.installer),
        format!("{TEMPLATES_JSON}.minisig"),
        SIGNATURE_PATH.to_owned(),
    ]
}

/// The asset names the release itself uses; a file of the Linux release may not take one.
fn own_asset_names(plan: &Plan) -> BTreeSet<String> {
    let mut names: BTreeSet<String> = [
        plan.installer.clone(),
        plan.image.file.clone(),
        format!("{}.sha256", plan.image.file),
        TEMPLATES_JSON.to_owned(),
        MANIFEST_PATH.to_owned(),
        plan.web.tarball.clone(),
        SHA256SUMS.to_owned(),
        RELEASE_JSON.to_owned(),
    ]
    .into_iter()
    .collect();
    names.extend(signature_names(plan));
    names
}

/// A `SHA256SUMS` line, `<sha256>  <name>` (or `<sha256> *<name>`).
fn parse_sum_line(line: &str) -> Option<(String, String)> {
    let (sha, rest) = line.split_once(' ')?;
    let name = rest.strip_prefix(' ').or_else(|| rest.strip_prefix('*'))?;
    (sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_hexdigit()) && !name.is_empty())
        .then(|| (sha.to_ascii_lowercase(), name.to_owned()))
}

/// A path of the Linux release: one or two `/`-separated segments of `A-Z a-z 0-9 . _ -`, none starting with `.`
/// (GitHub renames an asset with a leading `.` or another character, and the app would not find it).
fn is_safe_dist_path(path: &str) -> bool {
    let segments: Vec<&str> = path.split('/').collect();
    segments.len() <= 2
        && segments.iter().all(|s| {
            !s.is_empty()
                && !s.starts_with('.')
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        })
}

fn stage_installer(inputs: &StageInputs<'_>, assets: &Path) -> Result<(), StageError> {
    let plan = inputs.plan;
    let len = regular_file(inputs.installer, MAX_INSTALLER_BYTES).map_err(StageError::Installer)?;
    if len == 0 {
        return Err(StageError::Installer("it is empty".to_owned()));
    }
    if plan.authenticode {
        let mut header = Vec::with_capacity(HEADER_BYTES);
        fs::File::open(inputs.installer)
            .and_then(|f| f.take(HEADER_BYTES as u64).read_to_end(&mut header))
            .map_err(io_error(inputs.installer))?;
        certificate_table(&header, len).ok_or(StageError::NotCodeSigned)?;
    }
    copy(inputs.installer, &assets.join(&plan.installer))
}

fn stage_image(inputs: &StageInputs<'_>, assets: &Path) -> Result<(), StageError> {
    let pin = &inputs.plan.image;
    let image_err = |m: String| StageError::Image(m);
    let name = inputs.image.file_name().and_then(|n| n.to_str()).unwrap_or_default();
    if name != pin.file {
        return Err(image_err(format!("it is named {name:?}, the plan pins {:?}", pin.file)));
    }
    regular_file(inputs.image, p2pc_wsl::image::DEFAULT_MAX_IMAGE_BYTES).map_err(image_err)?;
    let sha = sha256_file(inputs.image)?;
    if sha != pin.sha256 {
        return Err(image_err(format!("its SHA-256 is {sha}, the plan pins {}", pin.sha256)));
    }
    let sums_path = inputs.image.with_file_name(format!("{}.sha256", pin.file));
    let sums = read_bounded(&sums_path, MAX_SUMS_BYTES).map_err(|e| image_err(e.to_string()))?;
    let line = String::from_utf8_lossy(&sums);
    match line.lines().next().and_then(parse_sum_line) {
        Some((listed, listed_name)) if listed == sha && listed_name == pin.file => {}
        _ => {
            return Err(image_err(format!(
                "{} does not say {sha}  {}",
                sums_path.display(),
                pin.file
            )));
        }
    }
    copy(inputs.image, &assets.join(&pin.file))?;
    copy(&sums_path, &assets.join(format!("{}.sha256", pin.file)))
}

fn stage_linux(inputs: &StageInputs<'_>, assets: &Path) -> Result<(), StageError> {
    let dist = inputs.linux_dist;
    let linux = |m: String| StageError::Linux(m);
    let sums = read_bounded(&dist.join(SHA256SUMS), MAX_SUMS_BYTES).map_err(|e| linux(e.to_string()))?;
    let sums = String::from_utf8(sums).map_err(|_| linux("SHA256SUMS is not UTF-8".to_owned()))?;
    let reserved = own_asset_names(inputs.plan);
    let mut listed: BTreeMap<String, String> = BTreeMap::new();
    let mut assets_names = BTreeSet::new();
    for line in sums.lines().filter(|l| !l.is_empty()) {
        let (sha, name) = parse_sum_line(line).ok_or_else(|| linux(format!("{line:?} is not a SHA256SUMS line")))?;
        if !is_safe_dist_path(&name) || name == SHA256SUMS {
            return Err(linux(format!("{name:?} is not a file name the release can publish")));
        }
        let asset = name.replace('/', "-");
        if reserved.contains(&asset) || !assets_names.insert(asset.clone()) {
            return Err(linux(format!(
                "{name} would be published as {asset}, a name the release already uses"
            )));
        }
        if listed.insert(name.clone(), sha).is_some() {
            return Err(linux(format!("{name} is listed twice")));
        }
    }
    for found in walk_files(dist)? {
        if found != SHA256SUMS && !listed.contains_key(&found) {
            return Err(linux(format!("{found} is not in SHA256SUMS")));
        }
    }
    let version = &inputs.plan.version;
    for bin in LINUX_BINARIES {
        let name = format!("{bin}-{version}-{LINUX_TARGET}.tar.gz");
        if !listed.contains_key(&name) {
            return Err(linux(format!(
                "there is no {name}: this is not the Linux release of v{version}"
            )));
        }
    }
    for (name, sha) in &listed {
        let path = dist.join(name);
        regular_file(&path, MAX_LINUX_FILE_BYTES).map_err(linux)?;
        let found = sha256_file(&path)?;
        if &found != sha {
            return Err(linux(format!("{name}: its SHA-256 is {found}, SHA256SUMS says {sha}")));
        }
        copy(&path, &assets.join(name.replace('/', "-")))?;
    }
    Ok(())
}

/// Stages the web build into `<out>/web`, and its manifest and archive into the assets.
fn stage_web(inputs: &StageInputs<'_>, out: &Path) -> Result<(), StageError> {
    let dist = inputs.web_dist;
    let web = |m: String| StageError::Web(m);
    if fs::symlink_metadata(dist.join(SIGNATURE_PATH)).is_ok() {
        return Err(web(format!(
            "{SIGNATURE_PATH} is there: the build is staged unsigned, and `sign` signs it"
        )));
    }
    let bytes = read_bounded(&dist.join(MANIFEST_PATH), MAX_MANIFEST_BYTES).map_err(|e| web(e.to_string()))?;
    if sha256_hex(&bytes) != inputs.plan.web.manifest_sha256 {
        return Err(web(format!(
            "its {MANIFEST_PATH} is not the one the app was planned with (SHA-256 {})",
            inputs.plan.web.manifest_sha256
        )));
    }
    let manifest = WebManifest::from_canonical_json(&bytes).map_err(|e| web(e.to_string()))?;
    manifest.check_build(dist).map_err(|e| web(e.to_string()))?;
    let dest = out.join(WEB);
    for file in &manifest.files {
        copy(&dist.join(&file.path), &dest.join(&file.path))?;
    }
    for name in [MANIFEST_PATH, "_headers", "vercel.json"] {
        let path = dist.join(name);
        if fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_file()) {
            copy(&path, &dest.join(name))?;
        }
    }
    manifest.check_build(&dest).map_err(|e| web(e.to_string()))?;
    copy(&dist.join(MANIFEST_PATH), &out.join(ASSETS).join(MANIFEST_PATH))?;
    pack_web(
        out,
        &inputs.plan.web.tarball,
        inputs.plan.source_date_epoch,
        &out.join(ASSETS).join(&inputs.plan.web.tarball),
    )
}

/// An archive tool (`tar`, `gzip`) or git, started without this process's environment: `sign` holds the release key's
/// password in its own, and `GZIP` or `TAR_OPTIONS` there would change the archives. Only `PATH` and `LC_ALL=C` pass.
pub(crate) fn tool(program: &str) -> Command {
    let mut cmd = Command::new(program);
    cmd.env_clear().env("LC_ALL", "C");
    if let Some(path) = std::env::var_os("PATH") {
        cmd.env("PATH", path);
    }
    cmd
}

/// Packs `<out>/web` into `dest`, `<top>/…` inside, as `scripts/release.sh` packs its tarballs: sorted names, owner
/// 0:0, fixed modes, mtime `epoch`, `gzip -n`. The same build gives the same bytes.
fn pack_web(out: &Path, tarball: &str, epoch: i64, dest: &Path) -> Result<(), StageError> {
    let top = tarball.strip_suffix(".tar.gz").unwrap_or(tarball);
    let file = fs::File::create(dest).map_err(io_error(dest))?;
    let pack = |e: io::Error| StageError::Pack(e.to_string());
    let mut tar = tool("tar")
        .args([
            "--sort=name",
            "--format=gnu",
            "--owner=0",
            "--group=0",
            "--numeric-owner",
        ])
        .arg(format!("--mtime=@{epoch}"))
        .arg("--mode=u=rwX,go=rX")
        .arg(format!("--transform=s,^{WEB},{top},"))
        .arg("-C")
        .arg(out)
        .args(["-cf", "-", WEB])
        .stdout(Stdio::piped())
        .spawn()
        .map_err(pack)?;
    let tar_out = tar
        .stdout
        .take()
        .ok_or_else(|| StageError::Pack("tar has no output".to_owned()))?;
    let gzip = tool("gzip")
        .args(["-n", "-9"])
        .stdin(tar_out)
        .stdout(file)
        .status()
        .map_err(pack)?;
    let tar = tar.wait().map_err(pack)?;
    if !tar.success() || !gzip.success() {
        return Err(StageError::Pack(format!("tar: {tar}, gzip: {gzip}")));
    }
    Ok(())
}

fn stage_templates(inputs: &StageInputs<'_>, assets: &Path) -> Result<BundleInfo, StageError> {
    let templates = |m: String| StageError::Templates(m);
    let bytes = read_bounded(inputs.templates, MAX_BUNDLE_BYTES).map_err(|e| templates(e.to_string()))?;
    let bundle: Bundle = serde_json::from_slice(&bytes).map_err(|e| templates(e.to_string()))?;
    let problems = check_bundle(&bundle, Mode::Release);
    if !problems.is_empty() {
        let list: Vec<String> = problems
            .iter()
            .map(|p| format!("{}: {}", p.template.as_deref().unwrap_or("bundle"), p.message))
            .collect();
        return Err(templates(format!("it breaks the release rules: {}", list.join("; "))));
    }
    if bundle.to_canonical_json().map_err(|e| templates(e.to_string()))? != bytes {
        return Err(templates(
            "the bytes are not the canonical ones `templates-bundle compile` writes".to_owned(),
        ));
    }
    let min_hub = Version::parse(&bundle.min_hub_version).map_err(|e| templates(e.to_string()))?;
    if min_hub > inputs.plan.version {
        return Err(templates(format!(
            "it needs a hub of at least {min_hub} (min_hub_version), and this release's hub is {}",
            inputs.plan.version
        )));
    }
    copy(inputs.templates, &assets.join(TEMPLATES_JSON))?;
    Ok(BundleInfo {
        bundle_version: bundle.bundle_version,
        min_hub_version: bundle.min_hub_version,
        sha256: sha256_hex(&bytes),
    })
}

/// Writes `<dir>/assets/SHA256SUMS` of every other asset.
pub fn write_sums(dir: &Path) -> Result<(), StageError> {
    let assets = dir.join(ASSETS);
    let mut text = String::new();
    for name in walk_files(&assets)? {
        if name != SHA256SUMS {
            text.push_str(&format!("{}  {name}\n", sha256_file(&assets.join(&name))?));
        }
    }
    let path = assets.join(SHA256SUMS);
    fs::write(&path, text).map_err(io_error(&path))
}

/// Records the SHA-256 of every file under `dir` but `release.json`.
pub fn hash_files(dir: &Path) -> Result<BTreeMap<String, String>, StageError> {
    let mut files = BTreeMap::new();
    for rel in walk_files(dir)? {
        if rel != RELEASE_JSON {
            let sha = sha256_file(&dir.join(&rel))?;
            files.insert(rel, sha);
        }
    }
    Ok(files)
}

fn stage_into(inputs: &StageInputs<'_>, out: &Path) -> Result<Release, StageError> {
    inputs.plan.check()?;
    check_app_env(inputs.plan, inputs.app_env)?;
    let assets = out.join(ASSETS);
    fs::create_dir_all(&assets).map_err(io_error(&assets))?;
    stage_installer(inputs, &assets)?;
    stage_image(inputs, &assets)?;
    stage_linux(inputs, &assets)?;
    stage_web(inputs, out)?;
    let templates = stage_templates(inputs, &assets)?;
    write_sums(out)?;
    let release = Release {
        plan: inputs.plan.clone(),
        templates,
        files: hash_files(out)?,
    };
    release.write(out)?;
    Ok(release)
}

/// Stages a release into `out`, which must not exist. On failure nothing is left at `out`.
pub fn stage(inputs: &StageInputs<'_>, out: &Path) -> Result<Release, StageError> {
    if fs::symlink_metadata(out).is_ok() {
        return Err(StageError::Exists(out.to_owned()));
    }
    fs::create_dir_all(out).map_err(io_error(out))?;
    let result = stage_into(inputs, out);
    if result.is_err() {
        // `out` did not exist: everything in it is this call's.
        let _ = fs::remove_dir_all(out);
    }
    result
}

/// A recorded path: `/`-separated, relative, no `.` or `..` segment.
fn is_recorded_path(path: &str) -> bool {
    !path.is_empty() && path.split('/').all(|s| !s.is_empty() && s != "." && s != "..") && !path.contains('\\')
}

impl Release {
    /// Reads `<dir>/release.json`, checks the plan in it, and checks that the directory holds exactly the recorded
    /// files with the recorded SHA-256.
    pub fn load(dir: &Path) -> Result<Self, StageError> {
        let path = dir.join(RELEASE_JSON);
        let bytes = read_bounded(&path, MAX_RELEASE_JSON_BYTES).map_err(|e| StageError::Json(e.to_string()))?;
        let release: Self = serde_json::from_slice(&bytes).map_err(|e| StageError::Json(e.to_string()))?;
        release.plan.check()?;
        if let Some(bad) = release
            .files
            .keys()
            .find(|p| !is_recorded_path(p) || *p == RELEASE_JSON)
        {
            return Err(StageError::Json(format!(
                "{bad:?} is not a path of the release directory"
            )));
        }
        let found: BTreeSet<String> = walk_files(dir)?.into_iter().collect();
        if let Some(extra) = found
            .iter()
            .find(|rel| *rel != RELEASE_JSON && !release.files.contains_key(*rel))
        {
            return Err(StageError::Integrity(format!(
                "{extra} is not recorded in release.json"
            )));
        }
        for (rel, sha) in &release.files {
            if !found.contains(rel) {
                return Err(StageError::Integrity(format!("{rel} is missing")));
            }
            let now = sha256_file(&dir.join(rel))?;
            if &now != sha {
                return Err(StageError::Integrity(format!(
                    "{rel} has changed: its SHA-256 is {now}, release.json records {sha}"
                )));
            }
        }
        Ok(release)
    }

    /// Writes `<dir>/release.json`.
    pub fn write(&self, dir: &Path) -> Result<(), StageError> {
        let mut bytes = serde_json::to_vec_pretty(self).map_err(|e| StageError::Json(e.to_string()))?;
        bytes.push(b'\n');
        let path = dir.join(RELEASE_JSON);
        let tmp = dir.join(format!(".{RELEASE_JSON}.tmp"));
        fs::write(&tmp, bytes).map_err(io_error(&tmp))?;
        fs::rename(&tmp, &path).map_err(io_error(&path))
    }

    /// The release's files again, after `sign` added some.
    pub fn rehash(&mut self, dir: &Path) -> Result<(), StageError> {
        self.files = hash_files(dir)?;
        Ok(())
    }

    /// `release.json` as it is, without checking the files (tests that forge a release use it).
    #[cfg(test)]
    pub(crate) fn load_unchecked(dir: &Path) -> Result<Self, StageError> {
        let bytes = fs::read(dir.join(RELEASE_JSON)).map_err(io_error(dir))?;
        serde_json::from_slice(&bytes).map_err(|e| StageError::Json(e.to_string()))
    }

    /// The release's version, for messages.
    #[must_use]
    pub fn version(&self) -> &Version {
        &self.plan.version
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use std::fs;
    use std::process::Command;

    use minisign::KeyPair;
    use web_manifest::manifest::{MANIFEST_PATH, SIGNATURE_PATH, sha256_hex};

    use super::*;
    use crate::authenticode::tests::pe;
    use crate::plan::tests::{BASE, COMMIT, ORIGIN, repo};
    use crate::plan::{PlanInputs, make_plan};
    use crate::standins::tests::{templates_dir, versions};
    use crate::standins::{StandIns, write_stand_ins};

    /// Stand-ins, the plan made from them, and the app environment of that plan.
    pub(crate) struct Fixture {
        pub(crate) dir: tempfile::TempDir,
        pub(crate) key: KeyPair,
        pub(crate) inputs: StandIns,
        pub(crate) plan: Plan,
        pub(crate) app_env: String,
        _root: tempfile::TempDir,
    }

    impl Fixture {
        pub(crate) fn new() -> Self {
            Self::with(|_| {})
        }

        /// A fixture whose stand-ins `change` alters before the plan is made.
        pub(crate) fn with(change: impl FnOnce(&StandIns)) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let key = KeyPair::generate_unencrypted_keypair().unwrap();
            let inputs = write_stand_ins(&dir.path().join("inputs"), &versions(), &templates_dir()).unwrap();
            change(&inputs);
            let root = repo("0.2.0-beta.1");
            let web = fs::read(inputs.web_dist.join(MANIFEST_PATH)).unwrap();
            let image_sha = sha256_hex(&fs::read(&inputs.image).unwrap());
            let plan = make_plan(
                &PlanInputs {
                    tag: "v0.2.0-beta.1",
                    download_base: BASE,
                    public_key: &key.pk,
                    web_origin: ORIGIN,
                    web_manifest: &web,
                    image_file: "p2pc-node-0.3.0.tar.gz",
                    image_sha256: &image_sha,
                    source_date_epoch: 1_764_900_000,
                    authenticode: false,
                    commit: COMMIT,
                    ci_run_id: Some(4_242),
                },
                root.path(),
            )
            .unwrap();
            let app_env = render_env(&plan.app_env().unwrap());
            Self {
                dir,
                key,
                inputs,
                plan,
                app_env,
                _root: root,
            }
        }

        pub(crate) fn stage_inputs(&self) -> StageInputs<'_> {
            StageInputs {
                plan: &self.plan,
                app_env: &self.app_env,
                installer: &self.inputs.installer,
                image: &self.inputs.image,
                linux_dist: &self.inputs.linux_dist,
                web_dist: &self.inputs.web_dist,
                templates: &self.inputs.templates,
            }
        }

        pub(crate) fn out(&self, name: &str) -> PathBuf {
            self.dir.path().join(name)
        }

        /// Stages the fixture into `<dir>/<name>`.
        pub(crate) fn staged(&self, name: &str) -> (PathBuf, Release) {
            let out = self.out(name);
            let release = stage(&self.stage_inputs(), &out).unwrap();
            (out, release)
        }
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn the_archive_tools_run_without_the_callers_environment() {
        // This test process has HOME, USER, CARGO_* and more: none of it reaches the tool.
        let out = tool("env").output().unwrap();
        assert!(out.status.success());
        let mut names: Vec<String> = String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .map(|l| l.split('=').next().unwrap().to_owned())
            .collect();
        names.sort();
        assert_eq!(names, ["LC_ALL", "PATH"]);
    }

    #[test]
    fn the_app_env_is_one_line_per_value() {
        assert_eq!(
            render_env(&[("A", "1".to_owned()), ("B", "https://x.example.invalid".to_owned())]),
            "A=1\nB=https://x.example.invalid\n"
        );
    }

    #[test]
    fn staging_collects_checks_and_hashes_every_file() {
        let f = Fixture::new();
        let (out, release) = f.staged("staging");

        assert_eq!(names(&out), [ASSETS, RELEASE_JSON, WEB]);
        assert_eq!(
            names(&out.join(ASSETS)),
            [
                "P2PC_0.2.0-beta.1_x64-setup.exe",
                SHA256SUMS,
                "install-server.sh",
                "p2pc-0.2.0-beta.1-x86_64-unknown-linux-musl.tar.gz",
                "p2pc-agent-0.2.0-beta.1-x86_64-unknown-linux-musl.tar.gz",
                "p2pc-node-0.3.0.tar.gz",
                "p2pc-node-0.3.0.tar.gz.sha256",
                "p2pc-server-0.2.0-beta.1-x86_64-unknown-linux-musl.tar.gz",
                "p2pc-shim-0.2.0-beta.1-x86_64-unknown-linux-musl.tar.gz",
                "p2pc-web-0.1.0.tar.gz",
                "templates.json",
                MANIFEST_PATH,
            ]
        );
        // The web build as deployed: every file of the build, its manifest, and the host's config.
        assert!(out.join("web/index.html").is_file() && out.join("web/_headers").is_file());
        assert_eq!(
            fs::read(out.join("web").join(MANIFEST_PATH)).unwrap(),
            fs::read(f.inputs.web_dist.join(MANIFEST_PATH)).unwrap()
        );

        // Every file is recorded with its hash, and SHA256SUMS lists every asset.
        assert_eq!(release.plan, f.plan);
        assert_eq!(release.templates.bundle_version, 1);
        let sums = fs::read_to_string(out.join("assets").join(SHA256SUMS)).unwrap();
        for (path, sha) in &release.files {
            assert_eq!(&sha256_hex(&fs::read(out.join(path)).unwrap()), sha, "{path}");
            if let Some(name) = path.strip_prefix("assets/")
                && name != SHA256SUMS
            {
                assert!(sums.lines().any(|l| l == format!("{sha}  {name}")), "{name} in\n{sums}");
            }
        }
        assert!(release.files.contains_key("web/assets/app.js"));
        assert_eq!(Release::load(&out).unwrap(), release);
    }

    #[test]
    fn the_web_archive_is_the_build_and_the_same_every_time() {
        let f = Fixture::new();
        let (one, _) = f.staged("one");
        let (two, _) = f.staged("two");
        let tarball = "assets/p2pc-web-0.1.0.tar.gz";
        assert_eq!(
            fs::read(one.join(tarball)).unwrap(),
            fs::read(two.join(tarball)).unwrap()
        );

        let unpacked = f.out("unpacked");
        fs::create_dir(&unpacked).unwrap();
        let status = Command::new("tar")
            .arg("-xzf")
            .arg(one.join(tarball))
            .arg("-C")
            .arg(&unpacked)
            .status()
            .unwrap();
        assert!(status.success());
        let top = unpacked.join("p2pc-web-0.1.0");
        let manifest =
            web_manifest::manifest::WebManifest::from_canonical_json(&fs::read(top.join(MANIFEST_PATH)).unwrap())
                .unwrap();
        manifest.check_build(&top).unwrap();
    }

    #[test]
    fn an_app_built_with_another_plan_is_refused_and_nothing_is_left() {
        let f = Fixture::new();
        let other = f.app_env.replace(&f.plan.image.sha256, &"0".repeat(64));
        let out = f.out("staging");
        let err = stage(
            &StageInputs {
                app_env: &other,
                ..f.stage_inputs()
            },
            &out,
        )
        .unwrap_err();
        assert!(
            matches!(&err, StageError::AppEnv(m) if m.contains("P2PC_NODE_IMAGE_SHA256")),
            "{err}"
        );
        assert!(!out.exists());

        let missing = f.app_env.lines().skip(1).collect::<Vec<_>>().join("\n");
        let err = stage(
            &StageInputs {
                app_env: &missing,
                ..f.stage_inputs()
            },
            &out,
        )
        .unwrap_err();
        assert!(matches!(err, StageError::AppEnv(_)), "{err}");
    }

    #[test]
    fn an_existing_directory_is_never_staged_into() {
        let f = Fixture::new();
        let out = f.out("staging");
        fs::create_dir(&out).unwrap();
        fs::write(out.join("keep"), "x").unwrap();
        assert!(matches!(stage(&f.stage_inputs(), &out), Err(StageError::Exists(_))));
        assert_eq!(fs::read_to_string(out.join("keep")).unwrap(), "x");
    }

    #[test]
    fn an_image_that_is_not_the_pinned_one_is_refused() {
        let f = Fixture::new();
        fs::write(&f.inputs.image, b"another image").unwrap();
        let err = stage(&f.stage_inputs(), &f.out("staging")).unwrap_err();
        assert!(matches!(err, StageError::Image(_)), "{err}");

        // Its .sha256 must say the pinned hash too.
        let f = Fixture::new();
        let sums = f.inputs.image.with_file_name("p2pc-node-0.3.0.tar.gz.sha256");
        fs::write(&sums, format!("{}  p2pc-node-0.3.0.tar.gz\n", "0".repeat(64))).unwrap();
        let err = stage(&f.stage_inputs(), &f.out("staging")).unwrap_err();
        assert!(matches!(err, StageError::Image(_)), "{err}");
    }

    #[test]
    fn a_linux_release_that_is_not_its_sums_or_not_this_version_is_refused() {
        let tarball = "p2pc-agent-0.2.0-beta.1-x86_64-unknown-linux-musl.tar.gz";
        let f = Fixture::new();
        fs::write(f.inputs.linux_dist.join(tarball), b"changed").unwrap();
        let err = stage(&f.stage_inputs(), &f.out("s1")).unwrap_err();
        assert!(matches!(&err, StageError::Linux(m) if m.contains(tarball)), "{err}");

        let f = Fixture::new();
        fs::write(f.inputs.linux_dist.join("unlisted.sh"), b"#!/bin/sh\n").unwrap();
        let err = stage(&f.stage_inputs(), &f.out("s2")).unwrap_err();
        assert!(
            matches!(&err, StageError::Linux(m) if m.contains("unlisted.sh")),
            "{err}"
        );

        // A Linux release of another version.
        let f = Fixture::new();
        let sums = f.inputs.linux_dist.join(SHA256SUMS);
        let text = fs::read_to_string(&sums).unwrap();
        let kept: Vec<&str> = text.lines().filter(|l| !l.contains("p2pc-server-")).collect();
        fs::write(&sums, format!("{}\n", kept.join("\n"))).unwrap();
        fs::remove_file(
            f.inputs
                .linux_dist
                .join("p2pc-server-0.2.0-beta.1-x86_64-unknown-linux-musl.tar.gz"),
        )
        .unwrap();
        let err = stage(&f.stage_inputs(), &f.out("s3")).unwrap_err();
        assert!(
            matches!(&err, StageError::Linux(m) if m.contains("p2pc-server-0.2.0-beta.1")),
            "{err}"
        );

        // A name that would land outside the assets, on one of the release's own files, or that GitHub would rename
        // (a leading `.`, a `+`): the app would not find the file under the name it was published as.
        for bad in [
            "../evil",
            "templates.json",
            ".hidden.tar.gz",
            "p2pc+musl.tar.gz",
            "bin/.x",
        ] {
            let f = Fixture::new();
            fs::write(
                f.inputs.linux_dist.join(SHA256SUMS),
                format!("{}  {bad}\n", sha256_hex(b"x")),
            )
            .unwrap();
            let err = stage(&f.stage_inputs(), &f.out("s4")).unwrap_err();
            assert!(matches!(&err, StageError::Linux(m) if m.contains(bad)), "{bad}: {err}");
        }
    }

    #[test]
    fn a_web_build_that_is_not_its_manifest_or_already_signed_is_refused() {
        let f = Fixture::new();
        fs::write(f.inputs.web_dist.join("extra.js"), b"x").unwrap();
        let err = stage(&f.stage_inputs(), &f.out("s1")).unwrap_err();
        assert!(matches!(err, StageError::Web(_)), "{err}");

        let f = Fixture::new();
        fs::write(f.inputs.web_dist.join(SIGNATURE_PATH), b"untrusted comment: old\n").unwrap();
        let err = stage(&f.stage_inputs(), &f.out("s2")).unwrap_err();
        assert!(
            matches!(&err, StageError::Web(m) if m.contains(SIGNATURE_PATH)),
            "{err}"
        );

        // A build other than the one the app was planned with.
        let f = Fixture::new();
        let other = Fixture::new();
        let err = stage(
            &StageInputs {
                web_dist: &other.inputs.web_dist,
                ..f.stage_inputs()
            },
            &f.out("s3"),
        );
        // The stand-ins of two fixtures are the same build, so this one passes; a changed file does not.
        assert!(err.is_ok());
        fs::write(other.inputs.web_dist.join("index.html"), b"changed").unwrap();
        let err = stage(
            &StageInputs {
                web_dist: &other.inputs.web_dist,
                ..f.stage_inputs()
            },
            &f.out("s4"),
        )
        .unwrap_err();
        assert!(matches!(err, StageError::Web(_)), "{err}");
    }

    #[test]
    fn a_bundle_that_breaks_the_release_rules_or_needs_a_newer_hub_is_refused() {
        // Not in canonical form.
        let f = Fixture::new();
        let bundle: serde_json::Value = serde_json::from_slice(&fs::read(&f.inputs.templates).unwrap()).unwrap();
        fs::write(&f.inputs.templates, serde_json::to_vec_pretty(&bundle).unwrap()).unwrap();
        let err = stage(&f.stage_inputs(), &f.out("s1")).unwrap_err();
        assert!(matches!(err, StageError::Templates(_)), "{err}");

        // For a hub newer than this release's.
        let f = Fixture::new();
        let mut newer: templates_bundle::bundle::Bundle =
            serde_json::from_slice(&fs::read(&f.inputs.templates).unwrap()).unwrap();
        newer.min_hub_version = "9.0.0".to_owned();
        fs::write(&f.inputs.templates, newer.to_canonical_json().unwrap()).unwrap();
        let err = stage(&f.stage_inputs(), &f.out("s2")).unwrap_err();
        assert!(matches!(&err, StageError::Templates(m) if m.contains("9.0.0")), "{err}");
    }

    #[test]
    fn a_plan_for_a_code_signed_installer_needs_one() {
        let f = Fixture::new();
        let mut plan = f.plan.clone();
        plan.authenticode = true;
        let err = stage(
            &StageInputs {
                plan: &plan,
                ..f.stage_inputs()
            },
            &f.out("s1"),
        )
        .unwrap_err();
        assert!(matches!(err, StageError::NotCodeSigned), "{err}");

        fs::write(&f.inputs.installer, pe((1024, 256), 4096)).unwrap();
        stage(
            &StageInputs {
                plan: &plan,
                ..f.stage_inputs()
            },
            &f.out("s2"),
        )
        .unwrap();
    }

    #[test]
    fn loading_refuses_a_changed_missing_or_added_file() {
        let f = Fixture::new();
        let (out, _) = f.staged("changed");
        fs::write(out.join("assets/templates.json"), b"{}").unwrap();
        assert!(matches!(Release::load(&out), Err(StageError::Integrity(_))));

        let (out, _) = f.staged("missing");
        fs::remove_file(out.join("web/index.html")).unwrap();
        assert!(matches!(Release::load(&out), Err(StageError::Integrity(_))));

        let (out, _) = f.staged("added");
        fs::write(out.join("assets/extra.exe"), b"x").unwrap();
        let err = Release::load(&out).unwrap_err();
        assert!(
            matches!(&err, StageError::Integrity(m) if m.contains("assets/extra.exe")),
            "{err}"
        );
    }
}
