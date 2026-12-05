// SPDX-License-Identifier: Apache-2.0

//! Publishing a signed release (`publish`), in the order of §9.6 and §14:
//!
//! 1. the signed release verifies, with the release key the release manager gives (a dry-run key never matches);
//! 2. **the web app first**: the origin serves this release's web build, or a newer signed one
//!    ([`crate::deployed`]); otherwise nothing is published;
//! 3. the channel never goes back: the channel's current release (`release.json` beside its `latest.json`) is older,
//!    and its node image, web build and template bundle are not newer than this release's (an equal version must be
//!    the same build);
//! 4. the release page `v<version>`, created as a draft and published once every file is there, then read back from
//!    its URLs, the node image as the app downloads it;
//! 5. last, the channel: `templates-latest.json`, `latest.json`, then `release.json` replace the old ones in the
//!    pointer release `channel-<channel>` (created on the channel's first release). Only now can an app see the update;
//! 6. the published channel is checked as the app will check it ([`check_published`]).
//!
//! A step that fails leaves the steps before it in place and changes nothing after it. Run again, `publish` skips what
//! is already published as it should be, and refuses a published file that differs: a published release is never
//! replaced.
//!
//! [`Releases`] is where the release pages live: GitHub Releases through the `gh` CLI ([`GhReleases`]), or the dry
//! run's local world ([`DirReleases`]).

use std::ffi::OsString;
use std::fs;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::time::Duration;

use minisign::PublicKey;
use p2pc_wsl::image::{ImageError, ImagePin, download_image};
use semver::Version;
use templates_bundle::bundle::MAX_BUNDLE_BYTES;
use templates_bundle::sign::verify_bundle;
use web_manifest::manifest::sha256_hex;

use crate::channel::{LatestJson, MAX_LATEST_BYTES, MAX_TEMPLATES_LATEST_BYTES, TemplatesLatest, from_json};
use crate::deployed::{DeployedError, check_deployed_web};
use crate::plan::{LATEST_JSON, Plan, TEMPLATES_LATEST_JSON};
use crate::staging::{ASSETS, CHANNEL, MAX_INSTALLER_BYTES, RELEASE_JSON, Release, StageError};
use crate::updater::verify_artifact;
use crate::verify::{VerifyError, app_keys, verify_release};
use crate::version::Channel;
use crate::world::{FetchError, RangeFetch, get, get_optional};

/// The state of a release page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseState {
    Absent,
    Draft,
    Published,
}

/// Where release pages are published.
pub trait Releases {
    /// The state of the release `tag`.
    fn state(&self, tag: &str) -> Result<ReleaseState, PublishError>;
    /// Creates the release `tag`, of an existing tag, as a draft holding `files`.
    fn create_draft(
        &self,
        tag: &str,
        title: &str,
        notes: &str,
        prerelease: bool,
        files: &[PathBuf],
    ) -> Result<(), PublishError>;
    /// Publishes the draft `tag`.
    fn publish_draft(&self, tag: &str) -> Result<(), PublishError>;
    /// Creates the published, empty pointer release `tag`: never the latest release, never a draft.
    fn create_pointer(&self, tag: &str, title: &str, notes: &str) -> Result<(), PublishError>;
    /// Adds `file` to the published release `tag`, replacing a file of the same name.
    fn upload(&self, tag: &str, file: &Path) -> Result<(), PublishError>;
}

/// Why a release was not (wholly) published.
#[derive(Debug, thiserror::Error)]
pub enum PublishError {
    #[error(transparent)]
    Verify(#[from] VerifyError),
    #[error(transparent)]
    Stage(#[from] StageError),
    #[error(transparent)]
    Web(#[from] DeployedError),
    #[error(transparent)]
    Fetch(#[from] FetchError),
    #[error("the {channel} channel already announces {current}: this release ({release}) is not newer")]
    NotNewer {
        channel: Channel,
        current: String,
        release: Version,
    },
    #[error(
        "the {channel} channel's {what} is {current}, and this release's is {release}: a release never takes the \
         channel back, and one version names one build"
    )]
    Regress {
        channel: Channel,
        what: &'static str,
        current: String,
        release: String,
    },
    #[error(
        "a draft of {0} is there, from an earlier run: delete it (gh release delete {0}, which keeps the tag) and \
         publish again"
    )]
    DraftExists(String),
    #[error("{tag} is published, and its {name} is not this release's: a published release is never replaced")]
    PublishedDiffers { tag: String, name: String },
    #[error("the published update is not one the app accepts: {0}")]
    Update(String),
    #[error("the published template bundle is not one the app and the hub accept: {0}")]
    Templates(String),
    #[error("{0}")]
    Releases(String),
    #[error("{0}")]
    Repo(String),
    #[error("{0}")]
    Json(String),
}

/// What `publish` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Published {
    pub tag: String,
    pub channel: Channel,
    /// The web build the origin serves.
    pub web_version: Version,
    pub bundle_version: u64,
    /// Every file was already published as it should be: nothing changed.
    pub already: bool,
}

/// The dry run's release pages: `<world>/releases/<tag>/`, drafts in `<world>/drafts/<tag>/`.
#[derive(Debug, Clone)]
pub struct DirReleases {
    world: PathBuf,
}

impl DirReleases {
    #[must_use]
    pub fn new(world: &Path) -> Self {
        Self {
            world: world.to_owned(),
        }
    }
}

/// A tag or a file name that is one plain path segment.
fn is_plain_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn releases_error<'a>(what: &'a str, path: &'a Path) -> impl FnOnce(std::io::Error) -> PublishError + 'a {
    move |e| PublishError::Releases(format!("{what} {}: {e}", path.display()))
}

impl DirReleases {
    fn page(&self, kind: &str, tag: &str) -> Result<PathBuf, PublishError> {
        if !is_plain_name(tag) {
            return Err(PublishError::Releases(format!("{tag:?} is not a tag")));
        }
        Ok(self.world.join(kind).join(tag))
    }

    fn file_name(file: &Path) -> Result<&str, PublishError> {
        file.file_name()
            .and_then(|n| n.to_str())
            .filter(|n| is_plain_name(n))
            .ok_or_else(|| PublishError::Releases(format!("{} is not a plain file name", file.display())))
    }
}

impl Releases for DirReleases {
    fn state(&self, tag: &str) -> Result<ReleaseState, PublishError> {
        Ok(if self.page(crate::world::RELEASES_DIR, tag)?.is_dir() {
            ReleaseState::Published
        } else if self.page(DRAFTS_DIR, tag)?.is_dir() {
            ReleaseState::Draft
        } else {
            ReleaseState::Absent
        })
    }

    fn create_draft(&self, tag: &str, _: &str, notes: &str, _: bool, files: &[PathBuf]) -> Result<(), PublishError> {
        let draft = self.page(DRAFTS_DIR, tag)?;
        if let Some(parent) = draft.parent() {
            fs::create_dir_all(parent).map_err(releases_error("cannot create", parent))?;
        }
        fs::create_dir(&draft).map_err(releases_error("cannot create", &draft))?;
        for file in files {
            let dest = draft.join(Self::file_name(file)?);
            fs::copy(file, &dest).map_err(releases_error("cannot copy", file))?;
        }
        let notes_path = self.world.join(format!("{tag}.notes.md"));
        fs::write(&notes_path, notes).map_err(releases_error("cannot write", &notes_path))
    }

    fn publish_draft(&self, tag: &str) -> Result<(), PublishError> {
        let draft = self.page(DRAFTS_DIR, tag)?;
        let page = self.page(crate::world::RELEASES_DIR, tag)?;
        if page.exists() {
            return Err(PublishError::Releases(format!("{} exists", page.display())));
        }
        if let Some(parent) = page.parent() {
            fs::create_dir_all(parent).map_err(releases_error("cannot create", parent))?;
        }
        fs::rename(&draft, &page).map_err(releases_error("cannot publish", &draft))?;
        let drafts = self.world.join(DRAFTS_DIR);
        // Leave no empty drafts directory behind; one that still holds a draft stays.
        let _ = fs::remove_dir(&drafts);
        Ok(())
    }

    fn create_pointer(&self, tag: &str, _: &str, notes: &str) -> Result<(), PublishError> {
        let page = self.page(crate::world::RELEASES_DIR, tag)?;
        if let Some(parent) = page.parent() {
            fs::create_dir_all(parent).map_err(releases_error("cannot create", parent))?;
        }
        fs::create_dir(&page).map_err(releases_error("cannot create", &page))?;
        let notes_path = self.world.join(format!("{tag}.notes.md"));
        fs::write(&notes_path, notes).map_err(releases_error("cannot write", &notes_path))
    }

    fn upload(&self, tag: &str, file: &Path) -> Result<(), PublishError> {
        let page = self.page(crate::world::RELEASES_DIR, tag)?;
        if !page.is_dir() {
            return Err(PublishError::Releases(format!("{tag} is not published")));
        }
        let name = Self::file_name(file)?;
        let part = page.join(format!(".{name}.part"));
        fs::copy(file, &part).map_err(releases_error("cannot copy", file))?;
        fs::rename(&part, page.join(name)).map_err(releases_error("cannot replace", &part))
    }
}

/// Where the dry run keeps drafts: `<world>/drafts/<tag>/`.
pub const DRAFTS_DIR: &str = "drafts";

/// How long one `gh` call may take (an upload of the node image included).
pub const GH_TIMEOUT: Duration = Duration::from_secs(30 * 60);

/// GitHub Releases, through the `gh` CLI and its own login. Every call runs under coreutils' `timeout`.
#[derive(Debug, Clone)]
pub struct GhReleases {
    program: PathBuf,
    repo: String,
    timeout: Duration,
}

/// What `gh release view` says of a tag without a release.
const GH_NOT_FOUND: &str = "release not found";
/// The most of `gh`'s error output an error repeats.
const MAX_GH_STDERR: usize = 2000;

/// The answer of one `gh` call.
struct GhOutput {
    success: bool,
    stdout: String,
    stderr: String,
}

impl GhReleases {
    /// The releases of `repo` (`owner/name`), which must be where the plan's app reads its updates.
    pub fn new(repo: &str, plan: &Plan) -> Result<Self, PublishError> {
        let parts: Vec<&str> = repo.split('/').collect();
        if parts.len() != 2 || !parts.iter().all(|p| is_plain_name(p)) {
            return Err(PublishError::Repo(format!(
                "{repo:?} is not a GitHub repository (owner/name)"
            )));
        }
        let expected = format!("https://github.com/{repo}/releases/download");
        if plan.download_base != expected {
            return Err(PublishError::Repo(format!(
                "the app of this release reads its updates under {}, not under {expected}: it is not a release of \
                 {repo} (a dry run's plan never is)",
                plan.download_base
            )));
        }
        Ok(Self {
            program: PathBuf::from("gh"),
            repo: repo.to_owned(),
            timeout: GH_TIMEOUT,
        })
    }

    /// Runs `gh release <args> --repo <repo> <rest>` under `timeout`, with `stdin` as its input.
    fn call(&self, args: &[&str], rest: &[OsString], stdin: Option<&str>) -> Result<GhOutput, PublishError> {
        use std::io::Write as _;
        use std::process::{Command, Stdio};

        let shown = format!("gh release {}", args.join(" "));
        let mut cmd = Command::new("timeout");
        cmd.arg("--kill-after=30")
            .arg(self.timeout.as_secs().to_string())
            .arg(&self.program)
            .arg("release")
            .args(&args[..args.len().min(2)])
            .args(["--repo", &self.repo])
            .args(&args[args.len().min(2)..])
            .args(rest)
            .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().map_err(|e| {
            PublishError::Releases(format!(
                "cannot run {shown} under coreutils' timeout: {e} (publishing needs the GitHub CLI and GNU coreutils)"
            ))
        })?;
        if let (Some(text), Some(mut input)) = (stdin, child.stdin.take()) {
            input
                .write_all(text.as_bytes())
                .map_err(|e| PublishError::Releases(format!("{shown}: cannot write its input: {e}")))?;
        }
        let out = child
            .wait_with_output()
            .map_err(|e| PublishError::Releases(format!("{shown}: {e}")))?;
        // `timeout` exits 124 when it stopped the command, and 137 when it had to kill it.
        if matches!(out.status.code(), Some(124 | 137)) {
            return Err(PublishError::Releases(format!(
                "{shown} did not finish within {} s",
                self.timeout.as_secs()
            )));
        }
        let mut stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        if stderr.len() > MAX_GH_STDERR {
            let mut end = MAX_GH_STDERR;
            while !stderr.is_char_boundary(end) {
                end -= 1;
            }
            stderr.truncate(end);
        }
        Ok(GhOutput {
            success: out.status.success(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr,
        })
    }

    fn run(&self, args: &[&str], rest: &[OsString], stdin: Option<&str>) -> Result<String, PublishError> {
        let out = self.call(args, rest, stdin)?;
        if out.success {
            Ok(out.stdout)
        } else {
            Err(PublishError::Releases(format!(
                "gh release {} failed: {}",
                args.join(" "),
                out.stderr.trim()
            )))
        }
    }
}

impl Releases for GhReleases {
    fn state(&self, tag: &str) -> Result<ReleaseState, PublishError> {
        let out = self.call(&["view", tag, "--json", "isDraft", "--jq", ".isDraft"], &[], None)?;
        match (out.success, out.stdout.trim()) {
            (true, "true") => Ok(ReleaseState::Draft),
            (true, "false") => Ok(ReleaseState::Published),
            (false, _) if out.stderr.contains(GH_NOT_FOUND) => Ok(ReleaseState::Absent),
            (_, answer) => Err(PublishError::Releases(format!(
                "gh release view {tag}: {} {}",
                answer,
                out.stderr.trim()
            ))),
        }
    }

    fn create_draft(
        &self,
        tag: &str,
        title: &str,
        notes: &str,
        prerelease: bool,
        files: &[PathBuf],
    ) -> Result<(), PublishError> {
        let mut args = vec![
            "create",
            tag,
            "--verify-tag",
            "--draft",
            "--title",
            title,
            "--notes-file",
            "-",
        ];
        if prerelease {
            args.push("--prerelease");
        }
        let files: Vec<OsString> = files.iter().map(|f| f.as_os_str().to_owned()).collect();
        self.run(&args, &files, Some(notes)).map(drop)
    }

    fn publish_draft(&self, tag: &str) -> Result<(), PublishError> {
        self.run(&["edit", tag, "--draft=false"], &[], None).map(drop)
    }

    fn create_pointer(&self, tag: &str, title: &str, notes: &str) -> Result<(), PublishError> {
        let args = [
            "create",
            tag,
            "--title",
            title,
            "--notes-file",
            "-",
            "--prerelease",
            "--latest=false",
        ];
        self.run(&args, &[], Some(notes)).map(drop)
    }

    fn upload(&self, tag: &str, file: &Path) -> Result<(), PublishError> {
        self.run(&["upload", tag, "--clobber"], &[file.as_os_str().to_owned()], None)
            .map(drop)
    }
}

/// The largest channel `release.json` read.
pub(crate) const MAX_RECORD_BYTES: u64 = 4 << 20;
/// The largest minisign signature read (the app's cap).
const MAX_MINISIG_BYTES: u64 = 4096;

fn read_local(path: &Path) -> Result<Vec<u8>, PublishError> {
    fs::read(path).map_err(|e| PublishError::Releases(format!("{}: {e}", path.display())))
}

/// The channel's files: their name on the pointer release, the URL the app reads, and the staged file.
fn channel_files(dir: &Path, plan: &Plan) -> [(&'static str, String, PathBuf); 3] {
    [
        (
            TEMPLATES_LATEST_JSON,
            plan.templates_endpoint.clone(),
            dir.join(CHANNEL).join(TEMPLATES_LATEST_JSON),
        ),
        (
            LATEST_JSON,
            plan.update_endpoint.clone(),
            dir.join(CHANNEL).join(LATEST_JSON),
        ),
        (RELEASE_JSON, plan.channel_url(RELEASE_JSON), dir.join(RELEASE_JSON)),
    ]
}

/// A part of the channel moves forward: a newer version, or the same version of the same build.
fn forward<T: Ord + std::fmt::Display>(
    channel: Channel,
    what: &'static str,
    current: (T, &str),
    release: (T, &str),
) -> Result<(), PublishError> {
    if current.0 > release.0 || (current.0 == release.0 && current.1 != release.1) {
        return Err(PublishError::Regress {
            channel,
            what,
            current: current.0.to_string(),
            release: release.0.to_string(),
        });
    }
    Ok(())
}

/// Checks that publishing `release` moves its channel forward; `true` when the channel already is this release.
fn check_channel_moves_forward(fetch: &dyn RangeFetch, dir: &Path, release: &Release) -> Result<bool, PublishError> {
    let plan = &release.plan;
    let channel = plan.channel;
    let [(_, _, our_templates), (_, _, our_latest), (_, _, our_record)] = channel_files(dir, plan);

    // The record of the channel's release: this one (published before), or an older one.
    let record = get_optional(fetch, &plan.channel_url(RELEASE_JSON), MAX_RECORD_BYTES)?;
    let already = match &record {
        Some(bytes) => *bytes == read_local(&our_record)?,
        None => false,
    };
    if let Some(bytes) = record.filter(|_| !already) {
        let current: Release = serde_json::from_slice(&bytes).map_err(|e| {
            PublishError::Json(format!(
                "the {channel} channel's {RELEASE_JSON} is not a release record: {e}"
            ))
        })?;
        let current = &current;
        if current.plan.version >= plan.version {
            return Err(PublishError::NotNewer {
                channel,
                current: current.plan.version.to_string(),
                release: plan.version.clone(),
            });
        }
        forward(
            channel,
            "node image",
            (&current.plan.image.version, &current.plan.image.sha256),
            (&plan.image.version, &plan.image.sha256),
        )?;
        forward(
            channel,
            "web build",
            (&current.plan.web.version, &current.plan.web.manifest_sha256),
            (&plan.web.version, &plan.web.manifest_sha256),
        )?;
        forward(
            channel,
            "template bundle",
            (current.templates.bundle_version, &current.templates.sha256),
            (release.templates.bundle_version, &release.templates.sha256),
        )?;
    }

    // What the app reads, checked even when the record is this release's: the publish of a later release that stopped
    // before its record leaves the later `latest.json` or `templates-latest.json`, which this one must not replace.
    // `latest.json`...
    if let Some(bytes) = get_optional(fetch, &plan.update_endpoint, MAX_LATEST_BYTES as u64)?
        && bytes != read_local(&our_latest)?
    {
        let latest: LatestJson =
            from_json(&bytes).map_err(|e| PublishError::Json(format!("the {channel} channel's {LATEST_JSON}: {e}")))?;
        let announced = Version::parse(latest.version.trim_start_matches('v'))
            .map_err(|e| PublishError::Json(format!("the {channel} channel's {LATEST_JSON}: {e}")))?;
        if announced >= plan.version {
            return Err(PublishError::NotNewer {
                channel,
                current: announced.to_string(),
                release: plan.version.clone(),
            });
        }
    }
    // ...and `templates-latest.json` (a bundle-only release may have moved it since the last app release).
    if let Some(bytes) = get_optional(fetch, &plan.templates_endpoint, MAX_TEMPLATES_LATEST_BYTES as u64)?
        && bytes != read_local(&our_templates)?
    {
        let current: TemplatesLatest = from_json(&bytes)
            .map_err(|e| PublishError::Json(format!("the {channel} channel's {TEMPLATES_LATEST_JSON}: {e}")))?;
        let same_build = if current.bundle_version == release.templates.bundle_version {
            let bundle = get(fetch, &current.url, MAX_BUNDLE_BYTES as u64)?;
            sha256_hex(&bundle) == release.templates.sha256
        } else {
            true
        };
        let current_sha = if same_build {
            release.templates.sha256.as_str()
        } else {
            "another bundle"
        };
        forward(
            channel,
            "template bundle",
            (current.bundle_version, current_sha),
            (release.templates.bundle_version, &release.templates.sha256),
        )?;
    }
    Ok(already)
}

/// The release page's files, as staged: `(name, path, sha256)`.
fn assets(dir: &Path, release: &Release) -> Vec<(String, PathBuf, String)> {
    release
        .files
        .iter()
        .filter_map(|(path, sha)| {
            let name = path.strip_prefix(&format!("{ASSETS}/"))?;
            Some((name.to_owned(), dir.join(path), sha.clone()))
        })
        .collect()
}

/// Reads every file of the release page back from its URL: each must be the staged one. The node image is downloaded
/// as the app downloads it, with its pin.
fn check_assets(fetch: &dyn RangeFetch, dir: &Path, release: &Release) -> Result<(), PublishError> {
    let plan = &release.plan;
    let differs = |name: &str| PublishError::PublishedDiffers {
        tag: plan.tag.clone(),
        name: name.to_owned(),
    };
    for (name, path, sha) in assets(dir, release) {
        if name == plan.image.file {
            let pin = ImagePin::new(plan.image.url.clone(), &plan.image.sha256)
                .map_err(|e| PublishError::Releases(format!("the image pin: {e}")))?;
            let scratch = tempfile::tempdir().map_err(|e| PublishError::Releases(e.to_string()))?;
            let dest = scratch.path().join(&name);
            match download_image(fetch, &pin, &dest, &mut |_| ControlFlow::Continue(())) {
                Ok(_) => {}
                Err(ImageError::HashMismatch { .. }) => return Err(differs(&name)),
                Err(e) => return Err(PublishError::Releases(format!("{}: {e}", plan.image.url))),
            }
            continue;
        }
        let len = fs::metadata(&path)
            .map_err(|e| PublishError::Releases(format!("{}: {e}", path.display())))?
            .len();
        let body = match get(fetch, &plan.asset_url(&name), len) {
            Ok(body) => body,
            Err(FetchError::TooLarge { .. }) => return Err(differs(&name)),
            Err(e) => return Err(e.into()),
        };
        if sha256_hex(&body) != sha {
            return Err(differs(&name));
        }
    }
    Ok(())
}

/// The channel as the app reads it: its files are this release's; the update verifies with the updater key and the
/// signed version; the bundle verifies with the release key.
fn check_channel(fetch: &dyn RangeFetch, dir: &Path, release: &Release) -> Result<(), PublishError> {
    let plan = &release.plan;
    let pointer = plan.channel.pointer_tag();
    for (name, url, path) in channel_files(dir, plan) {
        let body = get_optional(fetch, &url, MAX_RECORD_BYTES)?;
        if body.as_deref() != Some(read_local(&path)?.as_slice()) {
            return Err(PublishError::PublishedDiffers {
                tag: pointer,
                name: name.to_owned(),
            });
        }
    }
    let (updater, release_key) = app_keys(release)?;

    let latest: LatestJson = from_json(&get(fetch, &plan.update_endpoint, MAX_LATEST_BYTES as u64)?)
        .map_err(|e| PublishError::Update(e.to_string()))?;
    let installer = latest
        .windows_installer()
        .map_err(|e| PublishError::Update(e.to_string()))?;
    let bytes = get(fetch, &installer.url, MAX_INSTALLER_BYTES)?;
    let signed = verify_artifact(&updater, &bytes, &installer.signature, &latest.version)
        .map_err(|e| PublishError::Update(e.to_string()))?;
    if signed != plan.version {
        return Err(PublishError::Update(format!(
            "the installer is signed as {signed}, not {}",
            plan.version
        )));
    }

    let templates: TemplatesLatest = from_json(&get(
        fetch,
        &plan.templates_endpoint,
        MAX_TEMPLATES_LATEST_BYTES as u64,
    )?)
    .map_err(|e| PublishError::Templates(e.to_string()))?;
    let bundle = get(fetch, &templates.url, MAX_BUNDLE_BYTES as u64)?;
    let sig = get(fetch, &format!("{}.minisig", templates.url), MAX_MINISIG_BYTES)?;
    let sig = String::from_utf8(sig).map_err(|_| PublishError::Templates("the signature is not UTF-8".to_owned()))?;
    let verified = verify_bundle(&bundle, &sig, &release_key).map_err(|e| PublishError::Templates(e.to_string()))?;
    if verified.bundle_version != templates.bundle_version {
        return Err(PublishError::Templates(format!(
            "templates-latest.json names bundle_version {}, the signed bundle is {}",
            templates.bundle_version, verified.bundle_version
        )));
    }
    Ok(())
}

/// The release page's title and notes.
fn page_text(release: &Release) -> (String, String) {
    let plan = &release.plan;
    let installer_sha = release
        .files
        .get(&format!("{ASSETS}/{}", plan.installer))
        .map_or("", String::as_str);
    let smartscreen = if plan.authenticode {
        ""
    } else {
        "  It is not code-signed yet: Windows SmartScreen says \"Windows protected your PC\"; choose \"More info\", \
         then \"Run anyway\". The app's own updates are signed and verified either way.\n"
    };
    let notes = format!(
        "P2PC {version}, {channel} channel.\n\n\
         - Windows: `{installer}`, SHA-256 `{installer_sha}`.\n{smartscreen}\
         - The node image this app installs: `{image}` (the app checks its SHA-256, `{image_sha}`).\n\
         - Linux hub and agent: `install-server.sh` and the `x86_64-unknown-linux-musl` archives.\n\
         - The web app: `{web}`, and its signed `web-manifest.json`.\n\
         - Every file's SHA-256: `SHA256SUMS`.\n",
        version = plan.version,
        channel = plan.channel,
        installer = plan.installer,
        image = plan.image.file,
        image_sha = plan.image.sha256,
        web = plan.web.tarball,
    );
    (format!("P2PC {}", plan.version), notes)
}

/// The pointer release's title and notes.
fn pointer_text(channel: Channel) -> (String, String) {
    (
        format!("P2PC {channel} channel"),
        format!(
            "The {channel} update channel of the P2PC desktop app. `latest.json` and `templates-latest.json` name its \
             current release, and `release.json` records it. Its files are replaced at every release: it is not a \
             release itself.\n"
        ),
    )
}

/// Publishes the signed release in `dir` (see the module's documentation).
pub fn publish(
    dir: &Path,
    key: &PublicKey,
    fetch: &dyn RangeFetch,
    releases: &dyn Releases,
) -> Result<Published, PublishError> {
    verify_release(dir, Some(key))?;
    let release = Release::load(dir)?;
    let plan = &release.plan;

    // The web app first.
    check_deployed_web(fetch, &release, key)?;
    // Never back.
    let already = check_channel_moves_forward(fetch, dir, &release)?;

    // The release page: a draft until every file is there.
    let mut changed = false;
    match releases.state(&plan.tag)? {
        ReleaseState::Absent => {
            let (title, notes) = page_text(&release);
            let files: Vec<PathBuf> = assets(dir, &release).into_iter().map(|(_, path, _)| path).collect();
            releases.create_draft(&plan.tag, &title, &notes, plan.channel == Channel::Beta, &files)?;
            releases.publish_draft(&plan.tag)?;
            changed = true;
        }
        ReleaseState::Draft => return Err(PublishError::DraftExists(plan.tag.clone())),
        ReleaseState::Published => {}
    }
    check_assets(fetch, dir, &release)?;

    // Then the channel, the last thing an app sees.
    let pointer = plan.channel.pointer_tag();
    match releases.state(&pointer)? {
        ReleaseState::Absent => {
            let (title, notes) = pointer_text(plan.channel);
            releases.create_pointer(&pointer, &title, &notes)?;
            changed = true;
        }
        ReleaseState::Draft => return Err(PublishError::DraftExists(pointer)),
        ReleaseState::Published => {}
    }
    for (_, url, path) in channel_files(dir, plan) {
        if get_optional(fetch, &url, MAX_RECORD_BYTES)?.as_deref() != Some(read_local(&path)?.as_slice()) {
            releases.upload(&pointer, &path)?;
            changed = true;
        }
    }

    // As the app will read it (the release page was read back above).
    check_channel(fetch, dir, &release)?;
    let web = check_deployed_web(fetch, &release, key)?;
    Ok(Published {
        tag: plan.tag.clone(),
        channel: plan.channel,
        web_version: web.web_version,
        bundle_version: release.templates.bundle_version,
        already: already && !changed,
    })
}

/// Checks a published release as its consumers will: the channel's files are this release's, the update verifies as
/// Tauri's updater and the app's gate take it, the bundle as the app and the hub take it, every file of the release
/// page is this release's (the node image downloaded as the app downloads it), and the origin serves the web build.
pub fn check_published(dir: &Path, key: &PublicKey, fetch: &dyn RangeFetch) -> Result<Published, PublishError> {
    verify_release(dir, Some(key))?;
    let release = Release::load(dir)?;
    check_channel(fetch, dir, &release)?;
    check_assets(fetch, dir, &release)?;
    let web = check_deployed_web(fetch, &release, key)?;
    Ok(Published {
        tag: release.plan.tag.clone(),
        channel: release.plan.channel,
        web_version: web.web_version,
        bundle_version: release.templates.bundle_version,
        already: true,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use std::collections::BTreeMap;

    use super::*;
    use crate::deployed::tests::{copy_dir, signed_release};
    use crate::staging::tests::Fixture;
    use crate::staging::{RELEASE_JSON, hash_files};
    use crate::world::LocalWorld;

    struct Env {
        f: Fixture,
        dir: PathBuf,
        release: Release,
        world_dir: PathBuf,
        world: LocalWorld,
    }

    impl Env {
        fn new() -> Self {
            let (f, dir, release) = signed_release();
            let world_dir = f.out("world");
            fs::create_dir_all(&world_dir).unwrap();
            let world = LocalWorld::new(&world_dir, &f.plan);
            Self {
                f,
                dir,
                release,
                world_dir,
                world,
            }
        }

        fn deploy_web(&self) {
            copy_dir(&self.dir.join("web"), &self.world_dir.join("web"));
        }

        fn releases(&self) -> DirReleases {
            DirReleases::new(&self.world_dir)
        }

        fn publish(&self) -> Result<Published, PublishError> {
            publish(&self.dir, &self.f.key.pk, &self.world, &self.releases())
        }

        fn channel_dir(&self) -> PathBuf {
            self.world_dir.join("releases/channel-beta")
        }

        fn release_dir(&self) -> PathBuf {
            self.world_dir.join("releases/v0.2.0-beta.1")
        }

        /// Puts `bytes` as the channel's `name`, as an earlier release left it.
        fn channel_has(&self, name: &str, bytes: &[u8]) {
            fs::create_dir_all(self.channel_dir()).unwrap();
            fs::write(self.channel_dir().join(name), bytes).unwrap();
        }

        /// The channel's record of an earlier release: this one, changed.
        fn channel_had(&self, change: impl FnOnce(&mut Release)) {
            let mut earlier = self.release.clone();
            change(&mut earlier);
            self.channel_has(RELEASE_JSON, &serde_json::to_vec_pretty(&earlier).unwrap());
        }

        fn world_files(&self) -> BTreeMap<String, String> {
            hash_files(&self.world_dir).unwrap()
        }
    }

    fn v(text: &str) -> Version {
        Version::parse(text).unwrap()
    }

    #[test]
    fn publishing_waits_for_the_web_deploy_then_publishes_the_page_and_then_the_channel() {
        let env = Env::new();
        let err = env.publish().unwrap_err();
        assert!(
            matches!(err, PublishError::Web(DeployedError::NotDeployed { .. })),
            "{err}"
        );
        assert!(
            !env.world_dir.join("releases").exists(),
            "nothing is published before the web deploy"
        );

        env.deploy_web();
        let published = env.publish().unwrap();
        assert_eq!(
            published,
            Published {
                tag: "v0.2.0-beta.1".to_owned(),
                channel: Channel::Beta,
                web_version: env.f.plan.web.version.clone(),
                bundle_version: 1,
                already: false,
            }
        );
        // The release page holds exactly the assets, the channel its three files, and no draft is left.
        let page: Vec<String> = fs::read_dir(env.release_dir())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        let assets: Vec<String> = env
            .release
            .files
            .keys()
            .filter_map(|p| p.strip_prefix("assets/").map(str::to_owned))
            .collect();
        assert_eq!(page, assets);
        for (name, local) in [
            ("latest.json", "channel/latest.json"),
            ("templates-latest.json", "channel/templates-latest.json"),
            ("release.json", "release.json"),
        ] {
            assert_eq!(
                fs::read(env.channel_dir().join(name)).unwrap(),
                fs::read(env.dir.join(local)).unwrap(),
                "{name}"
            );
        }
        assert!(!env.world_dir.join("drafts/v0.2.0-beta.1").exists());

        let checked = check_published(&env.dir, &env.f.key.pk, &env.world).unwrap();
        assert_eq!(checked.tag, "v0.2.0-beta.1");

        // Again: nothing changes.
        let before = env.world_files();
        let again = env.publish().unwrap();
        assert!(again.already);
        assert_eq!(env.world_files(), before);
    }

    #[test]
    fn the_channel_never_goes_back() {
        type Change = Box<dyn Fn(&mut Release)>;
        let cases: Vec<(&str, Change)> = vec![
            ("newer", Box::new(|r| r.plan.version = v("0.2.0-beta.2"))),
            (
                "same version, another build",
                Box::new(|r| r.templates.sha256 = "0".repeat(64)),
            ),
            (
                "newer image",
                Box::new(|r| {
                    r.plan.version = v("0.2.0-beta.0");
                    r.plan.image.version = v("0.4.0");
                }),
            ),
            (
                "same image, other bytes",
                Box::new(|r| {
                    r.plan.version = v("0.2.0-beta.0");
                    r.plan.image.sha256 = "0".repeat(64);
                }),
            ),
            (
                "newer web build",
                Box::new(|r| {
                    r.plan.version = v("0.2.0-beta.0");
                    r.plan.web.version = v("0.9.0");
                }),
            ),
            (
                "newer bundle",
                Box::new(|r| {
                    r.plan.version = v("0.2.0-beta.0");
                    r.templates.bundle_version = 2;
                }),
            ),
        ];
        for (case, change) in cases {
            let env = Env::new();
            env.deploy_web();
            env.channel_had(|r| change(r));
            let err = env.publish().unwrap_err();
            assert!(
                matches!(err, PublishError::NotNewer { .. } | PublishError::Regress { .. }),
                "{case}: {err}"
            );
            assert!(!env.release_dir().exists(), "{case}: the release page is not created");
        }

        // An older release on the channel, with older parts: this one goes ahead.
        let env = Env::new();
        env.deploy_web();
        env.channel_had(|r| {
            r.plan.version = v("0.2.0-beta.0");
            r.plan.image.version = v("0.2.9");
            r.plan.image.sha256 = "0".repeat(64);
        });
        env.publish().unwrap();
    }

    #[test]
    fn the_channels_own_files_must_not_be_newer_either() {
        let env = Env::new();
        env.deploy_web();
        let mut latest: crate::channel::LatestJson =
            crate::channel::from_json(&fs::read(env.dir.join("channel/latest.json")).unwrap()).unwrap();
        latest.version = "0.2.0-beta.3".to_owned();
        env.channel_has("latest.json", &crate::channel::to_json(&latest).unwrap());
        let err = env.publish().unwrap_err();
        assert!(
            matches!(&err, PublishError::NotNewer { current, .. } if current == "0.2.0-beta.3"),
            "{err}"
        );

        let env = Env::new();
        env.deploy_web();
        let templates = crate::channel::TemplatesLatest {
            bundle_version: 7,
            url: "https://releases.example.invalid/p2pc/releases/download/v9.0.0/templates.json".to_owned(),
        };
        env.channel_has("templates-latest.json", &crate::channel::to_json(&templates).unwrap());
        let err = env.publish().unwrap_err();
        assert!(
            matches!(
                err,
                PublishError::Regress {
                    what: "template bundle",
                    ..
                }
            ),
            "{err}"
        );
        assert!(!env.release_dir().exists());
    }

    #[test]
    fn a_later_release_left_half_published_is_not_undone() {
        // A later release's publish stopped after its latest.json and templates-latest.json, before its record: the
        // channel's record is still this release's. Publishing this release again must not put its older files back.
        let env = Env::new();
        env.deploy_web();
        env.publish().unwrap();
        let mut latest: crate::channel::LatestJson =
            crate::channel::from_json(&fs::read(env.dir.join("channel/latest.json")).unwrap()).unwrap();
        latest.version = "0.2.0-beta.3".to_owned();
        let newer = crate::channel::to_json(&latest).unwrap();
        env.channel_has("latest.json", &newer);
        let err = env.publish().unwrap_err();
        assert!(
            matches!(&err, PublishError::NotNewer { current, .. } if current == "0.2.0-beta.3"),
            "{err}"
        );
        assert_eq!(fs::read(env.channel_dir().join("latest.json")).unwrap(), newer);

        let env = Env::new();
        env.deploy_web();
        env.publish().unwrap();
        let templates = crate::channel::TemplatesLatest {
            bundle_version: 7,
            url: "https://releases.example.invalid/p2pc/releases/download/v9.0.0/templates.json".to_owned(),
        };
        let newer = crate::channel::to_json(&templates).unwrap();
        env.channel_has("templates-latest.json", &newer);
        let err = env.publish().unwrap_err();
        assert!(
            matches!(
                err,
                PublishError::Regress {
                    what: "template bundle",
                    ..
                }
            ),
            "{err}"
        );
        assert_eq!(
            fs::read(env.channel_dir().join("templates-latest.json")).unwrap(),
            newer
        );
    }

    #[test]
    fn a_draft_left_by_a_failed_run_is_not_published_over() {
        let env = Env::new();
        env.deploy_web();
        fs::create_dir_all(env.world_dir.join("drafts/v0.2.0-beta.1")).unwrap();
        let err = env.publish().unwrap_err();
        assert!(
            matches!(&err, PublishError::DraftExists(tag) if tag == "v0.2.0-beta.1"),
            "{err}"
        );
        assert!(!env.release_dir().exists());
    }

    #[test]
    fn a_published_page_with_another_file_is_never_replaced() {
        let env = Env::new();
        env.deploy_web();
        copy_dir(&env.dir.join("assets"), &env.release_dir());
        let installer = env.release_dir().join("P2PC_0.2.0-beta.1_x64-setup.exe");
        fs::write(&installer, b"another installer").unwrap();
        let err = env.publish().unwrap_err();
        assert!(
            matches!(&err, PublishError::PublishedDiffers { name, .. } if name == "P2PC_0.2.0-beta.1_x64-setup.exe"),
            "{err}"
        );
        assert_eq!(fs::read(&installer).unwrap(), b"another installer");
        assert!(!env.channel_dir().exists(), "the channel does not move");
    }

    #[test]
    fn a_page_published_by_an_earlier_run_is_kept_and_the_channel_finished() {
        let env = Env::new();
        env.deploy_web();
        copy_dir(&env.dir.join("assets"), &env.release_dir());
        let published = env.publish().unwrap();
        assert!(!published.already);
        check_published(&env.dir, &env.f.key.pk, &env.world).unwrap();
    }

    #[test]
    fn a_published_channel_that_is_not_this_release_does_not_check() {
        let env = Env::new();
        env.deploy_web();
        env.publish().unwrap();
        fs::write(env.channel_dir().join("templates-latest.json"), b"{}").unwrap();
        let err = check_published(&env.dir, &env.f.key.pk, &env.world).unwrap_err();
        assert!(
            matches!(&err, PublishError::PublishedDiffers { name, .. } if name == "templates-latest.json"),
            "{err}"
        );
    }

    #[test]
    fn github_is_only_where_the_plans_app_reads_its_updates() {
        let env = Env::new();
        // The tests' plan points at example.invalid, as a dry run's does.
        let err = GhReleases::new("p2pc-org/p2pc", &env.f.plan).unwrap_err();
        assert!(matches!(err, PublishError::Repo(_)), "{err}");
        let mut plan = env.f.plan.clone();
        plan.download_base = "https://github.com/p2pc-org/p2pc/releases/download".to_owned();
        GhReleases::new("p2pc-org/p2pc", &plan).unwrap();
        for bad in [
            "p2pc",
            "p2pc-org/p2pc/x",
            "../p2pc",
            "p2pc-org/",
            "/p2pc",
            "p2pc org/p2pc",
            "p2pc-org/.p2pc",
        ] {
            assert!(
                matches!(GhReleases::new(bad, &plan), Err(PublishError::Repo(_))),
                "{bad}"
            );
        }
    }

    /// A fake `gh` over the world: `release view|create|edit|upload` as GitHub would answer them, every call logged.
    #[cfg(unix)]
    const FAKE_GH: &str = r#"#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "$FAKE_GH_WORLD/gh.log"
[ "$1" = release ] || exit 2
cmd=$2 tag=$3
shift 3
pub="$FAKE_GH_WORLD/releases/$tag"
draft="$FAKE_GH_WORLD/drafts/$tag"
files=()
as_draft=0
undraft=0
notes=""
while [ $# -gt 0 ]; do
  case $1 in
    --repo) [ "$2" = owner/repo ] || exit 3; shift 2 ;;
    --title|--json|--jq) shift 2 ;;
    --notes-file) [ "$2" = - ] || exit 3; notes=$(cat); shift 2 ;;
    --draft) as_draft=1; shift ;;
    --draft=false) undraft=1; shift ;;
    --verify-tag|--prerelease|--latest=false|--clobber) shift ;;
    -*) echo "unknown flag $1" >&2; exit 2 ;;
    *) files+=("$1"); shift ;;
  esac
done
case $cmd in
  view)
    if [ -d "$pub" ]; then echo false; elif [ -d "$draft" ]; then echo true; else echo "release not found" >&2; exit 1; fi ;;
  create)
    if [ -e "$pub" ] || [ -e "$draft" ]; then echo "a release with the same tag name already exists" >&2; exit 1; fi
    [ -n "$notes" ] || exit 4
    if [ $as_draft = 1 ]; then d=$draft; else d=$pub; fi
    mkdir -p "$d"
    for f in "${files[@]+"${files[@]}"}"; do cp "$f" "$d/"; done ;;
  edit)
    [ $undraft = 1 ] && [ -d "$draft" ] || exit 5
    mkdir -p "$FAKE_GH_WORLD/releases"
    mv "$draft" "$pub" ;;
  upload)
    [ -d "$pub" ] || exit 6
    for f in "${files[@]}"; do cp "$f" "$pub/"; done ;;
  *) exit 2 ;;
esac
"#;

    #[cfg(unix)]
    #[test]
    fn publishing_through_gh_makes_a_draft_then_publishes_it_then_moves_the_channel() {
        use std::os::unix::fs::PermissionsExt;

        let env = Env::new();
        env.deploy_web();
        let gh = env.f.out("gh");
        // The fake writes into this test's world.
        let script = FAKE_GH.replacen("\n", &format!("\nFAKE_GH_WORLD='{}'\n", env.world_dir.display()), 1);
        fs::write(&gh, script).unwrap();
        fs::set_permissions(&gh, fs::Permissions::from_mode(0o755)).unwrap();
        let releases = GhReleases {
            program: gh,
            repo: "owner/repo".to_owned(),
            timeout: Duration::from_secs(60),
        };
        publish(&env.dir, &env.f.key.pk, &env.world, &releases).unwrap();
        check_published(&env.dir, &env.f.key.pk, &env.world).unwrap();

        let log = fs::read_to_string(env.world_dir.join("gh.log")).unwrap();
        let calls: Vec<&str> = log.lines().collect();
        let assets: Vec<String> = env
            .release
            .files
            .keys()
            .filter(|p| p.starts_with("assets/"))
            .map(|p| env.dir.join(p).display().to_string())
            .collect();
        let dir = env.dir.display();
        let expected: Vec<String> = vec![
            "release view v0.2.0-beta.1 --repo owner/repo --json isDraft --jq .isDraft".to_owned(),
            format!(
                "release create v0.2.0-beta.1 --repo owner/repo --verify-tag --draft --title P2PC 0.2.0-beta.1 \
                 --notes-file - --prerelease {}",
                assets.join(" ")
            ),
            "release edit v0.2.0-beta.1 --repo owner/repo --draft=false".to_owned(),
            "release view channel-beta --repo owner/repo --json isDraft --jq .isDraft".to_owned(),
            "release create channel-beta --repo owner/repo --title P2PC beta channel --notes-file - --prerelease \
             --latest=false"
                .to_owned(),
            format!("release upload channel-beta --repo owner/repo --clobber {dir}/channel/templates-latest.json"),
            format!("release upload channel-beta --repo owner/repo --clobber {dir}/channel/latest.json"),
            format!("release upload channel-beta --repo owner/repo --clobber {dir}/release.json"),
        ];
        assert_eq!(calls, expected);
    }

    #[cfg(unix)]
    #[test]
    fn a_failing_or_hanging_gh_is_an_error_that_says_so() {
        use std::os::unix::fs::PermissionsExt;

        let env = Env::new();
        let gh = env.f.out("gh");
        fs::write(&gh, "#!/bin/sh\necho 'HTTP 401: Bad credentials' >&2\nexit 1\n").unwrap();
        fs::set_permissions(&gh, fs::Permissions::from_mode(0o755)).unwrap();
        let failing = GhReleases {
            program: gh.clone(),
            repo: "owner/repo".to_owned(),
            timeout: Duration::from_secs(60),
        };
        let err = failing.publish_draft("v0.2.0-beta.1").unwrap_err();
        assert!(err.to_string().contains("Bad credentials"), "{err}");
        // A view that fails for another reason than a missing release is not "absent".
        assert!(failing.state("v0.2.0-beta.1").is_err());

        fs::write(&gh, "#!/bin/sh\nexec sleep 30\n").unwrap();
        let hanging = GhReleases {
            program: gh,
            repo: "owner/repo".to_owned(),
            timeout: Duration::from_secs(1),
        };
        let err = hanging.publish_draft("v0.2.0-beta.1").unwrap_err();
        assert!(err.to_string().contains("did not finish"), "{err}");
    }
}
