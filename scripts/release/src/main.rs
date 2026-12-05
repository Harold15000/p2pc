// SPDX-License-Identifier: Apache-2.0

//! `release-pipeline`: a release of the desktop app, step by step (H2 spec §14, §9.6, §7.6). `scripts/release/README.md`
//! tells who runs which step where; `scripts/release/dry-run.sh` runs them all with a throwaway key.
//!
//! ```text
//! release-pipeline preflight --tag v<version> --download-base <url> [--repo-root <dir>] [--world <dir>]
//! release-pipeline plan     --tag v<version> --download-base <url> --public-key <file> --web-origin <url>
//!                           --web-manifest <file> --image <file> --source-date-epoch <n> --commit <sha>
//!                           [--ci-run-id <id>] [--authenticode] [--repo-root <dir>] --out <plan.json>
//! release-pipeline app-env  --plan <plan.json>
//! release-pipeline stage    --plan <plan.json> --app-env <file> --installer <file> --image <file>
//!                           --linux-dist <dir> --web-dist <dir> --templates <file> --out <dir>
//! release-pipeline sign     --release <dir> --secret-key <file> [--password-env <VAR>] [--repo-root <dir>]
//! release-pipeline verify   --release <dir> --public-key <file>
//! release-pipeline deploy-web --release <dir> --public-key <file> --to <dir>
//! release-pipeline check-web  --release <dir> --public-key <file> [--world <dir>]
//! release-pipeline publish    --release <dir> --public-key <file> (--github <owner/name> | --world <dir>)
//! release-pipeline check-published --release <dir> --public-key <file> [--world <dir>]
//! release-pipeline throwaway-key --out <dir> --password-env <VAR>
//! release-pipeline stand-ins --version <v> --image-version <v> --web-version <v> --web-min-hub <v>
//!                            --templates <dir> --out <dir>
//! ```
//!
//! No secret is ever an argument: the secret key is read from the file the release manager names, and an encrypted
//! key's password from the environment variable named by `--password-env`. Without `--world`, the web origin and the
//! release pages are read over HTTPS with the desktop app's own fetcher.

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use minisign::{KeyPair, PublicKey, SecretKey};
use release_pipeline::deployed::check_deployed_web;
use release_pipeline::plan::{Plan, PlanInputs, make_plan};
use release_pipeline::preflight::preflight;
use release_pipeline::publish::{DirReleases, GhReleases, Releases, check_published, publish};
use release_pipeline::sign::{check_source, sign_release};
use release_pipeline::staging::{Release, StageInputs, WEB, render_env, sha256_file, stage, walk_files};
use release_pipeline::standins::{StandInVersions, write_stand_ins};
use release_pipeline::verify::verify_release;
use release_pipeline::world::{HttpFetcher, LocalWorld, RangeFetch};
use semver::Version;
use web_manifest::manifest::{MAX_MANIFEST_BYTES, read_bounded};
use web_manifest::sign::{read_public_key, read_secret_key, verify_build};

#[derive(Parser)]
#[command(
    name = "release-pipeline",
    version,
    about = "Plan, stage, sign, verify and publish a release of the P2PC desktop app"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

/// Where the web origin and the release pages are read.
#[derive(Args)]
struct WorldArg {
    /// A dry run's local world (`<dir>/releases/<tag>/`, `<dir>/web/`) instead of HTTPS.
    #[arg(long)]
    world: Option<PathBuf>,
}

#[derive(Subcommand)]
enum Command {
    /// The release workflow's gate, before anything is built: the release is above its channel's release, and the
    /// node image version the repository tracks (deploy/wsl/image-version) is above every channel's image.
    Preflight {
        /// The release tag, `v` and the version (`v0.2.0-beta.1`).
        #[arg(long)]
        tag: String,
        /// The repository, whose versions must be the tag's.
        #[arg(long, default_value = ".")]
        repo_root: PathBuf,
        /// Where the release pages are downloaded from (`https://github.com/<owner>/<name>/releases/download`).
        #[arg(long)]
        download_base: String,
        #[command(flatten)]
        world: WorldArg,
    },
    /// Decide what the app compiles in, before it is built: keys, endpoints, web version, node image pin.
    Plan {
        /// The release tag, `v` and the version (`v0.2.0-beta.1`).
        #[arg(long)]
        tag: String,
        /// The repository, whose versions must be the tag's.
        #[arg(long, default_value = ".")]
        repo_root: PathBuf,
        /// Where the release pages are downloaded from (`https://github.com/<owner>/<name>/releases/download`).
        #[arg(long)]
        download_base: String,
        /// The release key's public half: a minisign `.pub` file or its one-line base64.
        #[arg(long)]
        public_key: PathBuf,
        /// The web app's origin (`https://<host>`).
        #[arg(long)]
        web_origin: String,
        /// The web build's `web-manifest.json`.
        #[arg(long)]
        web_manifest: PathBuf,
        /// The node image, `p2pc-node-<version>.tar.gz` (its `.sha256` beside it is checked when present).
        #[arg(long)]
        image: PathBuf,
        /// The release commit's time (`git log -1 --format=%ct <tag>`).
        #[arg(long)]
        source_date_epoch: i64,
        /// The commit the release is built from (`git rev-parse HEAD` in a checkout of the tag); `sign` checks it.
        #[arg(long)]
        commit: String,
        /// The CI run that builds the release (`GITHUB_RUN_ID`).
        #[arg(long)]
        ci_run_id: Option<u64>,
        /// The installer will be Authenticode-signed (§14.4): required for a stable release.
        #[arg(long)]
        authenticode: bool,
        /// Where to write the plan; it must not exist.
        #[arg(long)]
        out: PathBuf,
    },
    /// Print the environment the app is built with, `KEY=VALUE` per line.
    AppEnv {
        #[arg(long)]
        plan: PathBuf,
    },
    /// Collect the builds into a release directory, checked against the plan.
    Stage {
        #[arg(long)]
        plan: PathBuf,
        /// The environment the app was built with, as `app-env` printed it.
        #[arg(long)]
        app_env: PathBuf,
        /// The Windows installer (`P2PC_<version>_x64-setup.exe`).
        #[arg(long)]
        installer: PathBuf,
        /// The node image the plan pins, with its `.sha256` beside it.
        #[arg(long)]
        image: PathBuf,
        /// `scripts/release.sh`'s output directory, with its SHA256SUMS.
        #[arg(long)]
        linux_dist: PathBuf,
        /// The web build (`apps/web/dist`), unsigned.
        #[arg(long)]
        web_dist: PathBuf,
        /// The template bundle, compiled with `templates-bundle compile --release`.
        #[arg(long)]
        templates: PathBuf,
        /// The release directory to create; it must not exist.
        #[arg(long)]
        out: PathBuf,
    },
    /// Sign a staged release with the release key, then verify it; only if its tag is the commit it was built from.
    Sign {
        #[arg(long)]
        release: PathBuf,
        /// The minisign secret key file.
        #[arg(long)]
        secret_key: PathBuf,
        /// The environment variable that holds the key's password, for an encrypted key.
        #[arg(long)]
        password_env: Option<String>,
        /// The release manager's checkout of the repository, where the release's tag must be the plan's commit.
        #[arg(long, default_value = ".")]
        repo_root: PathBuf,
    },
    /// Verify a signed release as the app and the hub will.
    Verify {
        #[arg(long)]
        release: PathBuf,
        #[arg(long)]
        public_key: PathBuf,
    },
    /// Copy a signed release's web build to a directory a static host serves (or a dry run's world).
    DeployWeb {
        #[arg(long)]
        release: PathBuf,
        #[arg(long)]
        public_key: PathBuf,
        /// The directory to create; it must not exist.
        #[arg(long)]
        to: PathBuf,
    },
    /// Check that the web origin serves this release's web build, or a newer signed one.
    CheckWeb {
        #[arg(long)]
        release: PathBuf,
        #[arg(long)]
        public_key: PathBuf,
        #[command(flatten)]
        world: WorldArg,
    },
    /// Publish a signed release: the release page, then the channel; only once the web build is deployed.
    Publish {
        #[arg(long)]
        release: PathBuf,
        #[arg(long)]
        public_key: PathBuf,
        /// The GitHub repository (`owner/name`), published to through the `gh` CLI.
        #[arg(long, conflicts_with = "world", required_unless_present = "world")]
        github: Option<String>,
        #[command(flatten)]
        world: WorldArg,
    },
    /// Check a published release as the app reads it.
    CheckPublished {
        #[arg(long)]
        release: PathBuf,
        #[arg(long)]
        public_key: PathBuf,
        #[command(flatten)]
        world: WorldArg,
    },
    /// Make a throwaway release key for a dry run: `<out>/release.key` (encrypted) and `<out>/release.pub`.
    ThrowawayKey {
        /// The directory to write the key into.
        #[arg(long)]
        out: PathBuf,
        /// The environment variable that holds the password to encrypt the key with.
        #[arg(long)]
        password_env: String,
    },
    /// Write stand-ins for the builds a dry run's host cannot make (installer, image, Linux release, web build).
    StandIns {
        #[arg(long)]
        version: Version,
        #[arg(long)]
        image_version: Version,
        #[arg(long)]
        web_version: Version,
        #[arg(long)]
        web_min_hub: Version,
        /// The repository's `templates/` directory, compiled in release mode.
        #[arg(long)]
        templates: PathBuf,
        /// The directory to create; it must not exist.
        #[arg(long)]
        out: PathBuf,
    },
}

/// The largest key file read: minisign's are a few hundred bytes.
const MAX_KEY_FILE: usize = 4096;
/// The largest plan or environment file read.
const MAX_SMALL_FILE: usize = 1 << 20;

fn read_text(path: &Path, limit: usize) -> Result<String> {
    let bytes = read_bounded(path, limit)?;
    String::from_utf8(bytes).with_context(|| format!("{} is not UTF-8", path.display()))
}

fn public_key(path: &Path) -> Result<PublicKey> {
    read_public_key(&read_text(path, MAX_KEY_FILE)?).with_context(|| format!("in {}", path.display()))
}

fn password(var: &str) -> Result<String> {
    std::env::var(var).with_context(|| format!("${var} is not set"))
}

fn secret_key(path: &Path, password_env: Option<&str>) -> Result<SecretKey> {
    let password = password_env.map(password).transpose()?;
    read_secret_key(&read_text(path, MAX_KEY_FILE)?, password).with_context(|| format!("in {}", path.display()))
}

fn read_plan(path: &Path) -> Result<Plan> {
    Plan::from_json(&read_bounded(path, MAX_SMALL_FILE)?).with_context(|| format!("in {}", path.display()))
}

/// Writes a new file; an existing one is never replaced.
fn create_new(path: &Path, bytes: &[u8], secret: bool) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = secret;
    let mut file = options
        .open(path)
        .with_context(|| format!("cannot create {} (it must not exist)", path.display()))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .with_context(|| format!("cannot write {}", path.display()))
}

/// `, CI run <id>`, or nothing for a release CI did not build.
fn ci_run(id: Option<u64>) -> String {
    id.map(|id| format!(", CI run {id}")).unwrap_or_default()
}

/// The world a step reads: the dry run's directory, or HTTPS.
fn world(arg: &WorldArg, release: &Release) -> Result<Box<dyn RangeFetch>> {
    Ok(match &arg.world {
        Some(dir) => Box::new(LocalWorld::new(dir, &release.plan)),
        None => Box::new(HttpFetcher::new().context("cannot set up HTTPS")?),
    })
}

/// Copies the regular files of `from` into `to`, which must not exist.
fn copy_tree(from: &Path, to: &Path) -> Result<usize> {
    let files = walk_files(from)?;
    fs::create_dir_all(
        to.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new(".")),
    )
    .with_context(|| format!("cannot create the parent of {}", to.display()))?;
    fs::create_dir(to).with_context(|| format!("cannot create {} (it must not exist)", to.display()))?;
    for rel in &files {
        let dest = to.join(rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).with_context(|| format!("cannot create {}", parent.display()))?;
        }
        fs::copy(from.join(rel), &dest).with_context(|| format!("cannot copy {rel}"))?;
    }
    Ok(files.len())
}

fn run(command: Command) -> Result<()> {
    match command {
        Command::Preflight {
            tag,
            repo_root,
            download_base,
            world: world_arg,
        } => {
            let fetch: Box<dyn RangeFetch> = match &world_arg.world {
                Some(dir) => Box::new(LocalWorld::releases(dir, &download_base)),
                None => Box::new(HttpFetcher::new().context("cannot set up HTTPS")?),
            };
            let gate = preflight(fetch.as_ref(), &tag, &download_base, &repo_root)?;
            eprintln!(
                "release-pipeline: ok: v{} is above the {} channel's release ({}), and node image {} above every \
                 channel's",
                gate.version,
                gate.channel,
                gate.current
                    .map_or_else(|| "none yet".to_owned(), |current| format!("v{current}")),
                gate.image_version
            );
        }
        Command::Plan {
            tag,
            repo_root,
            download_base,
            public_key: key_file,
            web_origin,
            web_manifest,
            image,
            source_date_epoch,
            commit,
            ci_run_id,
            authenticode,
            out,
        } => {
            let key = public_key(&key_file)?;
            let manifest = read_bounded(&web_manifest, MAX_MANIFEST_BYTES)?;
            let image_file = image
                .file_name()
                .and_then(|n| n.to_str())
                .with_context(|| format!("{} has no file name", image.display()))?;
            let image_sha256 = sha256_file(&image)?;
            let mut sums = image.clone().into_os_string();
            sums.push(".sha256");
            let sums = PathBuf::from(sums);
            if sums.exists() {
                let text = read_text(&sums, MAX_KEY_FILE)?;
                if text != format!("{image_sha256}  {image_file}\n") {
                    bail!("{} does not say {image_sha256}  {image_file}", sums.display());
                }
            }
            let plan = make_plan(
                &PlanInputs {
                    tag: &tag,
                    download_base: &download_base,
                    public_key: &key,
                    web_origin: &web_origin,
                    web_manifest: &manifest,
                    image_file,
                    image_sha256: &image_sha256,
                    source_date_epoch,
                    authenticode,
                    commit: &commit,
                    ci_run_id,
                },
                &repo_root,
            )?;
            create_new(&out, &plan.to_json()?, false)?;
            eprintln!(
                "release-pipeline: planned {} ({} channel) from commit {}{}: web {} at {}, node image {} ({}), into {}",
                plan.tag,
                plan.channel,
                plan.commit,
                ci_run(plan.ci_run_id),
                plan.web.version,
                plan.web.origin,
                plan.image.version,
                plan.image.sha256,
                out.display()
            );
        }
        Command::AppEnv { plan } => {
            print!("{}", render_env(&read_plan(&plan)?.app_env()?));
        }
        Command::Stage {
            plan,
            app_env,
            installer,
            image,
            linux_dist,
            web_dist,
            templates,
            out,
        } => {
            let plan = read_plan(&plan)?;
            let app_env = read_text(&app_env, MAX_SMALL_FILE)?;
            let release = stage(
                &StageInputs {
                    plan: &plan,
                    app_env: &app_env,
                    installer: &installer,
                    image: &image,
                    linux_dist: &linux_dist,
                    web_dist: &web_dist,
                    templates: &templates,
                },
                &out,
            )?;
            eprintln!(
                "release-pipeline: staged {} ({} files, bundle {}) into {}",
                release.plan.tag,
                release.files.len(),
                release.templates.bundle_version,
                out.display()
            );
        }
        Command::Sign {
            release,
            secret_key: key_file,
            password_env,
            repo_root,
        } => {
            let plan = Release::load(&release)?.plan;
            check_source(&plan, &repo_root)?;
            let key = secret_key(&key_file, password_env.as_deref())?;
            let verified = sign_release(&release, &key)?;
            eprintln!(
                "release-pipeline: signed and verified {} of commit {}{} (web {}, bundle {}, node image {})",
                verified.version,
                plan.commit,
                ci_run(plan.ci_run_id),
                verified.web_version,
                verified.bundle_version,
                verified.image_sha256
            );
        }
        Command::Verify {
            release,
            public_key: key_file,
        } => {
            let verified = verify_release(&release, Some(&public_key(&key_file)?))?;
            eprintln!(
                "release-pipeline: ok: {} verifies as the app and the hub will verify it (web {}, bundle {}, node \
                 image {})",
                verified.version, verified.web_version, verified.bundle_version, verified.image_sha256
            );
        }
        Command::DeployWeb {
            release,
            public_key: key_file,
            to,
        } => {
            let key = public_key(&key_file)?;
            verify_release(&release, Some(&key))?;
            let files = copy_tree(&release.join(WEB), &to)?;
            let manifest = verify_build(&to, &key)?;
            eprintln!(
                "release-pipeline: deployed web_version {} ({} listed files, {files} files with the manifest, its \
                 signature and the host configs) into {}",
                manifest.web_version,
                manifest.files.len(),
                to.display()
            );
        }
        Command::CheckWeb {
            release,
            public_key: key_file,
            world: world_arg,
        } => {
            let key = public_key(&key_file)?;
            verify_release(&release, Some(&key))?;
            let loaded = Release::load(&release)?;
            let fetch = world(&world_arg, &loaded)?;
            let deployed = check_deployed_web(fetch.as_ref(), &loaded, &key)?;
            eprintln!(
                "release-pipeline: ok: {} serves web_version {}{} ({} listed files, signed and matching)",
                loaded.plan.web.origin,
                deployed.web_version,
                if deployed.newer {
                    ", newer than this release's"
                } else {
                    ""
                },
                deployed.files
            );
        }
        Command::Publish {
            release,
            public_key: key_file,
            github,
            world: world_arg,
        } => {
            let key = public_key(&key_file)?;
            let loaded = Release::load(&release)?;
            let fetch = world(&world_arg, &loaded)?;
            let releases: Box<dyn Releases> = match (&github, &world_arg.world) {
                (Some(repo), None) => Box::new(GhReleases::new(repo, &loaded.plan)?),
                (None, Some(dir)) => Box::new(DirReleases::new(dir)),
                _ => bail!("give --github <owner/name> or --world <dir>"),
            };
            let published = publish(&release, &key, fetch.as_ref(), releases.as_ref())?;
            eprintln!(
                "release-pipeline: {} {} on the {} channel (web {}, bundle {})",
                published.tag,
                if published.already {
                    "was already published"
                } else {
                    "published"
                },
                published.channel,
                published.web_version,
                published.bundle_version
            );
        }
        Command::CheckPublished {
            release,
            public_key: key_file,
            world: world_arg,
        } => {
            let key = public_key(&key_file)?;
            let loaded = Release::load(&release)?;
            let fetch = world(&world_arg, &loaded)?;
            let published = check_published(&release, &key, fetch.as_ref())?;
            eprintln!(
                "release-pipeline: ok: the {} channel serves {} as the app will read it (web {}, bundle {})",
                published.channel, published.tag, published.web_version, published.bundle_version
            );
        }
        Command::ThrowawayKey { out, password_env } => {
            let pair =
                KeyPair::generate_encrypted_keypair(Some(password(&password_env)?)).context("cannot make a key")?;
            fs::create_dir_all(&out).with_context(|| format!("cannot create {}", out.display()))?;
            let secret = pair
                .sk
                .to_box(None)
                .context("cannot encode the secret key")?
                .to_string();
            let public = pair.pk.to_box().context("cannot encode the public key")?.to_string();
            create_new(&out.join("release.key"), secret.as_bytes(), true)?;
            create_new(&out.join("release.pub"), public.as_bytes(), false)?;
            eprintln!(
                "release-pipeline: wrote a throwaway release key into {} (public key {})",
                out.display(),
                pair.pk.to_base64()
            );
        }
        Command::StandIns {
            version,
            image_version,
            web_version,
            web_min_hub,
            templates,
            out,
        } => {
            let stand_ins = write_stand_ins(
                &out,
                &StandInVersions {
                    release: version,
                    image: image_version,
                    web: web_version,
                    web_min_hub,
                },
                &templates,
            )?;
            println!("installer={}", stand_ins.installer.display());
            println!("image={}", stand_ins.image.display());
            println!("linux_dist={}", stand_ins.linux_dist.display());
            println!("web_dist={}", stand_ins.web_dist.display());
            println!("templates={}", stand_ins.templates.display());
        }
    }
    Ok(())
}

fn main() -> Result<()> {
    run(Cli::parse().command)
}
