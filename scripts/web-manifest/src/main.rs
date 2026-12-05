// SPDX-License-Identifier: Apache-2.0

//! `web-manifest`: writes, signs and verifies a web build's `web-manifest.json` (H2 spec §9.6).
//!
//! ```text
//! web-manifest write  --dist apps/web/dist --package apps/web/package.json
//! web-manifest sign   --dist apps/web/dist --secret-key <file> [--password-env <VAR>]
//! web-manifest verify --dist apps/web/dist --public-key <file>
//! ```
//!
//! `write` lists the build (scripts/build-web.sh runs it after the Vite build). `sign` signs the manifest with the
//! release key, read from a file the release manager provides, and only when the build directory is what the manifest
//! lists; an encrypted key's password comes from the environment variable named by `--password-env`, never from the
//! command line. `verify` checks a build as the desktop app checks a deployed one, and the trusted comment too.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use web_manifest::manifest::{SIGNATURE_PATH, Versions, read_bounded, sha256_hex, write_build_manifest};
use web_manifest::sign::{read_public_key, read_secret_key, sign_build, verify_build};

#[derive(Parser)]
#[command(
    name = "web-manifest",
    version,
    about = "Write, sign and verify the P2PC web app's web-manifest.json"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// List the build into `<dist>/web-manifest.json`, with the versions of the web app's package.json.
    Write {
        /// The build directory (apps/web/dist).
        #[arg(long)]
        dist: PathBuf,
        /// The web app's package.json (apps/web/package.json).
        #[arg(long)]
        package: PathBuf,
    },
    /// Sign the build's manifest with the release key, into `<dist>/web-manifest.json.minisig`.
    Sign {
        /// The build directory, with the manifest `write` wrote.
        #[arg(long)]
        dist: PathBuf,
        /// The minisign secret key file.
        #[arg(long)]
        secret_key: PathBuf,
        /// The environment variable that holds the key's password, for an encrypted key.
        #[arg(long)]
        password_env: Option<String>,
    },
    /// Verify the build: the manifest's signature, its trusted comment, and every file.
    Verify {
        /// The build directory, with the manifest and its signature.
        #[arg(long)]
        dist: PathBuf,
        /// The minisign public key: a `.pub` file, or the one-line base64 key.
        #[arg(long)]
        public_key: PathBuf,
    },
}

/// The largest key file read: minisign's are a few hundred bytes.
const MAX_KEY_FILE: usize = 4096;
/// The largest package.json read.
const MAX_PACKAGE_JSON: usize = 1 << 20;

fn read_text(path: &Path, limit: usize) -> Result<String> {
    let bytes = read_bounded(path, limit)?;
    String::from_utf8(bytes).with_context(|| format!("{} is not UTF-8", path.display()))
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Write { dist, package } => {
            let versions = Versions::from_package_json(&read_bounded(&package, MAX_PACKAGE_JSON)?)
                .with_context(|| format!("in {}", package.display()))?;
            let manifest = write_build_manifest(&dist, versions)?;
            eprintln!(
                "web-manifest: wrote {} files into {}/web-manifest.json (web_version {}, min_hub_version {}, sha256 {})",
                manifest.files.len(),
                dist.display(),
                manifest.web_version,
                manifest.min_hub_version,
                sha256_hex(&manifest.to_json()?)
            );
        }
        Command::Sign {
            dist,
            secret_key,
            password_env,
        } => {
            let password = match password_env {
                Some(var) => Some(std::env::var(&var).with_context(|| format!("${var} is not set"))?),
                None => None,
            };
            let key = read_secret_key(&read_text(&secret_key, MAX_KEY_FILE)?, password)?;
            let signature = sign_build(&dist, &key)?;
            let out = dist.join(SIGNATURE_PATH);
            fs::write(&out, signature).with_context(|| format!("cannot write {}", out.display()))?;
            eprintln!("web-manifest: wrote {}", out.display());
        }
        Command::Verify { dist, public_key } => {
            let key = read_public_key(&read_text(&public_key, MAX_KEY_FILE)?)?;
            let manifest = verify_build(&dist, &key)?;
            eprintln!(
                "web-manifest: ok: web_version {}, min_hub_version {}, {} files signed and matching",
                manifest.web_version,
                manifest.min_hub_version,
                manifest.files.len()
            );
        }
    }
    Ok(())
}
