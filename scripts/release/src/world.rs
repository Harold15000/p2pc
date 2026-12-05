// SPDX-License-Identifier: Apache-2.0

//! What the app reads, by URL: the web app's origin (§9.6) and the release pages (§14.1, §14.2).
//!
//! For a real release the pipeline reads them as the desktop app does, with the app's own fetcher
//! ([`HttpFetcher`]: HTTPS only, redirects followed, a 30 s connect and a 60 s read timeout) and the app's caps on each
//! body. A dry run reads a local directory instead, [`LocalWorld`]: `<world>/releases/<tag>/<name>` stands for
//! `<download base>/<tag>/<name>`, and `<world>/web/<path>` for `<web origin>/<path>`. Nothing in a dry run touches
//! the network.

use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

pub use p2pc_wsl::image::{FetchResponse, HttpFetcher, RangeFetch};

use crate::plan::Plan;

/// The world's directory that stands for the release pages.
pub const RELEASES_DIR: &str = "releases";
/// The world's directory that stands for the web app's origin.
pub const WEB_DIR: &str = "web";

/// Why a GET gave no body.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FetchError {
    /// 404 or 410: there is no such file.
    #[error("{url}: not found")]
    NotFound { url: String },
    /// Any other status than 200.
    #[error("{url}: HTTP status {status}")]
    Status { url: String, status: u16 },
    /// The body is larger than the cap.
    #[error("{url}: larger than {max} bytes")]
    TooLarge { url: String, max: u64 },
    /// The request did not complete (DNS, TLS, a timeout, a broken connection).
    #[error("{url}: {reason}")]
    Network { url: String, reason: String },
}

/// The body of `url`, at most `max` bytes long, read as the desktop app reads it (`update/fetch.rs`).
pub fn get(fetch: &dyn RangeFetch, url: &str, max: u64) -> Result<Vec<u8>, FetchError> {
    let network = |reason: String| FetchError::Network {
        url: url.to_owned(),
        reason,
    };
    let resp = fetch.fetch(url, 0).map_err(network)?;
    match resp.status {
        200 => {}
        404 | 410 => return Err(FetchError::NotFound { url: url.to_owned() }),
        status => {
            return Err(FetchError::Status {
                url: url.to_owned(),
                status,
            });
        }
    }
    let too_large = || FetchError::TooLarge {
        url: url.to_owned(),
        max,
    };
    if resp.content_length.is_some_and(|n| n > max) {
        return Err(too_large());
    }
    let mut body = Vec::new();
    resp.body
        .take(max.saturating_add(1))
        .read_to_end(&mut body)
        .map_err(|e| network(e.to_string()))?;
    if body.len() as u64 > max {
        return Err(too_large());
    }
    Ok(body)
}

/// The body of `url`, or `None` when the server has no such file.
pub fn get_optional(fetch: &dyn RangeFetch, url: &str, max: u64) -> Result<Option<Vec<u8>>, FetchError> {
    match get(fetch, url, max) {
        Ok(body) => Ok(Some(body)),
        Err(FetchError::NotFound { .. }) => Ok(None),
        Err(e) => Err(e),
    }
}

/// A local directory that stands for the release pages and the web origin of a plan, for a dry run.
#[derive(Debug, Clone)]
pub struct LocalWorld {
    /// URL prefixes (without a trailing `/`) and the directories they stand for.
    roots: Vec<(String, PathBuf)>,
}

impl LocalWorld {
    /// The release pages alone of the world in `dir`, under `download_base` (the gate reads nothing else).
    #[must_use]
    pub fn releases(dir: &Path, download_base: &str) -> Self {
        Self {
            roots: vec![(download_base.trim_end_matches('/').to_owned(), dir.join(RELEASES_DIR))],
        }
    }

    /// The world in `dir` for the URLs of `plan`.
    #[must_use]
    pub fn new(dir: &Path, plan: &Plan) -> Self {
        Self {
            roots: vec![
                (plan.download_base.clone(), dir.join(RELEASES_DIR)),
                (plan.web.origin.clone(), dir.join(WEB_DIR)),
            ],
        }
    }

    /// The file `url` stands for, or `None` for a URL outside the world: one under a root, whose path is made of plain
    /// names (`A-Z a-z 0-9 . _ ~ -`, never `.` or `..`), with no query and no escapes.
    #[must_use]
    pub fn path_of(&self, url: &str) -> Option<PathBuf> {
        let (root, dir) = self.roots.iter().find(|(root, _)| {
            url.strip_prefix(root.as_str())
                .is_some_and(|rest| rest.starts_with('/'))
        })?;
        let rest = &url[root.len() + 1..];
        let mut path = dir.clone();
        for segment in rest.split('/') {
            let plain = !segment.is_empty()
                && segment != "."
                && segment != ".."
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-'));
            if !plain {
                return None;
            }
            path.push(segment);
        }
        Some(path)
    }
}

impl RangeFetch for LocalWorld {
    /// A plain file server: 200 and the whole file (it ignores `offset`, as a server may), or 404.
    fn fetch(&self, url: &str, _offset: u64) -> Result<FetchResponse, String> {
        let path = self
            .path_of(url)
            .ok_or_else(|| format!("{url} is not a URL of the dry run's world"))?;
        let not_found = || FetchResponse {
            status: 404,
            content_range: None,
            content_length: Some(0),
            body: Box::new(io::empty()),
        };
        let file = match fs::File::open(&path) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(not_found()),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        let meta = file.metadata().map_err(|e| format!("{}: {e}", path.display()))?;
        if !meta.is_file() {
            return Ok(not_found());
        }
        Ok(FetchResponse {
            status: 200,
            content_range: None,
            content_length: Some(meta.len()),
            body: Box::new(file),
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use crate::plan::tests::{BASE, ORIGIN};

    /// A world for a plan with the tests' download base and origin.
    pub(crate) fn world(dir: &Path) -> LocalWorld {
        LocalWorld {
            roots: vec![
                (BASE.to_owned(), dir.join(RELEASES_DIR)),
                (ORIGIN.to_owned(), dir.join(WEB_DIR)),
            ],
        }
    }

    #[test]
    fn urls_of_the_plan_are_files_of_the_world_and_nothing_else_is() {
        let dir = tempfile::tempdir().unwrap();
        let w = world(dir.path());
        assert_eq!(
            w.path_of(&format!("{BASE}/v0.2.0-beta.1/P2PC_0.2.0-beta.1_x64-setup.exe")),
            Some(
                dir.path()
                    .join("releases/v0.2.0-beta.1/P2PC_0.2.0-beta.1_x64-setup.exe")
            )
        );
        assert_eq!(
            w.path_of(&format!("{ORIGIN}/assets/app.js")),
            Some(dir.path().join("web/assets/app.js"))
        );
        for outside in [
            "https://elsewhere.example.invalid/web-manifest.json".to_owned(),
            format!("{ORIGIN}/../secret"),
            format!("{ORIGIN}/assets/../../secret"),
            format!("{ORIGIN}//etc/passwd"),
            format!("{ORIGIN}/a/./b"),
            format!("{ORIGIN}/index.html?x=1"),
            format!("{ORIGIN}/a%2fb"),
            format!("{ORIGIN}/"),
            ORIGIN.to_owned(),
            format!("{ORIGIN}.evil.example.invalid/x"),
        ] {
            assert_eq!(w.path_of(&outside), None, "{outside}");
        }
    }

    #[test]
    fn a_get_is_capped_and_says_what_is_missing() {
        let dir = tempfile::tempdir().unwrap();
        let w = world(dir.path());
        fs::create_dir_all(dir.path().join("web")).unwrap();
        fs::write(dir.path().join("web/index.html"), b"0123456789").unwrap();
        let url = format!("{ORIGIN}/index.html");
        assert_eq!(get(&w, &url, 10).unwrap(), b"0123456789");
        assert_eq!(
            get(&w, &url, 9),
            Err(FetchError::TooLarge {
                url: url.clone(),
                max: 9
            })
        );
        let missing = format!("{ORIGIN}/missing.js");
        assert_eq!(
            get(&w, &missing, 10),
            Err(FetchError::NotFound { url: missing.clone() })
        );
        assert_eq!(get_optional(&w, &missing, 10), Ok(None));
        // A directory is not a file.
        fs::create_dir_all(dir.path().join("web/assets")).unwrap();
        assert!(matches!(
            get(&w, &format!("{ORIGIN}/assets"), 10),
            Err(FetchError::NotFound { .. })
        ));
        // A URL outside the world is an error, not a missing file.
        let outside = "https://elsewhere.example.invalid/x";
        assert!(matches!(get(&w, outside, 10), Err(FetchError::Network { .. })));
        assert!(get_optional(&w, outside, 10).is_err());
    }

    #[test]
    fn the_image_downloads_from_the_world_as_the_app_downloads_it() {
        let dir = tempfile::tempdir().unwrap();
        let w = world(dir.path());
        let image = b"a node image".to_vec();
        fs::create_dir_all(dir.path().join("releases/v0.2.0-beta.1")).unwrap();
        fs::write(dir.path().join("releases/v0.2.0-beta.1/p2pc-node-0.3.0.tar.gz"), &image).unwrap();
        let sha = web_manifest::manifest::sha256_hex(&image);
        let pin = p2pc_wsl::image::ImagePin::new(format!("{BASE}/v0.2.0-beta.1/p2pc-node-0.3.0.tar.gz"), &sha).unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let dest = scratch.path().join("image.tar.gz");
        p2pc_wsl::image::download_image(&w, &pin, &dest, &mut |_| std::ops::ControlFlow::Continue(())).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), image);
    }
}
