// SPDX-License-Identifier: Apache-2.0

//! The release workflow's gate, before anything is built: the release moves its channel forward, and its node image
//! is a new one.
//!
//! The app keeps a distro whose version is the one it pins (`update/distro.rs`, H2 §14.2), so a node image version
//! names one build: every release builds its image with its own agent and hub, at the version the repository tracks
//! ([`IMAGE_VERSION_FILE`]), which must be above the image of every channel's release. The channels' records are the
//! `release.json` files `publish` puts on their pointer releases; `publish` checks its channel again at the end, and
//! this check fails before the builds, the signing and the web deploy.

use std::path::Path;

use semver::Version;

use crate::plan::{PlanError, download_base};
use crate::publish::MAX_RECORD_BYTES;
use crate::staging::{RELEASE_JSON, Release};
use crate::version::{Channel, IMAGE_VERSION_FILE, VersionError, check_repository, from_tag, tracked_image_version};
use crate::world::{FetchError, RangeFetch, get_optional};

/// What the gate found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gate {
    pub version: Version,
    pub channel: Channel,
    /// The node image version the repository tracks.
    pub image_version: Version,
    /// The version of the channel's release, when it has one.
    pub current: Option<Version>,
}

/// Why the gate stops a release.
#[derive(Debug, thiserror::Error)]
pub enum PreflightError {
    #[error(transparent)]
    Version(#[from] VersionError),
    #[error(transparent)]
    Plan(#[from] PlanError),
    #[error(transparent)]
    Fetch(#[from] FetchError),
    #[error("the {channel} channel's {RELEASE_JSON} is not a release record: {reason}")]
    Record { channel: Channel, reason: String },
    #[error("v{release} is not above v{current}, the {channel} channel's release: a release needs a higher version")]
    NotNewer {
        channel: Channel,
        current: Version,
        release: Version,
    },
    #[error(
        "the node image version {tracked} ({IMAGE_VERSION_FILE}) is not above {current}, the image of the {channel} \
         channel's release: the app keeps a distro whose version is the one it pins (H2 §14.2), and every release \
         builds its image with its own agent and hub. Raise {IMAGE_VERSION_FILE} above {current}"
    )]
    ImageNotNewer {
        channel: Channel,
        current: Version,
        tracked: Version,
    },
}

/// Checks the release of `tag`, as the repository at `root` makes it, against the channels' records under
/// `download_base`.
pub fn preflight(
    fetch: &dyn RangeFetch,
    tag: &str,
    download_base_text: &str,
    root: &Path,
) -> Result<Gate, PreflightError> {
    let version = from_tag(tag)?;
    check_repository(root, &version)?;
    let image_version = tracked_image_version(root)?;
    let base = download_base(download_base_text)?;
    let channel = Channel::of(&version);

    let mut current = None;
    for each in [Channel::Beta, Channel::Stable] {
        let url = format!("{base}/{}/{RELEASE_JSON}", each.pointer_tag());
        let Some(bytes) = get_optional(fetch, &url, MAX_RECORD_BYTES)? else {
            continue;
        };
        let record: Release = serde_json::from_slice(&bytes).map_err(|e| PreflightError::Record {
            channel: each,
            reason: e.to_string(),
        })?;
        if each == channel {
            if record.plan.version >= version {
                return Err(PreflightError::NotNewer {
                    channel,
                    current: record.plan.version,
                    release: version,
                });
            }
            current = Some(record.plan.version.clone());
        }
        if record.plan.image.version >= image_version {
            return Err(PreflightError::ImageNotNewer {
                channel: each,
                current: record.plan.image.version,
                tracked: image_version,
            });
        }
    }
    Ok(Gate {
        version,
        channel,
        image_version,
        current,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use std::fs;

    use super::*;
    use crate::plan::tests::{BASE, repo, set_image_version, v};
    use crate::staging::tests::Fixture;
    use crate::world::LocalWorld;

    /// A world whose channels' records are written by hand.
    struct World {
        dir: tempfile::TempDir,
        release: Release,
        _fixture: Fixture,
    }

    impl World {
        fn new() -> Self {
            let fixture = Fixture::new();
            let (_, release) = fixture.staged("staged");
            Self {
                dir: tempfile::tempdir().unwrap(),
                release,
                _fixture: fixture,
            }
        }

        /// Puts the record of a release `version`, with node image `image`, on `channel`.
        fn channel_has(&self, channel: Channel, version: &str, image: &str) {
            let mut record = self.release.clone();
            record.plan.version = v(version);
            record.plan.image.version = v(image);
            self.channel_holds(channel, &serde_json::to_vec_pretty(&record).unwrap());
        }

        fn channel_holds(&self, channel: Channel, bytes: &[u8]) {
            let dir = self.dir.path().join("releases").join(channel.pointer_tag());
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join(RELEASE_JSON), bytes).unwrap();
        }

        fn gate(&self, tag: &str, root: &tempfile::TempDir) -> Result<Gate, PreflightError> {
            preflight(&LocalWorld::releases(self.dir.path(), BASE), tag, BASE, root.path())
        }
    }

    #[test]
    fn a_channels_first_release_goes_ahead() {
        let world = World::new();
        let root = repo("0.2.0-beta.1");
        assert_eq!(
            world.gate("v0.2.0-beta.1", &root).unwrap(),
            Gate {
                version: v("0.2.0-beta.1"),
                channel: Channel::Beta,
                image_version: v("0.3.0"),
                current: None,
            }
        );
    }

    #[test]
    fn the_next_release_needs_a_higher_node_image_version() {
        let world = World::new();
        world.channel_has(Channel::Beta, "0.2.0-beta.1", "0.3.0");
        // The next release, whose repository still tracks the image version of the channel's release.
        let root = repo("0.2.0-beta.2");
        let err = world.gate("v0.2.0-beta.2", &root).unwrap_err();
        assert!(
            matches!(&err, PreflightError::ImageNotNewer { channel: Channel::Beta, current, tracked }
                if *current == v("0.3.0") && *tracked == v("0.3.0")),
            "{err}"
        );
        assert!(
            err.to_string().contains("Raise deploy/wsl/image-version above 0.3.0"),
            "{err}"
        );

        set_image_version(root.path(), "0.2.9");
        assert!(matches!(
            world.gate("v0.2.0-beta.2", &root),
            Err(PreflightError::ImageNotNewer { .. })
        ));

        set_image_version(root.path(), "0.3.1");
        let gate = world.gate("v0.2.0-beta.2", &root).unwrap();
        assert_eq!(gate.current, Some(v("0.2.0-beta.1")));
        assert_eq!(gate.image_version, v("0.3.1"));
    }

    #[test]
    fn the_release_must_be_above_its_channels() {
        let world = World::new();
        world.channel_has(Channel::Beta, "0.2.0-beta.2", "0.3.0");
        for tag in ["v0.2.0-beta.2", "v0.2.0-beta.1"] {
            let root = repo(tag.trim_start_matches('v'));
            set_image_version(root.path(), "0.3.1");
            let err = world.gate(tag, &root).unwrap_err();
            assert!(
                matches!(&err, PreflightError::NotNewer { channel: Channel::Beta, current, .. }
                    if *current == v("0.2.0-beta.2")),
                "{tag}: {err}"
            );
        }
    }

    #[test]
    fn an_image_version_names_one_build_on_every_channel() {
        // The stable channel's image is 0.3.4: a beta that tracks 0.3.4 would ship another build under its version.
        let world = World::new();
        world.channel_has(Channel::Stable, "0.2.0", "0.3.4");
        world.channel_has(Channel::Beta, "0.3.0-beta.1", "0.3.3");
        let root = repo("0.3.0-beta.2");
        set_image_version(root.path(), "0.3.4");
        let err = world.gate("v0.3.0-beta.2", &root).unwrap_err();
        assert!(
            matches!(&err, PreflightError::ImageNotNewer { channel: Channel::Stable, current, .. }
                if *current == v("0.3.4")),
            "{err}"
        );

        set_image_version(root.path(), "0.3.5");
        let gate = world.gate("v0.3.0-beta.2", &root).unwrap();
        assert_eq!(gate.current, Some(v("0.3.0-beta.1")));
    }

    #[test]
    fn the_repository_must_carry_the_tags_version_and_a_record_must_be_one() {
        let world = World::new();
        let root = repo("0.2.0-beta.1");
        assert!(matches!(
            world.gate("v0.2.0-beta.2", &root),
            Err(PreflightError::Version(VersionError::Mismatch { .. }))
        ));

        world.channel_holds(Channel::Beta, b"{}");
        assert!(matches!(
            world.gate("v0.2.0-beta.1", &root),
            Err(PreflightError::Record {
                channel: Channel::Beta,
                ..
            })
        ));
    }
}
