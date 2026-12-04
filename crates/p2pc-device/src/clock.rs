// SPDX-License-Identifier: Apache-2.0

//! The wall clock, injectable in tests.

use std::fmt;

use n0_future::time::SystemTime;
use time::{OffsetDateTime, PrimitiveDateTime};

/// The wall clock. It only decides when to stop retrying against an expiry (a pairing ticket's, an invite's); every
/// time limit in this crate uses a monotonic clock.
pub trait Clock: Send + Sync + fmt::Debug + 'static {
    /// Now.
    fn now(&self) -> OffsetDateTime;
}

/// The system's clock. In a browser it reads the page's clock: the standard library's has none there.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> OffsetDateTime {
        let Ok(since_epoch) = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH) else {
            // A clock before 1970 reads as 1970.
            return OffsetDateTime::UNIX_EPOCH;
        };
        i64::try_from(since_epoch.as_secs())
            .ok()
            .and_then(|secs| OffsetDateTime::from_unix_timestamp(secs).ok())
            // A clock beyond the last instant `time` can hold reads as that instant.
            .unwrap_or(PrimitiveDateTime::MAX.assume_utc())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_system_clock_agrees_with_the_standard_library() {
        let before = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let now = SystemClock.now().unix_timestamp();
        let after = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());

        assert!(
            i64::try_from(before).is_ok_and(|before| before <= now),
            "{before} <= {now}"
        );
        assert!(i64::try_from(after).is_ok_and(|after| now <= after), "{now} <= {after}");
    }
}
