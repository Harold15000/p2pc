// SPDX-License-Identifier: Apache-2.0

//! The delay between retries.

use std::time::Duration;

/// The delay before the next attempt after `failures` consecutive failures: `base`, doubled for each failure after the
/// first, and at most `max`.
pub(crate) fn retry_delay(base: Duration, max: Duration, failures: u32) -> Duration {
    let doublings = failures.saturating_sub(1);
    let factor = 1u32.checked_shl(doublings).unwrap_or(u32::MAX);
    base.checked_mul(factor).map_or(max, |delay| delay.min(max))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::retry_delay;

    const BASE: Duration = Duration::from_millis(250);
    const MAX: Duration = Duration::from_secs(5);

    #[test]
    fn the_delay_doubles_from_the_base_up_to_the_cap() {
        let delays: Vec<u128> = (1..=7)
            .map(|failures| retry_delay(BASE, MAX, failures).as_millis())
            .collect();
        assert_eq!(delays, [250, 500, 1000, 2000, 4000, 5000, 5000]);
    }

    #[test]
    fn before_any_failure_the_delay_is_the_base() {
        assert_eq!(retry_delay(BASE, MAX, 0), BASE);
    }

    #[test]
    fn a_count_or_a_base_that_would_overflow_gives_the_cap() {
        assert_eq!(retry_delay(BASE, MAX, 40), MAX);
        assert_eq!(retry_delay(BASE, MAX, u32::MAX), MAX);
        assert_eq!(retry_delay(Duration::MAX, MAX, 2), MAX);
    }

    #[test]
    fn a_base_over_the_cap_gives_the_cap() {
        assert_eq!(retry_delay(Duration::from_secs(9), MAX, 1), MAX);
    }
}
