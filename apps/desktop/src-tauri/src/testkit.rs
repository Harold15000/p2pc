// SPDX-License-Identifier: Apache-2.0

//! Fakes shared by this crate's tests: a clock that moves only when a test moves it.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use p2pc_wsl::runner::Pause;

/// A [`Pause`] that never waits: a `sleep` moves its clock forward and is recorded. Clones share one clock, so a fake
/// of something that takes time can move the clock of the code under test.
#[derive(Debug, Default, Clone)]
pub(crate) struct FakePause {
    clock: Arc<Clock>,
}

#[derive(Debug, Default)]
struct Clock {
    now: Mutex<Duration>,
    sleeps: Mutex<Vec<Duration>>,
}

impl FakePause {
    /// Moves the clock forward without a recorded sleep (time that passed elsewhere).
    pub(crate) fn advance(&self, by: Duration) {
        *self.clock.now.lock().expect("lock") += by;
    }

    /// Every `sleep`, in order.
    pub(crate) fn sleeps(&self) -> Vec<Duration> {
        self.clock.sleeps.lock().expect("lock").clone()
    }
}

impl Pause for FakePause {
    fn sleep(&self, duration: Duration) {
        self.clock.sleeps.lock().expect("lock").push(duration);
        self.advance(duration);
    }

    fn now(&self) -> Duration {
        *self.clock.now.lock().expect("lock")
    }
}
