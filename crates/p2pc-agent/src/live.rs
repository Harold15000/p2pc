// SPDX-License-Identifier: Apache-2.0

//! Live capacity (H2 §8.10): what the node offers for **new** jobs, from what its memory and its power are doing right
//! now. This module is the rule itself, with no I/O and no clock of its own: [`Live::observe`] takes a [`Sample`] and
//! the time it was taken at (a [`Duration`] since any fixed origin, monotonic), so the tests drive it with made-up
//! samples and times. [`monitor`] reads the real samples and keeps one [`Live`] for the life of the agent.
//!
//! **It never touches what runs.** Nothing here knows a lease: the only thing that comes out is an [`Offered`], three
//! fields of the inventory the agent sends, and the answer to "may this new lease start". No lease is cancelled,
//! throttled or limited because of anything in this module (SI-H2-24).
//!
//! - **The memory offer** (`available` mode): `min(cap, free − reserve)`, never below 0, where `free` is
//!   `MemAvailable` plus what the node's running leases use now and `reserve` is `max(2 GiB, 10 % of MemTotal)`
//!   ([`free_for_jobs_mb`]). The free part is rounded down to a multiple of 256 MiB; the cap is offered as it is, so a
//!   job that asks for exactly the cap can still be placed. On WSL2, a fresh host report bounds it the same way with
//!   Windows' figures: it can only lower the offer.
//! - **Hysteresis**: the value is the lowest sample of the last 30 s, so a fall counts at once and a rise only once it
//!   has held for 30 s.
//! - **Fail closed**: a sample whose `/proc/meminfo` could not be read repeats the last one for at most 15 s; after
//!   that it counts as 0, never as the cap.
//! - **Pressure**: PSI `some avg10` above `memory_psi_high` makes the offer 0 until it stayed below `memory_psi_low`
//!   for 30 s in a row. A kernel without PSI has no such rule; a PSI file that stops being readable is treated like
//!   `/proc/meminfo` (15 s, then 0).
//! - **Battery** (both memory modes): on battery, the node pauses itself for new jobs at once, and shares again after
//!   60 s with power in a row.
//! - **When it is sent**: never more than one `InventoryUpdate` every 5 s; a change of more than
//!   `max(512 MiB, 5 % of MemTotal)`, of the pressure state or of the battery pause goes out as soon as that allows; a
//!   smaller one at most once every 60 s ([`Live::wants_update`], [`Live::may_update`]).

pub mod monitor;

use std::collections::VecDeque;
use std::time::Duration;

use p2pc_proto::api::{Inventory, MemoryLimitedBy};

use crate::config::{MemoryMode, OnBattery, Share};
use crate::parse::MemInfo;

/// How often the agent samples the machine.
pub const SAMPLE_INTERVAL: Duration = Duration::from_secs(5);
/// The least time between two `InventoryUpdate`s, whatever their cause.
pub const MIN_UPDATE_INTERVAL: Duration = Duration::from_secs(5);
/// A change smaller than [`big_change_mb`] is sent at most this often.
pub const SMALL_CHANGE_INTERVAL: Duration = Duration::from_secs(60);
/// A rise of the offer counts once it has held this long: the offer is the lowest sample of this window.
pub const RISE_HOLD: Duration = Duration::from_secs(30);
/// PSI must stay below `memory_psi_low` this long, in a row, for the offer to come back.
pub const PRESSURE_CALM: Duration = Duration::from_secs(30);
/// The node shares again after this long with external power, in a row.
pub const POWER_HOLD: Duration = Duration::from_secs(60);
/// A read that failed repeats the last good one for at most this long; then the offer is 0.
pub const KEEP_LAST: Duration = Duration::from_secs(15);
/// The free part of the offer is rounded down to a multiple of this, in MiB.
pub const STEP_MB: u64 = 256;
/// The least memory left to the owner, in MiB.
pub const MIN_RESERVE_MB: u64 = 2048;
/// The least change that is sent at once, in MiB.
pub const BIG_CHANGE_MB: u64 = 512;

/// The owner's margin: `max(2 GiB, 10 % of total)`, in MiB (the 10 % rounded up).
#[must_use]
pub fn reserve_mb(total_mb: u64) -> u64 {
    MIN_RESERVE_MB.max(total_mb.div_ceil(10))
}

/// A change of the offer above this goes out at once: `max(512 MiB, 5 % of MemTotal)`.
#[must_use]
pub fn big_change_mb(total_mb: u64) -> u64 {
    BIG_CHANGE_MB.max(total_mb / 20)
}

/// `free − reserve`, never below 0, in MiB: `available_mb` plus what the running leases use now (their reservations
/// are counted by the hub already, so only the part they have not touched yet is taken off what is free), minus the
/// owner's margin.
#[must_use]
pub fn free_for_jobs_mb(memory: MemInfo, leases_mb: u64) -> u64 {
    memory
        .available_mb
        .saturating_add(leases_mb)
        .saturating_sub(reserve_mb(memory.total_mb))
}

/// What the owner's share says about live capacity.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Settings {
    /// `share.memory_mode`.
    pub mode: MemoryMode,
    /// `share.on_battery`.
    pub on_battery: OnBattery,
    /// `share.memory_psi_high`.
    pub psi_high: f64,
    /// `share.memory_psi_low`.
    pub psi_low: f64,
}

impl Settings {
    /// The settings of `share`, with its defaults.
    #[must_use]
    pub fn of(share: &Share) -> Self {
        let (psi_high, psi_low) = share.memory_psi();
        Self {
            mode: share.memory_mode,
            on_battery: share.on_battery,
            psi_high,
            psi_low,
        }
    }
}

/// What one read of `/proc/pressure/memory` gave.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Psi {
    /// The file does not exist: a kernel without PSI. The pressure rule is off.
    Absent,
    /// The file exists and could not be read or understood.
    Unreadable,
    /// `some avg10`.
    Value(f64),
}

/// One look at the machine.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Sample {
    /// `/proc/meminfo`; `None` when it could not be read.
    pub meminfo: Option<MemInfo>,
    /// What the node's running leases use now, in MiB: the sum of each lease cgroup's `memory.current`, each capped at
    /// the lease's reservation (0 for one that cannot be read).
    pub leases_mb: u64,
    /// `/proc/pressure/memory`.
    pub psi: Psi,
    /// Windows' memory, from a host report that is fresh (WSL2 only). It can only lower the offer.
    pub host: Option<MemInfo>,
    /// Whether the node has a system battery and no external power.
    pub on_battery: bool,
}

/// What the node offers now, as far as this module decides it: three fields of the inventory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Offered {
    /// `offered.memory_mb` in `available` mode; `None` in `fixed` mode, where the offer is the cap.
    pub memory_mb: Option<u64>,
    /// `memory_limited_by`: what sets `memory_mb` now. `None` in `fixed` mode.
    pub limited_by: Option<MemoryLimitedBy>,
    /// `battery_paused`.
    pub battery_paused: bool,
}

impl Offered {
    /// Puts it into an outgoing inventory whose `offered.memory_mb` is the owner's cap (as every detection resolves
    /// it): `battery_paused` always, and in `available` mode the cap in `memory_cap_mb`, the live offer in
    /// `offered.memory_mb` (never above the cap) and its reason. Nothing else of the inventory is touched: this is
    /// all the hub learns of live capacity (SI-H2-24).
    pub fn apply(&self, inventory: &mut Inventory) {
        inventory.battery_paused = Some(self.battery_paused);
        match self.memory_mb {
            Some(memory_mb) => {
                let cap = inventory.offered.memory_mb;
                inventory.memory_cap_mb = Some(cap);
                inventory.offered.memory_mb = memory_mb.min(cap);
                inventory.memory_limited_by = self.limited_by;
            }
            None => {
                inventory.memory_cap_mb = None;
                inventory.memory_limited_by = None;
            }
        }
    }

    fn under_pressure(&self) -> bool {
        self.limited_by == Some(MemoryLimitedBy::MemoryPressure)
    }
}

/// How memory pressure stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PressureState {
    /// The kernel has no PSI: the rule is off.
    Unavailable,
    /// No pressure.
    Calm,
    /// `some avg10` went above `memory_psi_high` and has not stayed below `memory_psi_low` for 30 s since.
    High,
    /// PSI could not be read for more than 15 s: the offer is 0.
    Unreadable,
}

/// What one sample leaves free for jobs, before the cap: rounded down to [`STEP_MB`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Point {
    at: Duration,
    free_mb: u64,
    /// Windows' figure is the lower one (a host report).
    by_windows: bool,
}

/// The pressure rule.
#[derive(Debug, Clone, Default)]
struct Pressure {
    /// The kernel has no PSI.
    absent: bool,
    high: bool,
    /// Since when `some avg10` has been below `memory_psi_low` without a break, while `high`.
    calm_since: Option<Duration>,
    /// The last value read, and when.
    last_read: Option<(Duration, f64)>,
    /// Unreadable for more than 15 s.
    failed: bool,
}

impl Pressure {
    fn observe(&mut self, now: Duration, settings: &Settings, psi: Psi) {
        let value = match psi {
            Psi::Absent => {
                *self = Self {
                    absent: true,
                    ..Self::default()
                };
                return;
            }
            Psi::Value(v) => {
                self.last_read = Some((now, v));
                Some(v)
            }
            Psi::Unreadable => self
                .last_read
                .filter(|(at, _)| now.saturating_sub(*at) <= KEEP_LAST)
                .map(|(_, v)| v),
        };
        self.absent = false;
        self.failed = value.is_none();
        let Some(value) = value else {
            self.calm_since = None;
            return;
        };
        if value > settings.psi_high {
            self.high = true;
            self.calm_since = None;
        } else if self.high && value < settings.psi_low {
            let since = *self.calm_since.get_or_insert(now);
            if now.saturating_sub(since) >= PRESSURE_CALM {
                self.high = false;
                self.calm_since = None;
            }
        } else {
            self.calm_since = None;
        }
    }
}

/// The memory part: the samples of the last 30 s, and the pressure rule.
#[derive(Debug, Clone, Default)]
struct Memory {
    window: VecDeque<Point>,
    /// The last sample whose `/proc/meminfo` could be read, and when.
    last_read: Option<(Duration, Point)>,
    /// `MemTotal` of that sample.
    total_mb: Option<u64>,
    /// `/proc/meminfo` has been unreadable for more than 15 s, or was never read.
    failed: bool,
    pressure: Pressure,
}

impl Memory {
    fn observe(&mut self, now: Duration, settings: &Settings, sample: &Sample) {
        let step = |mb: u64| mb / STEP_MB * STEP_MB;
        let point = match sample.meminfo {
            Some(own) => {
                let own_mb = step(free_for_jobs_mb(own, sample.leases_mb));
                let (free_mb, by_windows) = match sample.host.map(|h| step(free_for_jobs_mb(h, sample.leases_mb))) {
                    Some(windows_mb) if windows_mb < own_mb => (windows_mb, true),
                    _ => (own_mb, false),
                };
                let point = Point {
                    at: now,
                    free_mb,
                    by_windows,
                };
                self.last_read = Some((now, point));
                self.total_mb = Some(own.total_mb);
                self.failed = false;
                point
            }
            // Fail closed: the last sample for at most 15 s, then nothing to offer. Never the cap.
            None => match self.last_read {
                Some((read, point)) if now.saturating_sub(read) <= KEEP_LAST => Point { at: now, ..point },
                _ => {
                    self.failed = true;
                    Point {
                        at: now,
                        free_mb: 0,
                        by_windows: false,
                    }
                }
            },
        };
        self.window.push_back(point);
        while self.window.front().is_some_and(|p| p.at + RISE_HOLD < now) {
            self.window.pop_front();
        }
        self.pressure.observe(now, settings, sample.psi);
    }

    fn offered(&self, cap_mb: u64) -> (u64, MemoryLimitedBy) {
        if self.pressure.high || self.pressure.failed {
            return (0, MemoryLimitedBy::MemoryPressure);
        }
        // The lowest sample of the last 30 s: a fall counts at once, a rise once it has held.
        match self.window.iter().min_by_key(|p| (p.free_mb, p.by_windows)) {
            None => (0, MemoryLimitedBy::FreeMemory),
            Some(lowest) if cap_mb <= lowest.free_mb => (cap_mb, MemoryLimitedBy::Share),
            Some(lowest) if lowest.by_windows => (lowest.free_mb, MemoryLimitedBy::WindowsFreeMemory),
            Some(lowest) => (lowest.free_mb, MemoryLimitedBy::FreeMemory),
        }
    }
}

/// The battery rule.
#[derive(Debug, Clone, Default)]
struct Battery {
    paused: bool,
    /// Since when the node has had power without a break, while paused.
    power_since: Option<Duration>,
}

impl Battery {
    fn observe(&mut self, now: Duration, rule: OnBattery, on_battery: bool) {
        if rule == OnBattery::Run {
            *self = Self::default();
        } else if on_battery {
            self.paused = true;
            self.power_since = None;
        } else if self.paused {
            let since = *self.power_since.get_or_insert(now);
            if now.saturating_sub(since) >= POWER_HOLD {
                *self = Self::default();
            }
        }
    }
}

/// The state of live capacity. One per agent, for its whole life.
#[derive(Debug, Clone, Default)]
pub struct Live {
    memory: Memory,
    battery: Battery,
    /// The last inventory sent: when, and what it carried of this module.
    sent: Option<(Duration, Offered)>,
    /// A lease was refused with `memory_unavailable` since.
    refused: bool,
}

impl Live {
    /// Nothing observed, nothing sent.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Takes in `sample`, read at `now`. In `fixed` mode the memory part of the sample is not looked at, and nothing
    /// is kept of an earlier `available` spell.
    pub fn observe(&mut self, now: Duration, settings: &Settings, sample: &Sample) {
        self.battery.observe(now, settings.on_battery, sample.on_battery);
        match settings.mode {
            MemoryMode::Available => self.memory.observe(now, settings, sample),
            MemoryMode::Fixed => self.memory = Memory::default(),
        }
    }

    /// What the node offers now, with `cap_mb` as the owner's memory cap.
    #[must_use]
    pub fn offered(&self, settings: &Settings, cap_mb: u64) -> Offered {
        let battery_paused = self.battery.paused && settings.on_battery == OnBattery::Pause;
        match settings.mode {
            MemoryMode::Fixed => Offered {
                memory_mb: None,
                limited_by: None,
                battery_paused,
            },
            MemoryMode::Available => {
                let (memory_mb, by) = self.memory.offered(cap_mb);
                Offered {
                    memory_mb: Some(memory_mb),
                    limited_by: Some(by),
                    battery_paused,
                }
            }
        }
    }

    /// Whether what the node offers now should go to the hub, given what it was last sent: see the module docs. The
    /// 5 s spacing is apart ([`Live::may_update`]).
    pub fn wants_update(&mut self, now: Duration, settings: &Settings, cap_mb: u64) -> bool {
        let offered = self.offered(settings, cap_mb);
        let Some((at, sent)) = self.sent else {
            return true;
        };
        if offered == sent {
            // The hub has it: a refusal has nothing left to correct.
            self.refused = false;
            return false;
        }
        // Battery and pressure changes always count.
        if offered.battery_paused != sent.battery_paused || offered.under_pressure() != sent.under_pressure() {
            return true;
        }
        match (offered.memory_mb, sent.memory_mb) {
            (Some(now_mb), Some(sent_mb)) => {
                if now_mb.abs_diff(sent_mb) > big_change_mb(self.memory.total_mb.unwrap_or(0)) {
                    return true;
                }
            }
            // The memory mode changed.
            (Some(_), None) | (None, Some(_)) => return true,
            (None, None) => {}
        }
        self.refused || now.saturating_sub(at) >= SMALL_CHANGE_INTERVAL
    }

    /// Whether an `InventoryUpdate` may go out at `now`: not within 5 s of the last inventory sent.
    #[must_use]
    pub fn may_update(&self, now: Duration) -> bool {
        self.update_allowed_at().is_none_or(|at| now >= at)
    }

    /// When the next `InventoryUpdate` may go out; `None` when nothing was sent yet.
    #[must_use]
    pub fn update_allowed_at(&self) -> Option<Duration> {
        self.sent.map(|(at, _)| at + MIN_UPDATE_INTERVAL)
    }

    /// Records that an inventory carrying `offered` went to the hub at `now` (`Hello` or `InventoryUpdate`).
    pub fn sent(&mut self, now: Duration, offered: Offered) {
        self.sent = Some((now, offered));
        self.refused = false;
    }

    /// A lease was refused with `memory_unavailable`: the hub's figure is too high, so the next difference goes out as
    /// soon as the 5 s rule allows, small or not.
    pub fn refused_for_memory(&mut self) {
        self.refused = true;
    }

    /// Whether the node is paused for new jobs because it runs on battery.
    #[must_use]
    pub fn battery_paused(&self) -> bool {
        self.battery.paused
    }

    /// How memory pressure stands (`available` mode).
    #[must_use]
    pub fn pressure(&self) -> PressureState {
        let p = &self.memory.pressure;
        if p.absent {
            PressureState::Unavailable
        } else if p.failed {
            PressureState::Unreadable
        } else if p.high {
            PressureState::High
        } else {
            PressureState::Calm
        }
    }

    /// Whether `/proc/meminfo` has been unreadable for more than 15 s (or was never read): the offer is 0.
    #[must_use]
    pub fn meminfo_unreadable(&self) -> bool {
        self.memory.failed
    }

    /// `MemTotal` as last read, in MiB.
    #[must_use]
    pub fn mem_total_mb(&self) -> Option<u64> {
        self.memory.total_mb
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const GIB: u64 = 1024;

    fn s(secs: u64) -> Duration {
        Duration::from_secs(secs)
    }

    fn available() -> Settings {
        Settings {
            mode: MemoryMode::Available,
            on_battery: OnBattery::Pause,
            psi_high: 20.0,
            psi_low: 10.0,
        }
    }

    fn fixed() -> Settings {
        Settings {
            mode: MemoryMode::Fixed,
            ..available()
        }
    }

    /// A 16 GiB machine with `available_mb` free, no lease, calm, on mains.
    fn mem(available_mb: u64) -> Sample {
        Sample {
            meminfo: Some(MemInfo {
                total_mb: 16 * GIB,
                available_mb,
            }),
            leases_mb: 0,
            psi: Psi::Value(0.0),
            host: None,
            on_battery: false,
        }
    }

    fn unreadable() -> Sample {
        Sample {
            meminfo: None,
            ..mem(0)
        }
    }

    fn psi(value: f64) -> Sample {
        Sample {
            psi: Psi::Value(value),
            ..mem(14 * GIB)
        }
    }

    fn on_battery(on: bool) -> Sample {
        Sample {
            on_battery: on,
            ..mem(14 * GIB)
        }
    }

    const CAP: u64 = 12 * GIB;

    fn offer(memory_mb: u64, by: MemoryLimitedBy) -> Offered {
        Offered {
            memory_mb: Some(memory_mb),
            limited_by: Some(by),
            battery_paused: false,
        }
    }

    /// Observes `sample` at `at` seconds and returns the offer.
    fn at(live: &mut Live, settings: &Settings, secs: u64, sample: Sample) -> Offered {
        live.observe(s(secs), settings, &sample);
        live.offered(settings, CAP)
    }

    /// SI-H2-24, H2 §8.10: `min(cap, free − reserve)`, never below 0, the free part in steps of 256 MiB, with
    /// `reserve = max(2 GiB, 10 % of MemTotal)` and the leases' use added back.
    #[test]
    fn the_offer_is_free_memory_minus_the_reserve_within_the_cap() {
        assert_eq!(reserve_mb(16 * GIB), 2048, "10 % of 16 GiB is under 2 GiB");
        assert_eq!(reserve_mb(64 * GIB), 6554, "10 % of 64 GiB, rounded up");
        assert_eq!(reserve_mb(0), 2048);
        let cases = [
            // (MemAvailable, leases' use, offer, reason)
            (14 * GIB, 0, 12 * GIB, MemoryLimitedBy::Share),
            (14 * GIB + 100, 0, 12 * GIB, MemoryLimitedBy::Share),
            // 14 GiB − 1 MiB free: 12 GiB − 1 MiB after the reserve, 11.75 GiB in steps of 256 MiB.
            (14 * GIB - 1, 0, 12 * GIB - 256, MemoryLimitedBy::FreeMemory),
            (10 * GIB, 0, 8 * GIB, MemoryLimitedBy::FreeMemory),
            (6 * GIB + 300, 0, 4 * GIB + 256, MemoryLimitedBy::FreeMemory),
            (2 * GIB + 255, 0, 0, MemoryLimitedBy::FreeMemory),
            (2 * GIB, 0, 0, MemoryLimitedBy::FreeMemory),
            (GIB, 0, 0, MemoryLimitedBy::FreeMemory),
            (0, 0, 0, MemoryLimitedBy::FreeMemory),
            // What the running leases use is added back: the hub already counts their reservations.
            (6 * GIB, 4 * GIB, 8 * GIB, MemoryLimitedBy::FreeMemory),
            (6 * GIB, 12 * GIB, 12 * GIB, MemoryLimitedBy::Share),
        ];
        for (available_mb, leases_mb, memory_mb, by) in cases {
            let mut live = Live::new();
            let sample = Sample {
                leases_mb,
                ..mem(available_mb)
            };
            assert_eq!(
                at(&mut live, &available(), 0, sample),
                offer(memory_mb, by),
                "MemAvailable {available_mb}, leases {leases_mb}"
            );
        }
        // A cap that is no multiple of 256 MiB is offered whole when the machine has it free, and a machine with a
        // large reserve keeps it.
        let mut live = Live::new();
        live.observe(s(0), &available(), &mem(14 * GIB));
        assert_eq!(live.offered(&available(), 6000), offer(6000, MemoryLimitedBy::Share));
        assert_eq!(live.offered(&available(), 0), offer(0, MemoryLimitedBy::Share));
        let mut big = Live::new();
        let sample = Sample {
            meminfo: Some(MemInfo {
                total_mb: 64 * GIB,
                available_mb: 10 * GIB,
            }),
            ..mem(0)
        };
        big.observe(s(0), &available(), &sample);
        assert_eq!(
            big.offered(&available(), 48 * GIB),
            offer(3584, MemoryLimitedBy::FreeMemory),
            "10 GiB free − 6554 MiB of reserve = 3686 MiB"
        );
    }

    /// SI-H2-24: with `memory_mode = "fixed"` nothing of the machine's memory changes the offer: the agent sends no
    /// cap and no reason, whatever the samples say.
    #[test]
    fn fixed_mode_offers_the_cap_whatever_the_memory_does() {
        let mut live = Live::new();
        let none = Offered {
            memory_mb: None,
            limited_by: None,
            battery_paused: false,
        };
        for (t, sample) in [(0, mem(14 * GIB)), (5, mem(0)), (10, unreadable()), (40, psi(99.0))] {
            assert_eq!(at(&mut live, &fixed(), t, sample), none, "at {t} s");
        }
        // Going to `available` starts from what the machine shows then, not from an old sample.
        assert_eq!(
            at(&mut live, &available(), 45, mem(10 * GIB)),
            offer(8 * GIB, MemoryLimitedBy::FreeMemory)
        );
    }

    /// SI-H2-24, H2 §8.10 "Hysteresis": a fall counts at once; a rise only once it has held for 30 s (the value is
    /// the lowest sample of the last 30 s).
    #[test]
    fn a_fall_counts_at_once_and_a_rise_after_30_s() {
        let cfg = available();
        let mut live = Live::new();
        assert_eq!(
            at(&mut live, &cfg, 0, mem(14 * GIB)),
            offer(12 * GIB, MemoryLimitedBy::Share)
        );
        // 4 GiB less: at once.
        let low = offer(8 * GIB, MemoryLimitedBy::FreeMemory);
        assert_eq!(at(&mut live, &cfg, 5, mem(10 * GIB)), low);
        // Back up at 10 s: it does not count until it has held for 30 s.
        for t in [10, 15, 20, 25, 30, 35] {
            assert_eq!(at(&mut live, &cfg, t, mem(14 * GIB)), low, "at {t} s");
        }
        assert_eq!(
            at(&mut live, &cfg, 40, mem(14 * GIB)),
            offer(12 * GIB, MemoryLimitedBy::Share),
            "30 s after the first higher sample"
        );
        // A dip in the middle of a rise starts the wait again, from the dip.
        assert_eq!(at(&mut live, &cfg, 45, mem(9 * GIB)).memory_mb, Some(7 * GIB));
        assert_eq!(at(&mut live, &cfg, 50, mem(14 * GIB)).memory_mb, Some(7 * GIB));
        assert_eq!(at(&mut live, &cfg, 60, mem(11 * GIB)).memory_mb, Some(7 * GIB));
        assert_eq!(at(&mut live, &cfg, 75, mem(14 * GIB)).memory_mb, Some(7 * GIB));
        assert_eq!(
            at(&mut live, &cfg, 76, mem(14 * GIB)).memory_mb,
            Some(9 * GIB),
            "the 9 GiB dip is 31 s old; the 11 GiB one still counts"
        );
        assert_eq!(at(&mut live, &cfg, 90, mem(14 * GIB)).memory_mb, Some(9 * GIB));
        assert_eq!(at(&mut live, &cfg, 91, mem(14 * GIB)).memory_mb, Some(12 * GIB));
    }

    /// SI-H2-24, H2 §8.10 "Sampling": a failed read keeps the last sample for at most 15 s; after that the offer is 0,
    /// never the cap; and it comes back like any rise.
    #[test]
    fn an_unreadable_meminfo_fails_closed_after_15_s() {
        let cfg = available();
        // Never read at all: 0 from the start.
        let mut blind = Live::new();
        assert_eq!(
            at(&mut blind, &cfg, 0, unreadable()),
            offer(0, MemoryLimitedBy::FreeMemory)
        );
        assert!(blind.meminfo_unreadable());
        // Nothing observed yet: 0 too.
        assert_eq!(Live::new().offered(&cfg, CAP), offer(0, MemoryLimitedBy::FreeMemory));

        let mut live = Live::new();
        let good = offer(8 * GIB, MemoryLimitedBy::FreeMemory);
        assert_eq!(at(&mut live, &cfg, 0, mem(10 * GIB)), good);
        for t in [5, 10, 15] {
            assert_eq!(
                at(&mut live, &cfg, t, unreadable()),
                good,
                "at {t} s: the last sample is kept"
            );
            assert!(!live.meminfo_unreadable());
        }
        assert_eq!(
            at(&mut live, &cfg, 20, unreadable()),
            offer(0, MemoryLimitedBy::FreeMemory),
            "more than 15 s without a read"
        );
        assert!(live.meminfo_unreadable());
        // Readable again: the 0 is a sample like any other, so the rise waits its 30 s.
        for t in [25, 30, 45] {
            assert_eq!(at(&mut live, &cfg, t, mem(10 * GIB)).memory_mb, Some(0), "at {t} s");
            assert!(!live.meminfo_unreadable());
        }
        assert_eq!(at(&mut live, &cfg, 51, mem(10 * GIB)), good);
    }

    /// SI-H2-24, H2 §8.10 "Pressure": PSI `some avg10` above `memory_psi_high` makes the offer 0 until it stayed below
    /// `memory_psi_low` for 30 s in a row.
    #[test]
    fn pressure_makes_the_offer_0_until_30_s_of_calm_in_a_row() {
        let cfg = available();
        let full = offer(12 * GIB, MemoryLimitedBy::Share);
        let zero = offer(0, MemoryLimitedBy::MemoryPressure);
        let mut live = Live::new();
        assert_eq!(at(&mut live, &cfg, 0, psi(20.0)), full, "20 is not above 20");
        assert_eq!(live.pressure(), PressureState::Calm);
        assert_eq!(at(&mut live, &cfg, 5, psi(25.0)), zero);
        assert_eq!(live.pressure(), PressureState::High);
        // Below `high` is not enough, and neither is exactly `low`.
        assert_eq!(at(&mut live, &cfg, 10, psi(15.0)), zero);
        assert_eq!(at(&mut live, &cfg, 15, psi(10.0)), zero);
        // 25 s below `low`, then one sample at 12: the 30 s start again.
        for t in [20, 25, 30, 35, 40, 45] {
            assert_eq!(at(&mut live, &cfg, t, psi(9.0)), zero, "at {t} s");
        }
        assert_eq!(at(&mut live, &cfg, 49, psi(12.0)), zero);
        for t in [50, 60, 70, 79] {
            assert_eq!(at(&mut live, &cfg, t, psi(9.0)), zero, "at {t} s");
        }
        assert_eq!(at(&mut live, &cfg, 80, psi(9.0)), full, "30 s below `low` in a row");
        assert_eq!(live.pressure(), PressureState::Calm);
        // The thresholds are the owner's.
        let strict = Settings {
            psi_high: 5.0,
            psi_low: 1.0,
            ..cfg
        };
        assert_eq!(at(&mut live, &strict, 85, psi(6.0)), zero);
    }

    /// H2 §8.10: without `/proc/pressure/memory` the pressure rule is off; a PSI file that stops being readable keeps
    /// its last value for 15 s and then makes the offer 0 (fail closed).
    #[test]
    fn a_kernel_without_psi_has_no_pressure_rule_and_an_unreadable_one_fails_closed() {
        let cfg = available();
        let full = offer(12 * GIB, MemoryLimitedBy::Share);
        let zero = offer(0, MemoryLimitedBy::MemoryPressure);
        let with = |psi: Psi| Sample { psi, ..mem(14 * GIB) };
        let mut live = Live::new();
        assert_eq!(at(&mut live, &cfg, 0, with(Psi::Absent)), full);
        assert_eq!(live.pressure(), PressureState::Unavailable);
        // Never read: 0 at once.
        let mut blind = Live::new();
        assert_eq!(at(&mut blind, &cfg, 0, with(Psi::Unreadable)), zero);
        assert_eq!(blind.pressure(), PressureState::Unreadable);
        // Read, then not: 15 s of the last value, then 0; readable again, it is back at once (there was no pressure).
        let mut live = Live::new();
        assert_eq!(at(&mut live, &cfg, 0, with(Psi::Value(3.0))), full);
        assert_eq!(at(&mut live, &cfg, 15, with(Psi::Unreadable)), full);
        assert_eq!(at(&mut live, &cfg, 16, with(Psi::Unreadable)), zero);
        assert_eq!(live.pressure(), PressureState::Unreadable);
        assert_eq!(at(&mut live, &cfg, 20, with(Psi::Value(3.0))), full);
        // Pressure that was high stays high through an unreadable spell, and the calm run starts after it.
        assert_eq!(at(&mut live, &cfg, 25, with(Psi::Value(30.0))), zero);
        assert_eq!(at(&mut live, &cfg, 30, with(Psi::Value(2.0))), zero);
        assert_eq!(at(&mut live, &cfg, 50, with(Psi::Unreadable)), zero);
        assert_eq!(at(&mut live, &cfg, 59, with(Psi::Value(2.0))), zero);
        assert_eq!(
            at(&mut live, &cfg, 61, with(Psi::Value(2.0))),
            zero,
            "31 s, but not in a row"
        );
        assert_eq!(at(&mut live, &cfg, 89, with(Psi::Value(2.0))), full);
        // A kernel that loses PSI (it cannot, but the file can go): the rule is off.
        assert_eq!(at(&mut live, &cfg, 95, with(Psi::Value(30.0))), zero);
        assert_eq!(at(&mut live, &cfg, 100, with(Psi::Absent)), full);
    }

    /// SI-H2-24, H2 §8.10 "Battery": on battery the node pauses itself at once, in both memory modes; it shares again
    /// after 60 s with power in a row; `on_battery = "run"` never pauses.
    #[test]
    fn the_node_pauses_on_battery_and_resumes_after_60_s_of_power_in_a_row() {
        for cfg in [available(), fixed()] {
            let mut live = Live::new();
            assert!(!at(&mut live, &cfg, 0, on_battery(false)).battery_paused);
            assert!(at(&mut live, &cfg, 5, on_battery(true)).battery_paused, "at once");
            assert!(live.battery_paused());
            // Power for 55 s, then a 5 s blip on battery: the 60 s start again.
            for t in [10, 30, 65] {
                assert!(at(&mut live, &cfg, t, on_battery(false)).battery_paused, "at {t} s");
            }
            assert!(at(&mut live, &cfg, 69, on_battery(true)).battery_paused);
            for t in [70, 100, 129] {
                assert!(at(&mut live, &cfg, t, on_battery(false)).battery_paused, "at {t} s");
            }
            let resumed = at(&mut live, &cfg, 130, on_battery(false));
            assert!(!resumed.battery_paused, "60 s with power in a row");
            // The pause is its own field: the memory offer is what it would be anyway.
            let memory = at(&mut live, &cfg, 135, on_battery(true));
            assert!(memory.battery_paused);
            assert_eq!(memory.memory_mb, resumed.memory_mb);
            assert_eq!(memory.limited_by, resumed.limited_by);
            // The owner turns the rule off: sharing at once, and never paused again.
            let run = Settings {
                on_battery: OnBattery::Run,
                ..cfg
            };
            assert!(!at(&mut live, &run, 140, on_battery(true)).battery_paused);
            assert!(!live.battery_paused());
            // And on again while on battery: paused at once.
            assert!(at(&mut live, &cfg, 145, on_battery(true)).battery_paused);
        }
    }

    /// SI-H2-24, H2 §8.10 "WSL2": a host report bounds the offer by Windows' free memory, computed the same way; it
    /// can only lower the offer, never raise it above the node's own figure or the cap.
    #[test]
    fn a_host_report_can_only_lower_the_offer() {
        let cfg = available();
        let host = |total_gib: u64, available_mb: u64, own: Sample| Sample {
            host: Some(MemInfo {
                total_mb: total_gib * GIB,
                available_mb,
            }),
            ..own
        };
        // The VM shows 14 GiB free; Windows (32 GiB, reserve 3277 MiB) has 5 GiB: 5120 − 3277 = 1843 → 1792 MiB.
        let mut live = Live::new();
        assert_eq!(
            at(&mut live, &cfg, 0, host(32, 5 * GIB, mem(14 * GIB))),
            offer(1792, MemoryLimitedBy::WindowsFreeMemory)
        );
        // Windows has plenty: the VM's own figure stands, whatever the report says.
        let mut live = Live::new();
        assert_eq!(
            at(&mut live, &cfg, 0, host(32, 32 * GIB, mem(10 * GIB))),
            offer(8 * GIB, MemoryLimitedBy::FreeMemory)
        );
        let mut live = Live::new();
        assert_eq!(
            at(&mut live, &cfg, 0, host(1024, 1024 * GIB, mem(14 * GIB))),
            offer(12 * GIB, MemoryLimitedBy::Share),
            "never above the cap"
        );
        // The leases' use is added back on Windows' side too (the VM's memory is Windows' memory).
        let mut live = Live::new();
        let sample = Sample {
            leases_mb: 4 * GIB,
            ..host(32, 5 * GIB, mem(8 * GIB))
        };
        assert_eq!(
            at(&mut live, &cfg, 0, sample),
            offer(5888, MemoryLimitedBy::WindowsFreeMemory),
            "5120 + 4096 − 3277 = 5939 → 5888"
        );
        // The report goes stale (the app was closed): the VM's figure alone, after the usual 30 s.
        let mut live = Live::new();
        assert_eq!(
            at(&mut live, &cfg, 0, host(32, 5 * GIB, mem(14 * GIB))).memory_mb,
            Some(1792)
        );
        assert_eq!(at(&mut live, &cfg, 20, mem(14 * GIB)).memory_mb, Some(1792));
        assert_eq!(
            at(&mut live, &cfg, 31, mem(14 * GIB)),
            offer(12 * GIB, MemoryLimitedBy::Share)
        );
        // Windows with no memory left: 0.
        let mut live = Live::new();
        assert_eq!(
            at(&mut live, &cfg, 0, host(32, GIB, mem(14 * GIB))),
            offer(0, MemoryLimitedBy::WindowsFreeMemory)
        );
    }

    /// SI-H2-24, H2 §8.10 "When it is sent": a change above `max(512 MiB, 5 % of MemTotal)` goes out at once, a smaller
    /// one at most once every 60 s, and never two within 5 s, whatever the cause.
    #[test]
    fn a_big_change_is_sent_at_once_and_a_small_one_once_a_minute() {
        assert_eq!(big_change_mb(8 * GIB), 512);
        assert_eq!(big_change_mb(16 * GIB), 819);
        assert_eq!(big_change_mb(64 * GIB), 3276);
        let cfg = available();
        let mut live = Live::new();
        // Nothing sent yet: the first inventory always goes.
        live.observe(s(0), &cfg, &mem(10 * GIB));
        assert!(live.wants_update(s(0), &cfg, CAP));
        assert!(live.may_update(s(0)));
        assert_eq!(live.update_allowed_at(), None);
        live.sent(s(0), live.offered(&cfg, CAP));
        assert!(!live.wants_update(s(0), &cfg, CAP), "the hub has it");
        assert_eq!(live.update_allowed_at(), Some(s(5)));
        // 768 MiB less (16 GiB: big is above 819 MiB): small. Not before 60 s.
        live.observe(s(5), &cfg, &mem(10 * GIB - 768));
        assert_eq!(live.offered(&cfg, CAP).memory_mb, Some(8 * GIB - 768));
        assert!(!live.wants_update(s(5), &cfg, CAP));
        assert!(!live.wants_update(s(59), &cfg, CAP));
        assert!(live.wants_update(s(60), &cfg, CAP));
        live.sent(s(60), live.offered(&cfg, CAP));
        assert_eq!(live.update_allowed_at(), Some(s(65)));
        // 1280 MiB less than what the hub has: big, at once, but never within 5 s of the last inventory.
        live.observe(s(62), &cfg, &mem(8 * GIB));
        assert_eq!(live.offered(&cfg, CAP).memory_mb, Some(6 * GIB));
        assert!(live.wants_update(s(62), &cfg, CAP));
        assert!(!live.may_update(s(62)));
        assert!(!live.may_update(s(64)));
        assert!(live.may_update(s(65)));
        live.sent(s(65), live.offered(&cfg, CAP));
        assert_eq!(live.update_allowed_at(), Some(s(70)));
        assert!(!live.wants_update(s(65), &cfg, CAP));
        // The reason alone changed (the cap came down to the offer, then just above it): a small change.
        assert_eq!(live.offered(&cfg, 6 * GIB), offer(6 * GIB, MemoryLimitedBy::Share));
        live.sent(s(70), live.offered(&cfg, 6 * GIB));
        assert_eq!(
            live.offered(&cfg, 6 * GIB + 1),
            offer(6 * GIB, MemoryLimitedBy::FreeMemory)
        );
        assert!(!live.wants_update(s(129), &cfg, 6 * GIB + 1));
        assert!(live.wants_update(s(130), &cfg, 6 * GIB + 1));
    }

    /// H2 §8.10: pressure and battery changes always count as a change, and so does a `memory_unavailable` answer:
    /// they go out as soon as the 5 s rule allows.
    #[test]
    fn pressure_battery_and_a_refused_lease_are_sent_as_soon_as_5_s_allow() {
        let cfg = available();
        let mut live = Live::new();
        // A machine with 600 MiB to offer: pressure takes it to 0, a small change in MiB.
        let tight = |psi: f64, on_battery: bool| Sample {
            psi: Psi::Value(psi),
            on_battery,
            ..mem(2 * GIB + 600)
        };
        live.observe(s(0), &cfg, &tight(0.0, false));
        live.sent(s(0), live.offered(&cfg, CAP));
        assert_eq!(live.offered(&cfg, CAP).memory_mb, Some(512));
        live.observe(s(5), &cfg, &tight(30.0, false));
        assert!(live.wants_update(s(5), &cfg, CAP), "pressure began");
        live.sent(s(5), live.offered(&cfg, CAP));
        for t in [10, 20, 30, 39] {
            live.observe(s(t), &cfg, &tight(1.0, false));
            assert!(!live.wants_update(s(t), &cfg, CAP), "at {t} s");
        }
        live.observe(s(40), &cfg, &tight(1.0, false));
        assert!(live.wants_update(s(40), &cfg, CAP), "pressure ended");
        live.sent(s(40), live.offered(&cfg, CAP));
        // Battery, in both directions.
        live.observe(s(45), &cfg, &tight(1.0, true));
        assert!(live.wants_update(s(45), &cfg, CAP));
        live.sent(s(45), live.offered(&cfg, CAP));
        live.observe(s(50), &cfg, &tight(1.0, false));
        assert!(!live.wants_update(s(50), &cfg, CAP));
        live.observe(s(110), &cfg, &tight(1.0, false));
        assert!(live.wants_update(s(110), &cfg, CAP), "the pause ended");
        live.sent(s(110), live.offered(&cfg, CAP));
        // A lease refused for memory: the next difference goes out without waiting for the minute.
        live.observe(s(115), &cfg, &mem(2 * GIB + 300));
        assert_eq!(live.offered(&cfg, CAP).memory_mb, Some(256));
        assert!(!live.wants_update(s(115), &cfg, CAP), "256 MiB less: small");
        live.refused_for_memory();
        assert!(live.wants_update(s(115), &cfg, CAP));
        live.sent(s(115), live.offered(&cfg, CAP));
        assert!(!live.wants_update(s(200), &cfg, CAP));
        // Refused while the hub already has the figure: nothing to send, and nothing left pending for later.
        live.observe(s(200), &cfg, &mem(2 * GIB + 300));
        live.sent(s(200), live.offered(&cfg, CAP));
        live.refused_for_memory();
        assert!(!live.wants_update(s(201), &cfg, CAP));
        live.observe(s(205), &cfg, &mem(2 * GIB + 100));
        assert_eq!(live.offered(&cfg, CAP).memory_mb, Some(0));
        assert!(
            !live.wants_update(s(205), &cfg, CAP),
            "a small fall, 5 s after the last inventory"
        );
        assert!(live.wants_update(s(260), &cfg, CAP));
    }

    /// SI-H2-24: an inventory carries nothing of live capacity beyond `offered`, `memory_cap_mb`, `memory_limited_by`
    /// and `battery_paused`.
    #[test]
    fn an_offer_changes_only_its_own_fields_of_the_inventory() {
        let inventory: Inventory = serde_json::from_value(serde_json::json!({
            "hostname": "node-1", "platform": "linux", "cpu": {"model": "Example CPU", "cores": 8},
            "memory_mb": 16384, "os": "Ubuntu 24.04", "arch": "x86_64", "gpu_status": {"status": "not_found"},
            "sandbox": [{"driver": "podman", "class": "container", "runtimes": ["crun"], "ready": true}],
            "offered": {"cpu": 6.0, "memory_mb": 12288, "gpu": 0, "disk_mb": 51200}, "agent_version": "0.1.0",
            "owner_paused": false, "volumes_mb": 0,
        }))
        .unwrap();
        let before = serde_json::to_value(&inventory).unwrap();
        let changed = |offered: Offered| {
            let mut inv = inventory.clone();
            offered.apply(&mut inv);
            p2pc_proto::protocol::validate_inventory(&inv).unwrap();
            let after = serde_json::to_value(&inv).unwrap();
            let (a, b) = (before.as_object().unwrap(), after.as_object().unwrap());
            let mut keys: Vec<String> = b
                .iter()
                .filter(|(k, v)| a.get(*k) != Some(v))
                .map(|(k, _)| k.clone())
                .collect();
            keys.extend(a.keys().filter(|k| !b.contains_key(*k)).cloned());
            keys.sort();
            (keys, after)
        };
        // `fixed`: only the bool.
        let (keys, after) = changed(Offered {
            memory_mb: None,
            limited_by: None,
            battery_paused: false,
        });
        assert_eq!(keys, ["battery_paused"]);
        assert_eq!(after["battery_paused"], false);
        // `available`, under pressure and on battery.
        let (keys, after) = changed(Offered {
            memory_mb: Some(0),
            limited_by: Some(MemoryLimitedBy::MemoryPressure),
            battery_paused: true,
        });
        assert_eq!(
            keys,
            ["battery_paused", "memory_cap_mb", "memory_limited_by", "offered"]
        );
        let mut offered = before["offered"].clone();
        offered["memory_mb"] = serde_json::json!(0);
        assert_eq!(after["offered"], offered, "of `offered`, only the memory");
        assert_eq!(after["memory_cap_mb"], 12_288);
        assert_eq!(after["memory_limited_by"], "memory_pressure");
        assert_eq!(after["battery_paused"], true);
        // The offer never goes above the cap of the inventory it is put in (a cap lowered since the sample).
        let (_, after) = changed(Offered {
            memory_mb: Some(20_000),
            limited_by: Some(MemoryLimitedBy::Share),
            battery_paused: false,
        });
        assert_eq!(after["offered"]["memory_mb"], 12_288);
    }

    // -----------------------------------------------------------------------------------------------------------
    // The property test: random samples against the rules written a second time, from the spec, over the whole
    // history (no state carried from step to step).

    #[derive(Debug, Clone)]
    struct Step {
        /// Seconds since the step before.
        dt: u64,
        sample: Sample,
    }

    fn step() -> impl Strategy<Value = Step> {
        let memory = prop_oneof![
            1 => Just(None),
            8 => (0u64..=16 * GIB).prop_map(|available_mb| Some(MemInfo { total_mb: 16 * GIB, available_mb })),
        ];
        let pressure = prop_oneof![
            1 => Just(Psi::Absent),
            1 => Just(Psi::Unreadable),
            5 => (0u32..=1500).prop_map(|v| Psi::Value(f64::from(v) / 100.0)),
            2 => (1500u32..=10_000).prop_map(|v| Psi::Value(f64::from(v) / 100.0)),
        ];
        let host = prop_oneof![
            3 => Just(None),
            1 => (0u64..=32 * GIB).prop_map(|available_mb| Some(MemInfo { total_mb: 32 * GIB, available_mb })),
        ];
        (
            prop_oneof![4 => Just(5u64), 2 => 1u64..=10, 1 => 11u64..=40],
            memory,
            prop_oneof![3 => Just(0u64), 1 => 0u64..=8 * GIB],
            pressure,
            host,
            prop::bool::weighted(0.2),
        )
            .prop_map(|(dt, meminfo, leases_mb, psi, host, on_battery)| Step {
                dt,
                sample: Sample {
                    meminfo,
                    leases_mb,
                    psi,
                    host,
                    on_battery,
                },
            })
    }

    /// What the rule gives after `history` (times in seconds, increasing), computed from the whole history.
    fn expected(history: &[(u64, Sample)], cfg: &Settings, cap: u64) -> Offered {
        let (now, _) = *history.last().unwrap();
        // Battery: paused from the last sample on battery until 60 s after the first sample with power after it.
        let battery_paused = cfg.on_battery == OnBattery::Pause
            && history.iter().rposition(|(_, s)| s.on_battery).is_some_and(|i| {
                history
                    .get(i + 1)
                    .is_none_or(|(back, _)| now - back < POWER_HOLD.as_secs())
            });
        if cfg.mode == MemoryMode::Fixed {
            return Offered {
                memory_mb: None,
                limited_by: None,
                battery_paused,
            };
        }
        // Memory: each sample's own figure, or the last readable one for up to 15 s, or 0.
        let figure = |s: &Sample| {
            s.meminfo.map(|m| {
                let own = free_for_jobs_mb(m, s.leases_mb) / STEP_MB * STEP_MB;
                match s.host.map(|h| free_for_jobs_mb(h, s.leases_mb) / STEP_MB * STEP_MB) {
                    Some(windows) if windows < own => (windows, true),
                    _ => (own, false),
                }
            })
        };
        let kept = |i: usize| {
            let (t, s) = &history[i];
            figure(s).or_else(|| {
                history[..i]
                    .iter()
                    .rev()
                    .find_map(|(read, s)| figure(s).map(|f| (*read, f)))
                    .filter(|(read, _)| t - read <= KEEP_LAST.as_secs())
                    .map(|(_, f)| f)
            })
        };
        let lowest = (0..history.len())
            .filter(|i| history[*i].0 + RISE_HOLD.as_secs() >= now)
            .map(|i| kept(i).unwrap_or((0, false)))
            .min()
            .unwrap();
        // Pressure: each sample's value, or the last readable one for up to 15 s.
        #[derive(Clone, Copy, PartialEq)]
        enum P {
            Absent,
            Failed,
            Value(f64),
        }
        let value = |i: usize| {
            let (t, s) = &history[i];
            match s.psi {
                Psi::Absent => P::Absent,
                Psi::Value(v) => P::Value(v),
                Psi::Unreadable => history[..i]
                    .iter()
                    .rev()
                    .find_map(|(read, s)| match s.psi {
                        Psi::Value(v) => Some(Some((*read, v))),
                        Psi::Absent => Some(None),
                        Psi::Unreadable => None,
                    })
                    .flatten()
                    .filter(|(read, _)| t - read <= KEEP_LAST.as_secs())
                    .map_or(P::Failed, |(_, v)| P::Value(v)),
            }
        };
        let values: Vec<P> = (0..history.len()).map(value).collect();
        let last_high = values
            .iter()
            .rposition(|v| matches!(v, P::Value(v) if *v > cfg.psi_high));
        let high = last_high.is_some_and(|h| {
            let mut calm_since: Option<u64> = None;
            for i in h + 1..history.len() {
                match values[i] {
                    P::Absent => return false,
                    P::Value(v) if v < cfg.psi_low => {
                        let since = *calm_since.get_or_insert(history[i].0);
                        if history[i].0 - since >= PRESSURE_CALM.as_secs() {
                            return false;
                        }
                    }
                    _ => calm_since = None,
                }
            }
            true
        });
        let failed = *values.last().unwrap() == P::Failed;
        let (memory_mb, by) = if high || failed {
            (0, MemoryLimitedBy::MemoryPressure)
        } else if cap <= lowest.0 {
            (cap, MemoryLimitedBy::Share)
        } else if lowest.1 {
            (lowest.0, MemoryLimitedBy::WindowsFreeMemory)
        } else {
            (lowest.0, MemoryLimitedBy::FreeMemory)
        };
        Offered {
            memory_mb: Some(memory_mb),
            limited_by: Some(by),
            battery_paused,
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        /// SI-H2-24: over any sequence of `/proc/meminfo`, PSI, lease-cgroup and power samples and host reports, the
        /// offer is what the rules of H2 §8.10 give (the hysteresis, the pressure and battery rules, fail closed); it
        /// never exceeds the owner's cap or `free − reserve` from the node's own figures, whatever a host report says;
        /// and the inventories it makes the agent send are at least 5 s apart, a small change at most once a minute.
        #[test]
        fn the_offer_follows_the_rules_and_its_updates_keep_their_distance(
            steps in prop::collection::vec(step(), 1..60),
            cap in prop_oneof![Just(12 * GIB), 0u64..=16 * GIB],
            mode in prop_oneof![3 => Just(MemoryMode::Available), 1 => Just(MemoryMode::Fixed)],
            rule in prop_oneof![3 => Just(OnBattery::Pause), 1 => Just(OnBattery::Run)],
        ) {
            let cfg = Settings { mode, on_battery: rule, ..available() };
            let mut live = Live::new();
            let mut history: Vec<(u64, Sample)> = Vec::new();
            let mut now = 0u64;
            let mut last_sent: Option<(u64, Offered)> = None;
            for step in steps {
                now += step.dt;
                history.push((now, step.sample));
                live.observe(s(now), &cfg, &step.sample);
                let offered = live.offered(&cfg, cap);
                prop_assert_eq!(offered, expected(&history, &cfg, cap), "at {} s", now);
                prop_assert_eq!(live.battery_paused(), offered.battery_paused);
                if let Some(memory_mb) = offered.memory_mb {
                    prop_assert!(memory_mb <= cap);
                    if let Some(own) = step.sample.meminfo {
                        // The node's own figure bounds it, host report or not.
                        prop_assert!(memory_mb <= free_for_jobs_mb(own, step.sample.leases_mb), "at {} s", now);
                    }
                    if memory_mb != cap {
                        prop_assert_eq!(memory_mb % STEP_MB, 0);
                    }
                }
                // The session's part: send when the rule wants it and the 5 s have passed.
                let wants = live.wants_update(s(now), &cfg, cap);
                match last_sent {
                    None => prop_assert!(wants),
                    Some((at, sent)) => {
                        let flipped = sent.battery_paused != offered.battery_paused
                            || (sent.limited_by == Some(MemoryLimitedBy::MemoryPressure))
                                != (offered.limited_by == Some(MemoryLimitedBy::MemoryPressure));
                        let big = match (sent.memory_mb, offered.memory_mb) {
                            (Some(a), Some(b)) => a.abs_diff(b) > big_change_mb(16 * GIB),
                            _ => false,
                        };
                        if sent == offered {
                            prop_assert!(!wants, "nothing changed at {} s", now);
                        } else if flipped || big {
                            prop_assert!(wants, "a change that always counts, at {} s", now);
                        } else {
                            prop_assert_eq!(wants, now - at >= 60, "a small change at {} s, last sent at {} s", now, at);
                        }
                        prop_assert_eq!(live.may_update(s(now)), now - at >= 5);
                    }
                }
                if wants && live.may_update(s(now)) {
                    if let Some((at, _)) = last_sent {
                        prop_assert!(now - at >= 5, "two inventories within 5 s");
                    }
                    live.sent(s(now), offered);
                    last_sent = Some((now, offered));
                    prop_assert!(!live.wants_update(s(now), &cfg, cap));
                }
            }
        }
    }
}
