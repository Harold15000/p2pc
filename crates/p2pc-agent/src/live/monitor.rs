// SPDX-License-Identifier: Apache-2.0

//! The live capacity monitor (H2 §8.10): reads the machine every 5 s and keeps the one [`Live`] of the agent.
//!
//! - [`HostSource`] is the real [`Source`]: `/proc/meminfo`, `/proc/pressure/memory`, `/sys/class/power_supply` and
//!   the lease cgroups, read through [`Host`] (so tests give it a fake `/proc` and `/sys`) on the blocking pool,
//!   single-flight and with a short deadline: a hung `/proc` never delays a lease answer. On WSL2 it never opens
//!   `/sys/class/power_supply`: the host report ([`crate::host_report`]) takes its place.
//! - [`Monitor`] samples ([`Monitor::run`]), answers the executor at each admission ([`Admission`]), tells the session
//!   what to send and when, and leaves its state in `<data_dir>/agent-live.json` for `p2pc-agent status` and `doctor`
//!   ([`LiveFile`], [`status`]).
//!
//! Nothing here holds a lease or can reach one: the monitor **reads** the leases' memory use and answers about new
//! leases. No running lease is cancelled, throttled or limited from this module (SI-H2-24).

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::time::Duration;

use p2pc_proto::api::{Inventory, MemoryLimitedBy, Platform};
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, watch};

use super::{Live, Offered, PressureState, Psi, Sample, Settings};
use crate::config::{MemoryMode, OnBattery, Share};
use crate::connection::BoxFuture;
use crate::executor::{Admission, Gate};
use crate::host::Host;
use crate::host_report::{HostPower, Unusable};
use crate::parse::{MemInfo, Power, PowerSupply};

/// Deadline of one sample.
pub const SAMPLE_DEADLINE: Duration = Duration::from_secs(1);
/// Single-flight key of the sample's reads.
pub const FLIGHT_LIVE: &str = "live capacity (/proc/meminfo, /proc/pressure/memory, /sys/class/power_supply)";
/// The most entries of `/sys/class/power_supply` that are looked at.
pub const MAX_POWER_SUPPLIES: usize = 64;
/// The monitor's state file under the data dir.
pub const FILE_NAME: &str = "agent-live.json";

/// What one sample reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Parts {
    /// The power state only: the 5 s sample in `fixed` mode.
    Power,
    /// Everything: the 5 s sample in `available` mode.
    All,
    /// `/proc/meminfo`, PSI and the lease cgroups: the fresh sample of a lease's admission. The host report and the
    /// power state stay as last read.
    Memory,
}

/// The power state as read, for `status` and `doctor`. Local only: the hub learns `battery_paused` and nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PowerNow {
    /// No system battery: the node never pauses for power.
    NoBattery,
    /// A system battery, and external power.
    External,
    /// A system battery and no external power.
    Battery,
    /// Not read, or not known (WSL2 without a fresh host report).
    Unknown,
}

/// What a [`Source`] read.
#[derive(Debug, Clone, PartialEq)]
pub struct Reading {
    /// The sample, for [`Live::observe`].
    pub sample: Sample,
    /// The power state.
    pub power: PowerNow,
    /// WSL2 only: the age of the host report that was used, or why there is none to use.
    pub host_report: Option<Result<Duration, Unusable>>,
    /// The read did not finish within its deadline: nothing is known. The memory then fails closed like any
    /// unreadable `/proc/meminfo`, and the battery pause stays as it was.
    pub failed: bool,
}

impl Reading {
    /// A reading of `sample` on native Linux.
    #[must_use]
    pub fn of(sample: Sample) -> Self {
        Self {
            sample,
            power: if sample.on_battery {
                PowerNow::Battery
            } else {
                PowerNow::External
            },
            host_report: None,
            failed: false,
        }
    }

    /// The read that did not finish.
    #[must_use]
    pub fn failed() -> Self {
        Self {
            sample: Sample {
                meminfo: None,
                leases_mb: 0,
                psi: Psi::Unreadable,
                host: None,
                on_battery: false,
            },
            power: PowerNow::Unknown,
            host_report: None,
            failed: true,
        }
    }
}

/// What the node's running leases use of its memory now ([`crate::executor::Executor::leases_memory_mb`]). Blocking.
pub trait LeaseMemory: Send + Sync + fmt::Debug + 'static {
    /// In MiB: each lease cgroup's `memory.current`, capped at the lease's reservation, summed.
    fn leases_memory_mb(&self) -> u64;
}

/// Where the monitor reads the machine.
pub trait Source: Send + Sync + fmt::Debug + 'static {
    /// One read of `parts`. Bounded: it answers within [`SAMPLE_DEADLINE`], with [`Reading::failed`] if need be.
    fn sample(&self, parts: Parts) -> BoxFuture<'_, Reading>;
}

/// The real [`Source`]: this machine, through [`Host`].
#[derive(Clone)]
pub struct HostSource {
    host: Host,
    platform: Platform,
    data_dir: PathBuf,
    leases: Option<Weak<dyn LeaseMemory>>,
    boot_clock: Arc<dyn Fn() -> Duration + Send + Sync>,
}

impl fmt::Debug for HostSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostSource")
            .field("platform", &self.platform)
            .field("data_dir", &self.data_dir)
            .finish_non_exhaustive()
    }
}

impl HostSource {
    /// The source of a node of `platform` whose host report, on WSL2, is kept under `data_dir`.
    #[must_use]
    pub fn new(host: Host, platform: Platform, data_dir: impl Into<PathBuf>) -> Self {
        Self {
            host,
            platform,
            data_dir: data_dir.into(),
            leases: None,
            boot_clock: Arc::new(crate::host_report::boottime),
        }
    }

    /// Counts what the leases of `leases` use (the executor). Weak: the executor holds the monitor.
    #[must_use]
    pub fn with_leases(mut self, leases: Weak<dyn LeaseMemory>) -> Self {
        self.leases = Some(leases);
        self
    }

    /// Another clock than `CLOCK_BOOTTIME` for the host report's age (tests).
    #[must_use]
    pub fn with_boot_clock(mut self, clock: Arc<dyn Fn() -> Duration + Send + Sync>) -> Self {
        self.boot_clock = clock;
        self
    }

    /// The reads themselves. Blocking.
    fn read(&self, parts: Parts) -> Reading {
        let (meminfo, psi, leases_mb) = if parts == Parts::Power {
            (None, Psi::Absent, 0)
        } else {
            let meminfo = self
                .host
                .read("/proc/meminfo")
                .ok()
                .as_deref()
                .and_then(crate::parse::meminfo);
            let psi = match self.host.read("/proc/pressure/memory") {
                Ok(text) => crate::parse::psi_some_avg10(&text).map_or(Psi::Unreadable, Psi::Value),
                // A kernel without PSI.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Psi::Absent,
                Err(_) => Psi::Unreadable,
            };
            let leases_mb = self
                .leases
                .as_ref()
                .and_then(Weak::upgrade)
                .map_or(0, |leases| leases.leases_memory_mb());
            (meminfo, psi, leases_mb)
        };
        let (power, host, host_report) = match (parts, self.platform) {
            (Parts::Memory, _) => (PowerNow::Unknown, None, None),
            (_, Platform::Linux) => (self.power_supplies(), None, None),
            // Never `/sys/class/power_supply` here: it describes the VM, not Windows.
            (_, Platform::Wsl2) => {
                let own_uid = rustix::process::geteuid().as_raw();
                match crate::host_report::read(&self.data_dir, own_uid, (self.boot_clock)()) {
                    Ok((report, age)) => {
                        let power = match report.power {
                            HostPower::Ac => PowerNow::External,
                            HostPower::Battery => PowerNow::Battery,
                            HostPower::NoBattery => PowerNow::NoBattery,
                            HostPower::Unknown => PowerNow::Unknown,
                        };
                        let windows = MemInfo {
                            total_mb: report.total_mb,
                            available_mb: report.available_mb,
                        };
                        (power, (parts == Parts::All).then_some(windows), Some(Ok(age)))
                    }
                    Err(why) => (PowerNow::Unknown, None, Some(Err(why))),
                }
            }
        };
        Reading {
            sample: Sample {
                meminfo,
                leases_mb,
                psi,
                host,
                on_battery: power == PowerNow::Battery,
            },
            power,
            host_report,
            failed: false,
        }
    }

    /// `/sys/class/power_supply` (native Linux). An entry whose `type` cannot be read is skipped.
    fn power_supplies(&self) -> PowerNow {
        const DIR: &str = "/sys/class/power_supply";
        let supplies: Vec<PowerSupply> = self
            .host
            .list_dir(DIR, MAX_POWER_SUPPLIES)
            .into_iter()
            .filter_map(|name| {
                let file = |file: &str| self.host.read(format!("{DIR}/{name}/{file}")).ok();
                let kind = file("type")?;
                Some(PowerSupply::from_files(
                    &kind,
                    file("scope").as_deref(),
                    file("online").as_deref(),
                    file("status").as_deref(),
                ))
            })
            .collect();
        match crate::parse::power(&supplies) {
            Power::NoBattery => PowerNow::NoBattery,
            Power::External => PowerNow::External,
            Power::Battery => PowerNow::Battery,
        }
    }
}

impl Source for HostSource {
    fn sample(&self, parts: Parts) -> BoxFuture<'_, Reading> {
        Box::pin(async move {
            // A read that hangs keeps its token: every later sample fails, and the offer goes to 0 (fail closed).
            let Some(token) = self.host.flights().start(FLIGHT_LIVE) else {
                return Reading::failed();
            };
            let this = self.clone();
            let read = tokio::task::spawn_blocking(move || {
                let reading = this.read(parts);
                drop(token);
                reading
            });
            match tokio::time::timeout(SAMPLE_DEADLINE, read).await {
                Ok(Ok(reading)) => reading,
                _ => Reading::failed(),
            }
        })
    }
}

/// What the running agent leaves in `<data_dir>/agent-live.json` for `p2pc-agent status` and `doctor`: where its
/// rules stand. It changes when the offer does, not at every sample, so the file is rarely written.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveState {
    /// `share.memory_mode`.
    pub memory_mode: MemoryMode,
    /// `share.on_battery`.
    pub on_battery: OnBattery,
    /// The owner's memory cap, in MiB, once an inventory was built.
    pub memory_cap_mb: Option<u64>,
    /// The memory offered now, in MiB (`available` mode, once the cap is known).
    pub offered_memory_mb: Option<u64>,
    /// What sets it.
    pub memory_limited_by: Option<MemoryLimitedBy>,
    /// How memory pressure stands (`available` mode).
    pub pressure: Option<PressureState>,
    /// The node is paused for new jobs because it runs on battery.
    pub battery_paused: bool,
    /// `/proc/meminfo` could not be read for more than 15 s: the offer is 0.
    pub meminfo_unreadable: bool,
}

/// `<data_dir>/agent-live.json`, mode 0600, replaced atomically.
#[derive(Debug, Clone)]
pub struct LiveFile {
    path: PathBuf,
}

impl LiveFile {
    /// The file of `data_dir`.
    #[must_use]
    pub fn in_dir(data_dir: &Path) -> Self {
        Self {
            path: data_dir.join(FILE_NAME),
        }
    }

    /// Where it is.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Replaces the file. A failure is logged, never fatal: the agent runs without it.
    pub fn write(&self, state: &LiveState) {
        let written = serde_json::to_vec(state)
            .map_err(std::io::Error::other)
            .and_then(|json| crate::connection::state::write_atomic(&self.path, &json));
        if let Err(e) = written {
            tracing::warn!(path = %self.path.display(), error = %e, "cannot write the live capacity state");
        }
    }

    /// Removes the file: what an earlier run left is not this run's.
    pub fn reset(&self) {
        let _ = std::fs::remove_file(&self.path);
    }

    /// The state, when there is a readable one.
    #[must_use]
    pub fn read(&self) -> Option<LiveState> {
        serde_json::from_slice(&std::fs::read(&self.path).ok()?).ok()
    }
}

struct State {
    live: Live,
    /// The owner's cap as last seen (an inventory built, a lease checked).
    cap_mb: Option<u64>,
    /// Windows' figures as last read by a 5 s sample.
    host: Option<MemInfo>,
    /// The power state as last read by a 5 s sample.
    on_battery: bool,
    /// The memory mode the last sample was taken under.
    sampled_mode: Option<MemoryMode>,
    /// What the file holds.
    written: Option<LiveState>,
}

struct Inner {
    source: Arc<dyn Source>,
    share: watch::Receiver<Share>,
    /// Time zero of the [`Live`].
    origin: tokio::time::Instant,
    state: Mutex<State>,
    /// One read at a time, so the samples reach the [`Live`] in the order they were taken.
    sampling: tokio::sync::Mutex<()>,
    changed: Notify,
    file: OnceLock<LiveFile>,
}

/// The agent's live capacity. Cheap to clone: every clone is the same monitor.
#[derive(Clone)]
pub struct Monitor {
    inner: Arc<Inner>,
}

impl fmt::Debug for Monitor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Monitor")
            .field("source", &self.inner.source)
            .finish_non_exhaustive()
    }
}

impl Monitor {
    /// A monitor that reads `source` and follows the owner's `share`. It reads nothing until [`Monitor::sample`] or
    /// [`Monitor::run`].
    #[must_use]
    pub fn new(source: Arc<dyn Source>, share: watch::Receiver<Share>) -> Self {
        Self {
            inner: Arc::new(Inner {
                source,
                share,
                origin: tokio::time::Instant::now(),
                state: Mutex::new(State {
                    live: Live::new(),
                    cap_mb: None,
                    host: None,
                    on_battery: false,
                    sampled_mode: None,
                    written: None,
                }),
                sampling: tokio::sync::Mutex::new(()),
                changed: Notify::new(),
                file: OnceLock::new(),
            }),
        }
    }

    /// Also keeps `file` up to date.
    #[must_use]
    pub fn with_file(self, file: LiveFile) -> Self {
        let _ = self.inner.file.set(file);
        self
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.inner.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What the owner's share says now.
    #[must_use]
    pub fn settings(&self) -> Settings {
        Settings::of(&self.inner.share.borrow())
    }

    fn now(&self) -> Duration {
        self.inner.origin.elapsed()
    }

    /// One 5 s sample: reads the machine, takes it into the rules, and wakes [`Monitor::changed`].
    pub async fn sample(&self) {
        let parts = match self.settings().mode {
            MemoryMode::Available => Parts::All,
            MemoryMode::Fixed => Parts::Power,
        };
        self.take(parts).await;
    }

    async fn take(&self, parts: Parts) {
        let _one_at_a_time = self.inner.sampling.lock().await;
        let settings = self.settings();
        let reading = self.inner.source.sample(parts).await;
        let now = self.now();
        let mut sample = reading.sample;
        let to_write = {
            let mut state = self.lock();
            if parts == Parts::Memory {
                // A lease's admission reads the memory again; the power state and Windows' figures are as last read.
                sample.on_battery = state.on_battery;
                sample.host = state.host;
            } else if reading.failed {
                // A read that told nothing lifts no pause. Windows' figures are gone with it: the VM's own, which
                // fail closed.
                sample.on_battery = state.on_battery;
                state.host = None;
            } else {
                state.on_battery = sample.on_battery;
                state.host = sample.host;
            }
            if parts != Parts::Memory {
                state.sampled_mode = Some(settings.mode);
            }
            state.live.observe(now, &settings, &sample);
            let current = Self::state_of(&state, &settings);
            if self.inner.file.get().is_some() && state.written.as_ref() != Some(&current) {
                state.written = Some(current.clone());
                Some(current)
            } else {
                None
            }
        };
        if let (Some(state), Some(file)) = (to_write, self.inner.file.get().cloned()) {
            // Off the runtime, and before the next sample: two writes never cross.
            let _ = tokio::task::spawn_blocking(move || file.write(&state)).await;
        }
        self.inner.changed.notify_one();
    }

    /// Samples every [`super::SAMPLE_INTERVAL`], and once more whenever the owner's share changes, until `stop` says
    /// so (or is dropped). The first sample is taken at once.
    pub async fn run(self, mut stop: watch::Receiver<bool>) {
        let mut share = self.inner.share.clone();
        share.mark_unchanged();
        let mut share_open = true;
        let mut tick = tokio::time::interval(super::SAMPLE_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            if *stop.borrow() {
                return;
            }
            tokio::select! {
                _ = tick.tick() => {}
                changed = share.changed(), if share_open => {
                    share_open = changed.is_ok();
                    if !share_open {
                        continue;
                    }
                }
                stopped = stop.changed() => {
                    if stopped.is_err() {
                        return;
                    }
                    continue;
                }
            }
            self.sample().await;
        }
    }

    /// Resolves once a sample was taken since the last time it resolved. For one waiter: the session.
    pub async fn changed(&self) {
        self.inner.changed.notified().await;
    }

    /// Whether the last 5 s sample was taken under the memory mode in force. Right after the owner changes the mode it
    /// is not, for the moment it takes [`Monitor::run`] to sample again: what [`Monitor::offered`] says then is not
    /// worth sending.
    #[must_use]
    pub fn settled(&self) -> bool {
        self.lock().sampled_mode == Some(self.settings().mode)
    }

    /// What the node offers now, with `cap_mb` as the owner's memory cap.
    #[must_use]
    pub fn offered(&self, cap_mb: u64) -> Offered {
        let settings = self.settings();
        self.lock().live.offered(&settings, cap_mb)
    }

    /// Puts what the node offers now into an outgoing inventory whose `offered.memory_mb` is the owner's cap
    /// ([`Offered::apply`]), and returns it for [`Monitor::sent`].
    pub fn apply(&self, inventory: &mut Inventory) -> Offered {
        let settings = self.settings();
        let cap_mb = inventory.offered.memory_mb;
        let offered = {
            let mut state = self.lock();
            state.cap_mb = Some(cap_mb);
            state.live.offered(&settings, cap_mb)
        };
        offered.apply(inventory);
        offered
    }

    /// An inventory carrying `offered` went to the hub just now (`Hello` or `InventoryUpdate`).
    pub fn sent(&self, offered: Offered) {
        let now = self.now();
        self.lock().live.sent(now, offered);
    }

    /// Whether what the node offers now should go to the hub ([`Live::wants_update`]).
    #[must_use]
    pub fn wants_update(&self, cap_mb: u64) -> bool {
        let (now, settings) = (self.now(), self.settings());
        self.lock().live.wants_update(now, &settings, cap_mb)
    }

    /// Whether an `InventoryUpdate` may go out now: not within 5 s of the last inventory sent.
    #[must_use]
    pub fn may_update(&self) -> bool {
        let now = self.now();
        self.lock().live.may_update(now)
    }

    /// When the next `InventoryUpdate` may go out; `None` when nothing was sent yet.
    #[must_use]
    pub fn update_allowed_at(&self) -> Option<tokio::time::Instant> {
        self.lock().live.update_allowed_at().map(|at| self.inner.origin + at)
    }

    /// Whether the node is paused for new jobs because it runs on battery.
    #[must_use]
    pub fn battery_paused(&self) -> bool {
        self.offered(0).battery_paused
    }

    /// Where the rules stand: what [`LiveFile`] holds.
    #[must_use]
    pub fn state(&self) -> LiveState {
        let settings = self.settings();
        Self::state_of(&self.lock(), &settings)
    }

    fn state_of(state: &State, settings: &Settings) -> LiveState {
        let available = settings.mode == MemoryMode::Available;
        let offered = state.cap_mb.map(|cap_mb| state.live.offered(settings, cap_mb));
        LiveState {
            memory_mode: settings.mode,
            on_battery: settings.on_battery,
            memory_cap_mb: state.cap_mb,
            offered_memory_mb: offered.and_then(|o| o.memory_mb),
            memory_limited_by: offered.and_then(|o| o.limited_by),
            pressure: available.then(|| state.live.pressure()),
            battery_paused: state.live.offered(settings, 0).battery_paused,
            meminfo_unreadable: available && state.live.meminfo_unreadable(),
        }
    }
}

impl Admission for Monitor {
    fn check(&self, cap_mb: u64) -> BoxFuture<'_, Gate> {
        Box::pin(async move {
            // `fixed` mode reads nothing for a lease: the cap decides, as in H1, and the battery pause is the one the
            // 5 s samples keep.
            if self.settings().mode == MemoryMode::Available {
                self.take(Parts::Memory).await;
            }
            let settings = self.settings();
            let mut state = self.lock();
            state.cap_mb = Some(cap_mb);
            let offered = state.live.offered(&settings, cap_mb);
            Gate {
                battery_paused: offered.battery_paused,
                memory_mb: offered.memory_mb,
            }
        })
    }

    fn refused_for_memory(&self) {
        self.lock().live.refused_for_memory();
        // The session looks again: the lower figure goes out as soon as the 5 s rule allows.
        self.inner.changed.notify_one();
    }
}

/// The host report, for `status` and `doctor` (WSL2 only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HostReportView {
    /// `fresh`, `stale`, `missing` or `unusable`.
    pub state: &'static str,
    /// Its age in seconds, when it is fresh.
    pub age_s: Option<u64>,
}

/// What `p2pc-agent status --json` and `doctor` show of live capacity (H2 §8.10 "Where it shows"). Local only.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct LiveStatus {
    /// `share.memory_mode`.
    pub memory_mode: MemoryMode,
    /// `share.on_battery`.
    pub on_battery: OnBattery,
    /// The owner's memory cap, in MiB.
    pub memory_cap_mb: Option<u64>,
    /// The memory offered now, in MiB: the running agent's figure, else what this read gives.
    pub offered_memory_mb: Option<u64>,
    /// What sets it (`available` mode).
    pub memory_limited_by: Option<MemoryLimitedBy>,
    /// The owner's margin, in MiB: `max(2 GiB, 10 % of MemTotal)` (`available` mode).
    pub reserve_mb: Option<u64>,
    /// `MemAvailable` now, in MiB (`available` mode).
    pub mem_available_mb: Option<u64>,
    /// PSI's memory `some avg10` now (`available` mode, a kernel with PSI).
    pub psi_some_avg10: Option<f64>,
    /// How memory pressure stands (`available` mode).
    pub pressure: Option<PressureState>,
    /// The power state now.
    pub power: PowerNow,
    /// The node is paused for new jobs because it runs on battery.
    pub battery_paused: bool,
    /// WSL2 only: the host report.
    pub host_report: Option<HostReportView>,
    /// `psi_unavailable`, `meminfo_unreadable`, `host_report_stale`. None of them stops the node.
    pub notes: Vec<&'static str>,
}

/// Doctor's note for a kernel without PSI.
pub const NOTE_PSI_UNAVAILABLE: &str = "psi_unavailable";
/// Doctor's note for an unreadable `/proc/meminfo`.
pub const NOTE_MEMINFO_UNREADABLE: &str = "meminfo_unreadable";
/// Doctor's note for a WSL2 node without a fresh host report.
pub const NOTE_HOST_REPORT_STALE: &str = "host_report_stale";

/// Live capacity as `status` and `doctor` show it: one read of `source` now, with where the running agent's rules
/// stand (`agent`, from its [`LiveFile`]) when there is one; without it, the figures are what this one read gives.
pub async fn status(
    source: &dyn Source,
    share: &Share,
    platform: Platform,
    cap_mb: Option<u64>,
    agent: Option<LiveState>,
) -> LiveStatus {
    let settings = Settings::of(share);
    let available = settings.mode == MemoryMode::Available;
    let reading = source.sample(if available { Parts::All } else { Parts::Power }).await;
    // What this one read gives: no history, so no hysteresis and no hold.
    let mut live = Live::new();
    live.observe(Duration::ZERO, &settings, &reading.sample);
    // An agent that has not taken up a changed share yet says nothing about this one.
    let agent = agent.filter(|a| a.memory_mode == settings.mode && a.on_battery == settings.on_battery);
    let cap_mb = agent.as_ref().and_then(|a| a.memory_cap_mb).or(cap_mb);
    let (offered_memory_mb, memory_limited_by) = if available {
        match agent.as_ref().filter(|a| a.offered_memory_mb.is_some()) {
            Some(agent) => (agent.offered_memory_mb, agent.memory_limited_by),
            None => {
                let now = cap_mb.map(|cap_mb| live.offered(&settings, cap_mb));
                (now.and_then(|o| o.memory_mb), now.and_then(|o| o.limited_by))
            }
        }
    } else {
        (cap_mb, None)
    };
    let meminfo = reading.sample.meminfo;
    let view = |state, age_s| HostReportView { state, age_s };
    let host_report = (platform == Platform::Wsl2).then_some(match reading.host_report {
        Some(Ok(age)) => view("fresh", Some(age.as_secs())),
        Some(Err(Unusable::Stale)) => view("stale", None),
        Some(Err(Unusable::Missing)) => view("missing", None),
        Some(Err(_)) | None => view("unusable", None),
    });
    let mut notes = Vec::new();
    if available && reading.sample.psi == Psi::Absent && !reading.failed {
        notes.push(NOTE_PSI_UNAVAILABLE);
    }
    if available && (meminfo.is_none() || agent.as_ref().is_some_and(|a| a.meminfo_unreadable)) {
        notes.push(NOTE_MEMINFO_UNREADABLE);
    }
    // Without a fresh report a WSL2 node follows the VM alone and cannot tell that Windows runs on battery.
    let needs_report = available || settings.on_battery == OnBattery::Pause;
    if needs_report && host_report.as_ref().is_some_and(|r| r.state != "fresh") {
        notes.push(NOTE_HOST_REPORT_STALE);
    }
    LiveStatus {
        memory_mode: settings.mode,
        on_battery: settings.on_battery,
        memory_cap_mb: cap_mb,
        offered_memory_mb,
        memory_limited_by,
        reserve_mb: meminfo.filter(|_| available).map(|m| super::reserve_mb(m.total_mb)),
        mem_available_mb: meminfo.filter(|_| available).map(|m| m.available_mb),
        psi_some_avg10: match reading.sample.psi {
            Psi::Value(v) if available => Some(v),
            _ => None,
        },
        pressure: available.then(|| {
            agent
                .as_ref()
                .and_then(|a| a.pressure)
                .unwrap_or_else(|| live.pressure())
        }),
        power: reading.power,
        battery_paused: agent
            .as_ref()
            .map_or_else(|| live.offered(&settings, 0).battery_paused, |a| a.battery_paused),
        host_report,
        notes,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use crate::host_report::{HostPower, HostReport};

    const GIB: u64 = 1024;

    fn put(root: &Path, rel: &str, text: &str) {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn meminfo(total_mb: u64, available_mb: u64) -> String {
        format!(
            "MemTotal:       {} kB\nMemFree:        1 kB\nMemAvailable:   {} kB\n",
            total_mb * 1024,
            available_mb * 1024
        )
    }

    #[derive(Debug)]
    struct Leases(u64);

    impl LeaseMemory for Leases {
        fn leases_memory_mb(&self) -> u64 {
            self.0
        }
    }

    fn available_share() -> Share {
        Share {
            memory_mode: MemoryMode::Available,
            ..Share::default()
        }
    }

    /// SI-H2-24, H2 §8.10 "Sampling": the agent reads `/proc/meminfo`, the lease cgroups, `/proc/pressure/memory` when
    /// it exists and `/sys/class/power_supply` through the same seam as its detection, so this runs on a fake `/proc`
    /// and `/sys`.
    #[tokio::test]
    async fn the_host_source_reads_memory_pressure_leases_and_power_from_the_hosts_files() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        put(root, "proc/meminfo", &meminfo(16 * GIB, 10 * GIB));
        let leases: Arc<dyn LeaseMemory> = Arc::new(Leases(1500));
        let source = HostSource::new(Host::with_root(root), Platform::Linux, root.join("data"))
            .with_leases(Arc::downgrade(&leases));
        // No PSI file, no power supply directory: a kernel without PSI, a machine without a battery.
        let r = source.sample(Parts::All).await;
        let plain = Sample {
            meminfo: Some(MemInfo {
                total_mb: 16 * GIB,
                available_mb: 10 * GIB,
            }),
            leases_mb: 1500,
            psi: Psi::Absent,
            host: None,
            on_battery: false,
        };
        assert_eq!(r.sample, plain);
        assert_eq!(r.power, PowerNow::NoBattery);
        assert_eq!(r.host_report, None, "not a WSL2 node");
        assert!(!r.failed);
        // PSI.
        put(
            root,
            "proc/pressure/memory",
            "some avg10=25.00 avg60=1.00 avg300=0.10 total=1\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
        );
        assert_eq!(source.sample(Parts::All).await.sample.psi, Psi::Value(25.0));
        put(root, "proc/pressure/memory", "some avg60=1.00\n");
        assert_eq!(source.sample(Parts::All).await.sample.psi, Psi::Unreadable);
        // A laptop on its battery, then plugged in; a mouse's battery changes nothing.
        put(root, "sys/class/power_supply/BAT0/type", "Battery\n");
        put(root, "sys/class/power_supply/BAT0/status", "Discharging\n");
        put(root, "sys/class/power_supply/AC/type", "Mains\n");
        put(root, "sys/class/power_supply/AC/online", "0\n");
        put(root, "sys/class/power_supply/hid-mouse/type", "Battery\n");
        put(root, "sys/class/power_supply/hid-mouse/scope", "Device\n");
        put(root, "sys/class/power_supply/hid-mouse/status", "Discharging\n");
        let r = source.sample(Parts::All).await;
        assert!(r.sample.on_battery);
        assert_eq!(r.power, PowerNow::Battery);
        put(root, "sys/class/power_supply/AC/online", "1\n");
        let r = source.sample(Parts::All).await;
        assert!(!r.sample.on_battery);
        assert_eq!(r.power, PowerNow::External);
        // `fixed` mode: the memory part is not read at all; the power state is.
        put(root, "sys/class/power_supply/AC/online", "0\n");
        let r = source.sample(Parts::Power).await;
        assert_eq!(
            r.sample,
            Sample {
                meminfo: None,
                leases_mb: 0,
                psi: Psi::Absent,
                host: None,
                on_battery: true,
            }
        );
        assert!(!r.failed);
        // A lease's admission: the memory part alone.
        let r = source.sample(Parts::Memory).await;
        assert_eq!(
            r.sample,
            Sample {
                psi: Psi::Unreadable,
                ..plain
            }
        );
        assert_eq!(r.power, PowerNow::Unknown);
        // An unreadable `/proc/meminfo` is no figure, never a guess. The leases dropped with the executor read as 0.
        std::fs::remove_file(root.join("proc/meminfo")).unwrap();
        drop(leases);
        let r = source.sample(Parts::All).await;
        assert_eq!(r.sample.meminfo, None);
        assert_eq!(r.sample.leases_mb, 0);
        assert!(!r.failed, "the read finished; it found no figure");
    }

    /// SI-H2-24, H2 §8.10 "WSL2": the agent never reads `/sys/class/power_supply` there; only a fresh host report
    /// bounds the offer and only its `power: "battery"` pauses the node. Without one, the VM's figures alone.
    #[tokio::test]
    async fn on_wsl2_only_a_fresh_host_report_counts() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let data = root.join("data");
        std::fs::create_dir_all(&data).unwrap();
        put(root, "proc/meminfo", &meminfo(16 * GIB, 14 * GIB));
        // The VM's own power supply says "on battery": not Windows' state, never read.
        put(root, "sys/class/power_supply/BAT1/type", "Battery\n");
        put(root, "sys/class/power_supply/BAT1/status", "Discharging\n");
        let boot = Arc::new(AtomicU64::new(100));
        let clock = boot.clone();
        let source = HostSource::new(Host::with_root(root), Platform::Wsl2, data.clone())
            .with_boot_clock(Arc::new(move || Duration::from_secs(clock.load(Ordering::SeqCst))));
        let r = source.sample(Parts::All).await;
        assert!(r.sample.meminfo.is_some());
        assert_eq!(r.sample.host, None);
        assert!(!r.sample.on_battery, "no report: no battery pause");
        assert_eq!(r.power, PowerNow::Unknown);
        assert_eq!(r.host_report, Some(Err(Unusable::Missing)));
        // The app reports: Windows has 5 GiB of 32 left and runs on battery.
        let report = |power: HostPower| HostReport {
            total_mb: 32 * GIB,
            available_mb: 5 * GIB,
            power,
        };
        crate::host_report::write(&data, &report(HostPower::Battery), Duration::from_secs(100)).unwrap();
        boot.store(105, Ordering::SeqCst);
        let r = source.sample(Parts::All).await;
        assert_eq!(
            r.sample.host,
            Some(MemInfo {
                total_mb: 32 * GIB,
                available_mb: 5 * GIB
            })
        );
        assert!(r.sample.on_battery);
        assert_eq!(r.power, PowerNow::Battery);
        assert_eq!(r.host_report, Some(Ok(Duration::from_secs(5))));
        // `fixed` mode still pauses on Windows' battery, and takes no memory figure.
        let r = source.sample(Parts::Power).await;
        assert!(r.sample.on_battery);
        assert_eq!(r.sample.host, None);
        // Only `battery` pauses.
        for (power, shown) in [
            (HostPower::Ac, PowerNow::External),
            (HostPower::NoBattery, PowerNow::NoBattery),
            (HostPower::Unknown, PowerNow::Unknown),
        ] {
            crate::host_report::write(&data, &report(power), Duration::from_secs(105)).unwrap();
            let r = source.sample(Parts::All).await;
            assert!(!r.sample.on_battery, "{power:?}");
            assert_eq!(r.power, shown);
            assert!(r.sample.host.is_some());
        }
        // 16 s later the report is stale (the app was closed): the VM alone, and no pause.
        crate::host_report::write(&data, &report(HostPower::Battery), Duration::from_secs(105)).unwrap();
        boot.store(121, Ordering::SeqCst);
        let r = source.sample(Parts::All).await;
        assert_eq!(r.sample.host, None);
        assert!(!r.sample.on_battery);
        assert_eq!(r.host_report, Some(Err(Unusable::Stale)));
    }

    /// A source the test sets: what the next samples read, and which parts each sample asked for. Like the real one,
    /// a sample of [`Parts::Memory`] carries no host report and no power state.
    #[derive(Debug)]
    struct Scripted {
        reading: Mutex<Reading>,
        asked: Mutex<Vec<Parts>>,
    }

    impl Scripted {
        fn new(sample: Sample) -> Arc<Self> {
            Arc::new(Self {
                reading: Mutex::new(Reading::of(sample)),
                asked: Mutex::new(Vec::new()),
            })
        }

        fn set(&self, sample: Sample) {
            *self.reading.lock().unwrap() = Reading::of(sample);
        }
    }

    impl Source for Scripted {
        fn sample(&self, parts: Parts) -> BoxFuture<'_, Reading> {
            self.asked.lock().unwrap().push(parts);
            let mut reading = self.reading.lock().unwrap().clone();
            if parts == Parts::Memory && !reading.failed {
                reading.sample.host = None;
                reading.sample.on_battery = false;
                reading.power = PowerNow::Unknown;
                reading.host_report = None;
            }
            Box::pin(async move { reading })
        }
    }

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

    /// SI-H2-24, H2 §8.10 "Lease acceptance": an admission is answered from a fresh sample of the memory, not from the
    /// offer last sent, with the power state and the host report as last read; in `fixed` mode it reads nothing; and a
    /// `memory_unavailable` answer makes the next difference go out.
    #[tokio::test(start_paused = true)]
    async fn an_admission_is_answered_from_a_fresh_sample() {
        let cap = 12 * GIB;
        let source = Scripted::new(mem(14 * GIB));
        let (share, share_rx) = watch::channel(available_share());
        let monitor = Monitor::new(source.clone(), share_rx);
        monitor.sample().await;
        assert_eq!(*source.asked.lock().unwrap(), [Parts::All]);
        let full = monitor.offered(cap);
        assert_eq!(full.memory_mb, Some(cap));
        monitor.sent(full);
        assert!(!monitor.wants_update(cap));
        // The machine fills up between two samples: the offer the monitor has is still the old one, the gate's is not.
        source.set(mem(6 * GIB + 300));
        assert_eq!(monitor.offered(cap).memory_mb, Some(cap));
        let gate = monitor.check(cap).await;
        assert_eq!(
            gate,
            Gate {
                battery_paused: false,
                memory_mb: Some(4 * GIB + 256)
            }
        );
        assert_eq!(*source.asked.lock().unwrap(), [Parts::All, Parts::Memory]);
        assert_eq!(monitor.offered(cap).limited_by, Some(MemoryLimitedBy::FreeMemory));
        assert!(monitor.wants_update(cap), "a big fall");
        // The session is woken by every sample.
        tokio::time::timeout(Duration::from_secs(1), monitor.changed())
            .await
            .expect("woken");
        tokio::time::advance(Duration::from_secs(5)).await;
        monitor.sent(monitor.offered(cap));
        // A small fall is not sent for a minute, unless a lease was refused for it.
        source.set(mem(6 * GIB + 100));
        assert_eq!(monitor.check(cap).await.memory_mb, Some(4 * GIB));
        assert!(!monitor.wants_update(cap));
        monitor.refused_for_memory();
        assert!(monitor.wants_update(cap));
        assert!(!monitor.may_update(), "but never within 5 s of the last inventory");
        let allowed = monitor.update_allowed_at().unwrap();
        assert_eq!(
            allowed.duration_since(tokio::time::Instant::now()),
            Duration::from_secs(5)
        );
        tokio::time::advance(Duration::from_secs(5)).await;
        assert!(monitor.may_update());
        // A 5 s sample finds the node on battery, and Windows with less free than the VM (a host report). An admission
        // reads the memory again and keeps both as last read.
        let windows = MemInfo {
            total_mb: 32 * GIB,
            available_mb: 5 * GIB,
        };
        source.set(Sample {
            on_battery: true,
            host: Some(windows),
            ..mem(6 * GIB + 100)
        });
        monitor.sample().await;
        assert!(monitor.battery_paused());
        let gate = monitor.check(cap).await;
        assert_eq!(
            gate,
            Gate {
                battery_paused: true,
                // 5120 MiB − 10 % of 32 GiB (3277 MiB) = 1843 MiB, rounded down to a multiple of 256.
                memory_mb: Some(1792)
            }
        );
        assert_eq!(
            monitor.offered(cap).limited_by,
            Some(MemoryLimitedBy::WindowsFreeMemory)
        );
        // `fixed` mode: no memory figure, and nothing is read for a lease; the battery state is the one last sampled.
        share.send_replace(Share::default());
        source.asked.lock().unwrap().clear();
        let gate = monitor.check(cap).await;
        assert_eq!(
            gate,
            Gate {
                battery_paused: true,
                memory_mb: None
            }
        );
        assert!(source.asked.lock().unwrap().is_empty());
        monitor.sample().await;
        assert_eq!(*source.asked.lock().unwrap(), [Parts::Power]);
        // The owner lets it run on battery.
        share.send_replace(Share {
            on_battery: OnBattery::Run,
            ..Share::default()
        });
        assert_eq!(monitor.check(cap).await, Gate::OPEN);
        assert!(!monitor.battery_paused());
    }

    /// H2 §8.10: a read that did not finish (a hung `/proc`) is a failed sample: the memory fails closed after 15 s,
    /// and the battery pause stays as it was, never lifted by a read that told nothing.
    #[tokio::test(start_paused = true)]
    async fn a_failed_read_keeps_the_battery_state_and_fails_the_memory_closed() {
        let cap = 12 * GIB;
        let source = Scripted::new(Sample {
            on_battery: true,
            ..mem(14 * GIB)
        });
        let (_share, share_rx) = watch::channel(available_share());
        let monitor = Monitor::new(source.clone(), share_rx);
        monitor.sample().await;
        assert!(monitor.battery_paused());
        assert_eq!(monitor.offered(cap).memory_mb, Some(cap));
        *source.reading.lock().unwrap() = Reading::failed();
        for _ in 0..20 {
            tokio::time::advance(Duration::from_secs(5)).await;
            monitor.sample().await;
            assert!(monitor.battery_paused(), "100 s of failed reads are not 60 s of power");
        }
        assert_eq!(monitor.offered(cap).memory_mb, Some(0));
        assert!(monitor.state().meminfo_unreadable);
    }

    /// The 5 s sampler: one sample at once, then one every 5 s, until it is told to stop.
    #[tokio::test(start_paused = true)]
    async fn the_monitor_samples_every_5_s_until_it_is_stopped() {
        let source = Scripted::new(mem(14 * GIB));
        let (_share, share_rx) = watch::channel(available_share());
        let monitor = Monitor::new(source.clone(), share_rx);
        let (stop, stop_rx) = watch::channel(false);
        let task = tokio::spawn(monitor.clone().run(stop_rx));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(source.asked.lock().unwrap().len(), 1, "at once");
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert_eq!(source.asked.lock().unwrap().len(), 13);
        assert_eq!(monitor.offered(12 * GIB).memory_mb, Some(12 * GIB));
        stop.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("stops")
            .unwrap();
    }

    fn inventory() -> Inventory {
        serde_json::from_value(serde_json::json!({
            "hostname": "node-1", "platform": "linux", "cpu": {"model": "Example CPU", "cores": 8},
            "memory_mb": 16384, "os": "Ubuntu 24.04", "arch": "x86_64", "gpu_status": {"status": "not_found"},
            "offered": {"cpu": 6.0, "memory_mb": 12288, "gpu": 0}, "agent_version": "0.1.0",
        }))
        .unwrap()
    }

    /// H2 §8.10 "Where it shows": the running agent leaves where its rules stand in the data dir, mode 0600, for
    /// `p2pc-agent status --json` and `doctor`. It is written when that changes, not at every sample.
    #[tokio::test]
    async fn the_running_agent_leaves_its_state_in_the_data_dir() {
        let dir = tempfile::tempdir().unwrap();
        let source = Scripted::new(mem(10 * GIB));
        let (share, share_rx) = watch::channel(available_share());
        let file = LiveFile::in_dir(dir.path());
        assert_eq!(file.read(), None);
        let monitor = Monitor::new(source.clone(), share_rx).with_file(file.clone());
        monitor.sample().await;
        let mut inventory = inventory();
        let offered = monitor.apply(&mut inventory);
        assert_eq!(offered.memory_mb, Some(8 * GIB));
        assert_eq!(inventory.offered.memory_mb, 8 * GIB);
        assert_eq!(inventory.memory_cap_mb, Some(12 * GIB));
        assert_eq!(inventory.memory_limited_by, Some(MemoryLimitedBy::FreeMemory));
        assert_eq!(inventory.battery_paused, Some(false));
        monitor.sample().await;
        let state = file.read().expect("the file is written");
        assert_eq!(state, monitor.state());
        assert_eq!(
            state,
            LiveState {
                memory_mode: MemoryMode::Available,
                on_battery: OnBattery::Pause,
                memory_cap_mb: Some(12 * GIB),
                offered_memory_mb: Some(8 * GIB),
                memory_limited_by: Some(MemoryLimitedBy::FreeMemory),
                pressure: Some(PressureState::Calm),
                battery_paused: false,
                meminfo_unreadable: false,
            }
        );
        let mode = std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(file.path()).unwrap().permissions());
        assert_eq!(mode & 0o777, 0o600);
        // The same state again is not written again: the file a test removes stays away.
        std::fs::remove_file(file.path()).unwrap();
        source.set(mem(10 * GIB + 10));
        monitor.sample().await;
        assert_eq!(file.read(), None);
        // Pressure and the battery change it.
        source.set(Sample {
            psi: Psi::Value(42.5),
            on_battery: true,
            ..mem(10 * GIB)
        });
        monitor.sample().await;
        let state = file.read().unwrap();
        assert_eq!(state.offered_memory_mb, Some(0));
        assert_eq!(state.memory_limited_by, Some(MemoryLimitedBy::MemoryPressure));
        assert_eq!(state.pressure, Some(PressureState::High));
        assert!(state.battery_paused);
        // `fixed`: the mode and the pause, no memory figure.
        share.send_replace(Share::default());
        monitor.sample().await;
        let state = file.read().unwrap();
        assert_eq!(state.memory_mode, MemoryMode::Fixed);
        assert_eq!(state.memory_cap_mb, Some(12 * GIB));
        assert_eq!(state.offered_memory_mb, None);
        assert_eq!(state.memory_limited_by, None);
        assert_eq!(state.pressure, None);
        assert!(state.battery_paused);
        // What an earlier run left is removed at start.
        file.reset();
        assert_eq!(file.read(), None);
        std::fs::write(file.path(), "not json").unwrap();
        assert_eq!(file.read(), None);
    }

    /// H2 §8.10 "Where it shows": `status --json` and `doctor` show the mode, the cap, the offer now and what limits
    /// it, the reserve, `MemAvailable`, PSI and its state, the power state and, on WSL2, the host report's age; the
    /// notes are `psi_unavailable`, `meminfo_unreadable` and `host_report_stale`.
    #[tokio::test]
    async fn status_shows_one_read_and_where_the_running_agent_stands() {
        let cap = Some(12 * GIB);
        // No agent runs: what this one read gives.
        let source = Scripted::new(Sample {
            psi: Psi::Absent,
            ..mem(10 * GIB)
        });
        let s = status(&*source, &available_share(), Platform::Linux, cap, None).await;
        assert_eq!(
            s,
            LiveStatus {
                memory_mode: MemoryMode::Available,
                on_battery: OnBattery::Pause,
                memory_cap_mb: cap,
                offered_memory_mb: Some(8 * GIB),
                memory_limited_by: Some(MemoryLimitedBy::FreeMemory),
                reserve_mb: Some(2048),
                mem_available_mb: Some(10 * GIB),
                psi_some_avg10: None,
                pressure: Some(PressureState::Unavailable),
                power: PowerNow::External,
                battery_paused: false,
                host_report: None,
                notes: vec![NOTE_PSI_UNAVAILABLE],
            }
        );
        assert_eq!(*source.asked.lock().unwrap(), [Parts::All]);
        // The running agent holds the offer at 0 (pressure, not calm for 30 s yet) and is paused on battery: its
        // state is what counts, next to this read's figures.
        source.set(Sample {
            psi: Psi::Value(3.5),
            ..mem(10 * GIB)
        });
        let agent = LiveState {
            memory_mode: MemoryMode::Available,
            on_battery: OnBattery::Pause,
            memory_cap_mb: Some(11 * GIB),
            offered_memory_mb: Some(0),
            memory_limited_by: Some(MemoryLimitedBy::MemoryPressure),
            pressure: Some(PressureState::High),
            battery_paused: true,
            meminfo_unreadable: false,
        };
        let s = status(&*source, &available_share(), Platform::Linux, cap, Some(agent.clone())).await;
        assert_eq!(s.memory_cap_mb, Some(11 * GIB), "the cap of the agent's inventory");
        assert_eq!(s.offered_memory_mb, Some(0));
        assert_eq!(s.memory_limited_by, Some(MemoryLimitedBy::MemoryPressure));
        assert_eq!(s.pressure, Some(PressureState::High));
        assert_eq!(s.psi_some_avg10, Some(3.5));
        assert_eq!(s.mem_available_mb, Some(10 * GIB));
        assert!(s.battery_paused);
        assert_eq!(s.power, PowerNow::External, "power is back; the pause holds for 60 s");
        assert!(s.notes.is_empty());
        // An unreadable `/proc/meminfo`: nothing to offer, and the note says why.
        source.set(Sample {
            meminfo: None,
            ..mem(0)
        });
        let s = status(&*source, &available_share(), Platform::Linux, cap, None).await;
        assert_eq!(s.offered_memory_mb, Some(0));
        assert_eq!(s.mem_available_mb, None);
        assert_eq!(s.reserve_mb, None);
        assert_eq!(s.notes, [NOTE_MEMINFO_UNREADABLE]);
        let s = status(
            &*source,
            &available_share(),
            Platform::Linux,
            cap,
            Some(LiveState {
                meminfo_unreadable: true,
                ..agent.clone()
            }),
        )
        .await;
        assert_eq!(s.notes, [NOTE_MEMINFO_UNREADABLE]);
        // WSL2: the host report's age, or the note that there is none to use.
        *source.reading.lock().unwrap() = Reading {
            host_report: Some(Ok(Duration::from_millis(4200))),
            ..Reading::of(mem(10 * GIB))
        };
        let s = status(&*source, &available_share(), Platform::Wsl2, cap, None).await;
        assert_eq!(
            s.host_report,
            Some(HostReportView {
                state: "fresh",
                age_s: Some(4)
            })
        );
        assert!(s.notes.is_empty());
        for (why, state) in [
            (Unusable::Stale, "stale"),
            (Unusable::Missing, "missing"),
            (Unusable::NotOwned, "unusable"),
        ] {
            *source.reading.lock().unwrap() = Reading {
                host_report: Some(Err(why)),
                power: PowerNow::Unknown,
                ..Reading::of(mem(10 * GIB))
            };
            let s = status(&*source, &available_share(), Platform::Wsl2, cap, None).await;
            assert_eq!(s.host_report, Some(HostReportView { state, age_s: None }));
            assert_eq!(s.notes, [NOTE_HOST_REPORT_STALE]);
            assert_eq!(s.power, PowerNow::Unknown);
            // `fixed` and `on_battery = "pause"`: the report is still what tells the node it is on battery.
            let s = status(&*source, &Share::default(), Platform::Wsl2, cap, None).await;
            assert_eq!(s.notes, [NOTE_HOST_REPORT_STALE]);
            // Nothing needs it.
            let needs_none = Share {
                on_battery: OnBattery::Run,
                ..Share::default()
            };
            let s = status(&*source, &needs_none, Platform::Wsl2, cap, None).await;
            assert!(s.notes.is_empty());
        }
        // `fixed` mode: the cap is the offer; the memory is not read.
        source.asked.lock().unwrap().clear();
        source.set(Sample {
            on_battery: true,
            ..mem(10 * GIB)
        });
        let s = status(&*source, &Share::default(), Platform::Linux, cap, None).await;
        assert_eq!(*source.asked.lock().unwrap(), [Parts::Power]);
        assert_eq!(
            s,
            LiveStatus {
                memory_mode: MemoryMode::Fixed,
                on_battery: OnBattery::Pause,
                memory_cap_mb: cap,
                offered_memory_mb: cap,
                memory_limited_by: None,
                reserve_mb: None,
                mem_available_mb: None,
                psi_some_avg10: None,
                pressure: None,
                power: PowerNow::Battery,
                battery_paused: true,
                host_report: None,
                notes: Vec::new(),
            }
        );
    }
}
