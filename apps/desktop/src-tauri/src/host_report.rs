// SPDX-License-Identifier: Apache-2.0

//! The host reporter (H2 spec §8.10 "WSL2"): what Windows says about its free memory and its power, for the agent
//! inside the WSL VM, which sees only the VM and never uses Windows interop (CONTRIBUTING hard rule 8, H1 §9.0).
//!
//! > while it runs, every 5 s it reads `GlobalMemoryStatusEx` (total and available physical memory) and
//! > `GetSystemPowerStatus` (AC line status, and whether a system battery exists), and writes one JSON line […] to the
//! > standard input of one long-lived `wsl.exe -d p2pc-node -u root --exec /usr/local/bin/p2pc-agent host-report`, the
//! > same way it already runs `p2pc-agent` commands (§8.4); it starts it again with a backoff (1 s doubling to 30 s)
//! > when it ends.
//!
//! - **The line** ([`line`]): `{"v":1,"total_mb":…,"available_mb":…,"power":…}` and `\n`, built with `serde_json` from
//!   a struct of integers and a fixed word, never from text the OS gave. MiB are bytes / 2^20 rounded down;
//!   `available_mb` is clamped to `total_mb`, and both to the agent's 16 TiB.
//! - **Power** ([`host_power`]): `BatteryFlag` bit 128 set (no system battery, or "unknown", 255) is `no_battery`;
//!   else `ACLineStatus` 1 is `ac` and 0 is `battery`; anything else, or a failed call, is `unknown`. Unlike
//!   [`crate::keep_awake`], which must not drain a battery on a doubt, a doubt here must not pause a desktop: the agent
//!   pauses only on `battery`.
//! - **The child** ([`Reporter`]): at most one, started only while the app's state allows it (the gate of
//!   [`HostReporter::start`], [`crate::core::Core::reporter_allowed`]) **and** `wsl --list --running` lists the distro, because `wsl.exe -d
//!   p2pc-node` would start a stopped one. When it ends or a line cannot be written it is started again after 1 s,
//!   doubling to 30 s, and the backoff starts again at 1 s once a child has run for 60 s.
//! - **Halting** ([`HostReporter::halt`]): the child is killed and reaped before anything stops, upgrades,
//!   terminates, unregisters or uninstalls the distro. The caller holds the app's slot meanwhile, which closes the gate,
//!   so the child is not started again until the action is over.
//! - **The log** says what happened (started, stopped, each restart with its backoff, the exit status), never the
//!   figures and never one line per sample (SI-H2-1).
//!
//! Windows sits behind [`HostReading`] and the child behind [`Spawn`] and [`ReportChild`], so every rule here is
//! tested on any OS with fakes; time comes from the caller, so the tests move a clock instead of sleeping.

use std::io::Write as _;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::sync::mpsc::{self, RecvTimeoutError, Sender, SyncSender, TrySendError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use p2pc_wsl::runner::{Invocation, WSL_EXE, in_distro};
use serde::Serialize;

use crate::keep_awake::RawPower;
use crate::node::agent::AgentStatus;
use crate::node::monitor::Probe;
use crate::setup::wsl_host::{AGENT_BIN, AGENT_CONFIG};

/// How often a line is written.
pub const SAMPLE_INTERVAL: Duration = Duration::from_secs(5);
/// The first wait before a child is started again.
pub const FIRST_BACKOFF: Duration = Duration::from_secs(1);
/// The longest wait before a child is started again.
pub const MAX_BACKOFF: Duration = Duration::from_secs(30);
/// A child that ran this long starts the backoff again at [`FIRST_BACKOFF`].
pub const RESET_AFTER: Duration = Duration::from_secs(60);
/// How long [`HostReporter::halt`] waits for the child to be killed and reaped.
pub const HALT_PATIENCE: Duration = Duration::from_secs(90);
/// The largest `total_mb` the agent accepts: 16 TiB.
pub const MAX_TOTAL_MB: u64 = 16 * 1024 * 1024;

/// `p2pc-agent host-report`, with the agent's config as every other command of the app passes it, so that it writes
/// into the running agent's data dir.
pub const REPORT_COMMAND: [&str; 4] = [AGENT_BIN, "--config", AGENT_CONFIG, "host-report"];

/// `wsl.exe -d p2pc-node -u root --exec /usr/local/bin/p2pc-agent --config /var/lib/p2pc/agent.toml host-report`.
pub fn report_invocation() -> Invocation {
    in_distro(&REPORT_COMMAND)
}

/// What `GlobalMemoryStatusEx` says: `ullTotalPhys` and `ullAvailPhys`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryStatus {
    /// Physical memory, in bytes.
    pub total_bytes: u64,
    /// Available physical memory, in bytes.
    pub available_bytes: u64,
}

/// Windows' power state, as the agent reads it (`host_report::HostPower` there).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HostPower {
    /// On external power.
    Ac,
    /// A system battery and no external power: the only value that pauses the node.
    Battery,
    /// No system battery.
    NoBattery,
    /// Windows could not tell.
    Unknown,
}

/// The power mapping of §8.10 from `SYSTEM_POWER_STATUS` (`None`: the call failed).
pub fn host_power(raw: Option<RawPower>) -> HostPower {
    match raw {
        None => HostPower::Unknown,
        Some(raw) if raw.battery_flag & 128 != 0 => HostPower::NoBattery,
        Some(RawPower { ac_line_status: 1, .. }) => HostPower::Ac,
        Some(RawPower { ac_line_status: 0, .. }) => HostPower::Battery,
        Some(_) => HostPower::Unknown,
    }
}

/// One line, field by field in the order the spec gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Report {
    v: u8,
    /// Windows' physical memory, in MiB.
    pub total_mb: u64,
    /// What of it is available, in MiB, never above `total_mb`.
    pub available_mb: u64,
    /// The power state.
    pub power: HostPower,
}

impl Report {
    /// The report of these readings: MiB rounded down, the available memory clamped to the total, both to 16 TiB.
    pub fn of(memory: MemoryStatus, power: HostPower) -> Self {
        let total_mb = (memory.total_bytes >> 20).min(MAX_TOTAL_MB);
        Self {
            v: 1,
            total_mb,
            available_mb: (memory.available_bytes >> 20).min(total_mb),
            power,
        }
    }
}

/// The line written to `host-report`'s standard input, newline included.
pub fn line(report: &Report) -> String {
    // A struct of integers and a fixed word: it always serializes.
    let mut line = serde_json::to_string(report).unwrap_or_default();
    line.push('\n');
    line
}

/// Windows' readings.
pub trait HostReading: Send + 'static {
    /// `GlobalMemoryStatusEx`, or `None` when the call failed.
    fn memory(&mut self) -> Option<MemoryStatus>;
    /// `GetSystemPowerStatus`, or `None` when the call failed.
    fn power(&mut self) -> Option<RawPower>;
}

/// A running `host-report`.
pub trait ReportChild: Send {
    /// Hands one line to the child. `Err` when it can no longer take any (its standard input is closed).
    fn send(&mut self, line: &str) -> Result<(), ChildGone>;
    /// Its exit status, in words, once it has ended.
    fn exited(&mut self) -> Option<String>;
    /// Kills it and waits for it (reaps it). Returns its exit status, in words.
    fn kill(&mut self) -> String;
}

/// The child no longer takes lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChildGone;

/// Starts `host-report` ([`report_invocation`]).
pub trait Spawn: Send + 'static {
    /// A new child, or why none could be started (in fixed words: no path, no figure).
    fn spawn(&mut self) -> Result<Box<dyn ReportChild>, String>;
}

/// Whether the distro runs now, asked without starting it (`wsl --list --running --quiet`). `None`: not known.
pub type DistroRunning = Box<dyn FnMut() -> Option<bool> + Send>;

/// Where the reporter's log lines go.
pub type Log = Box<dyn FnMut(&str) + Send>;

struct Running {
    child: Box<dyn ReportChild>,
    since: Duration,
}

/// The reporter's rules, one [`Reporter::step`] at a time, on a clock the caller gives.
pub struct Reporter {
    spawn: Box<dyn Spawn>,
    reading: Box<dyn HostReading>,
    distro_running: DistroRunning,
    log: Log,
    child: Option<Running>,
    /// The wait before the next start after a failure.
    backoff: Duration,
    /// No start before this time.
    retry_at: Option<Duration>,
    next_sample: Duration,
    /// The last step found the distro not running (said once in the log).
    distro_down: bool,
}

impl std::fmt::Debug for Reporter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reporter")
            .field("running", &self.child.is_some())
            .field("backoff", &self.backoff)
            .field("retry_at", &self.retry_at)
            .finish_non_exhaustive()
    }
}

impl Reporter {
    /// A reporter with no child yet.
    pub fn new(
        spawn: impl Spawn,
        reading: impl HostReading,
        distro_running: impl FnMut() -> Option<bool> + Send + 'static,
        log: impl FnMut(&str) + Send + 'static,
    ) -> Self {
        Self {
            spawn: Box::new(spawn),
            reading: Box::new(reading),
            distro_running: Box::new(distro_running),
            log: Box::new(log),
            child: None,
            backoff: FIRST_BACKOFF,
            retry_at: None,
            next_sample: Duration::ZERO,
            distro_down: false,
        }
    }

    /// A child runs.
    pub fn running(&self) -> bool {
        self.child.is_some()
    }

    /// Does what is due at `now`: stops the child when it may not run (`allowed` false), notices that it ended,
    /// starts one when it may and the distro runs, and writes a line every [`SAMPLE_INTERVAL`]. Returns how long the
    /// caller may wait before the next step.
    pub fn step(&mut self, now: Duration, allowed: bool) -> Duration {
        if !allowed {
            self.halt("not wanted now");
            return SAMPLE_INTERVAL;
        }
        if let Some(running) = self.child.as_mut()
            && let Some(status) = running.child.exited()
        {
            let ran = now.saturating_sub(running.since);
            self.child = None;
            self.retry(now, ran, &format!("ended ({status})"));
        }
        if self.child.is_none() {
            if let Some(at) = self.retry_at.filter(|at| now < *at) {
                return at - now;
            }
            if (self.distro_running)() != Some(true) {
                // Never `wsl.exe -d p2pc-node` for a distro that does not run: that would start it.
                if !self.distro_down {
                    (self.log)("host report: waiting for P2PC's Linux environment to run");
                    self.distro_down = true;
                }
                return SAMPLE_INTERVAL;
            }
            self.distro_down = false;
            match self.spawn.spawn() {
                Ok(child) => {
                    (self.log)("host report: started");
                    self.child = Some(Running { child, since: now });
                    self.retry_at = None;
                    self.next_sample = now;
                }
                Err(why) => {
                    self.retry(now, Duration::ZERO, &format!("could not start ({why})"));
                    return self.backoff_wait(now);
                }
            }
        }
        if now >= self.next_sample {
            self.next_sample = now + SAMPLE_INTERVAL;
            if let Some(memory) = self.reading.memory() {
                let power = host_power(self.reading.power());
                let text = line(&Report::of(memory, power));
                if let Some(running) = self.child.as_mut()
                    && running.child.send(&text).is_err()
                {
                    let ran = now.saturating_sub(running.since);
                    let status = running.child.kill();
                    self.child = None;
                    self.retry(now, ran, &format!("stopped taking lines ({status})"));
                    return self.backoff_wait(now);
                }
            }
            // A failed memory read writes nothing: the agent's report goes stale, and it follows the VM alone.
        }
        self.next_sample.saturating_sub(now)
    }

    /// Kills and reaps the child, if one runs. The next start that is allowed is at once.
    pub fn halt(&mut self, why: &str) {
        if let Some(mut running) = self.child.take() {
            let status = running.child.kill();
            (self.log)(&format!("host report: stopped, {why} ({status})"));
        }
        self.backoff = FIRST_BACKOFF;
        self.retry_at = None;
    }

    /// The child ended after running `ran`: the next start waits for the backoff, which then doubles.
    fn retry(&mut self, now: Duration, ran: Duration, what: &str) {
        if ran >= RESET_AFTER {
            self.backoff = FIRST_BACKOFF;
        }
        self.retry_at = Some(now + self.backoff);
        (self.log)(&format!(
            "host report: {what}; starting it again in {} s",
            self.backoff.as_secs()
        ));
        self.backoff = (self.backoff * 2).min(MAX_BACKOFF);
    }

    fn backoff_wait(&self, now: Duration) -> Duration {
        self.retry_at.map_or(SAMPLE_INTERVAL, |at| at.saturating_sub(now))
    }
}

enum Message {
    /// Something that the gate reads may have changed: step now.
    Wake,
    /// Kill and reap the child, then answer.
    Halt(Sender<()>),
    /// Kill and reap the child, answer, and end the thread: the app quits.
    Quit(Sender<()>),
}

/// The reporter's own thread, and the way to tell it things. [`Self::shutdown`], or dropping it, kills and reaps the
/// child and ends the thread.
#[derive(Debug)]
pub struct HostReporter {
    inbox: Option<Sender<Message>>,
    /// Taken by the first of [`Self::shutdown`] and `Drop`, which joins it.
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl HostReporter {
    /// Starts the thread. It steps `reporter` at once, every time the reporter asks, and on every [`Self::wake`];
    /// `gate` is asked at every step, and `clock` gives the time (monotonic).
    pub fn start(
        mut reporter: Reporter,
        gate: impl Fn() -> bool + Send + 'static,
        clock: impl Fn() -> Duration + Send + 'static,
    ) -> Self {
        let (inbox, messages) = mpsc::channel();
        let thread = thread::Builder::new()
            .name("p2pc-host-report".into())
            .spawn(move || {
                loop {
                    let wait = reporter.step(clock(), gate());
                    match messages.recv_timeout(wait) {
                        Ok(Message::Wake) | Err(RecvTimeoutError::Timeout) => {}
                        Ok(Message::Halt(done)) => {
                            reporter.halt("an action on the node");
                            let _ = done.send(());
                        }
                        Ok(Message::Quit(done)) => {
                            reporter.halt("the app quits");
                            let _ = done.send(());
                            return;
                        }
                        Err(RecvTimeoutError::Disconnected) => break,
                    }
                }
                reporter.halt("the app quits");
            })
            .ok();
        Self {
            // Without a thread nothing is reported: the agent follows the VM alone, as when the app is closed.
            inbox: thread.as_ref().map(|_| inbox),
            thread: Mutex::new(thread),
        }
    }

    /// Asks the thread to look at the gate again (after a state change).
    pub fn wake(&self) {
        if let Some(inbox) = &self.inbox {
            let _ = inbox.send(Message::Wake);
        }
    }

    /// Kills and reaps the child, and returns once that is done (or after [`HALT_PATIENCE`]: `false`). Called with
    /// the app's slot held, before an action that stops, upgrades, terminates, unregisters or uninstalls the distro:
    /// the slot closes the gate, so no child starts again until the action is over.
    pub fn halt(&self) -> bool {
        let Some(inbox) = &self.inbox else {
            return true;
        };
        let (done, answer) = mpsc::channel();
        if inbox.send(Message::Halt(done)).is_err() {
            return true;
        }
        answer.recv_timeout(HALT_PATIENCE).is_ok()
    }

    /// Kills and reaps the child and ends the thread, for good: called when the app quits and once the uninstaller
    /// has started. Unlike [`Self::halt`], nothing is started again afterwards, even with the gate open. Returns once
    /// the thread has ended (or after [`HALT_PATIENCE`]: `false`). Later calls, and [`Self::wake`] or
    /// [`Self::halt`], do nothing.
    pub fn shutdown(&self) -> bool {
        let Some(inbox) = &self.inbox else {
            return true;
        };
        let (done, answer) = mpsc::channel();
        if inbox.send(Message::Quit(done)).is_ok() && answer.recv_timeout(HALT_PATIENCE).is_err() {
            return false;
        }
        // The thread has answered and ends at once (or had ended before): joining does not wait.
        let thread = self.thread.lock().ok().and_then(|mut thread| thread.take());
        if let Some(thread) = thread {
            let _ = thread.join();
        }
        true
    }
}

impl Drop for HostReporter {
    fn drop(&mut self) {
        // Closing the channel ends the thread, which kills and reaps the child before it goes.
        self.inbox = None;
        let thread = match self.thread.get_mut() {
            Ok(thread) => thread.take(),
            Err(poisoned) => poisoned.into_inner().take(),
        };
        if let Some(thread) = thread {
            let _ = thread.join();
        }
    }
}

/// The status poll's [`Probe`] with the reporter halted before the node is stopped: the monitor stops the node for
/// good on its own when the cloud is gone (`hub_gone`, §8.8), with the app's slot held.
pub struct HaltBeforeStop<'a> {
    /// The node.
    pub probe: &'a dyn Probe,
    /// The reporter to halt first.
    pub reporter: &'a HostReporter,
}

impl std::fmt::Debug for HaltBeforeStop<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HaltBeforeStop")
            .field("reporter", self.reporter)
            .finish_non_exhaustive()
    }
}

impl Probe for HaltBeforeStop<'_> {
    fn stop_code(&self) -> Option<u32> {
        self.probe.stop_code()
    }

    fn distro_running(&self) -> Option<bool> {
        self.probe.distro_running()
    }

    fn task_enabled(&self) -> Option<bool> {
        self.probe.task_enabled()
    }

    fn status(&self) -> Option<AgentStatus> {
        self.probe.status()
    }

    fn stop_node(&self) -> bool {
        self.reporter.halt();
        self.probe.stop_node()
    }
}

/// The real child: `wsl.exe` with [`report_invocation`]'s arguments, no console window, standard input piped,
/// standard output and error discarded (nothing is read from them, so nothing can block on them).
#[derive(Debug, Clone, Copy, Default)]
pub struct WslSpawn;

impl Spawn for WslSpawn {
    fn spawn(&mut self) -> Result<Box<dyn ReportChild>, String> {
        let invocation = report_invocation();
        let mut command = Command::new(wsl_program());
        command
            .args(invocation.arguments())
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt as _;
            // CREATE_NO_WINDOW, as `p2pc_wsl::runner` starts `wsl.exe`.
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            command.creation_flags(CREATE_NO_WINDOW);
        }
        let mut child = command.spawn().map_err(|e| format!("{:?}", e.kind()))?;
        let Some(mut stdin) = child.stdin.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err("no standard input".to_owned());
        };
        // The pipe is written on a thread of its own, one line at a time: a child that stops reading never blocks the
        // reporter, which only hands lines over. The thread ends when the pipe breaks or the child is dropped.
        let (lines, pending) = mpsc::sync_channel::<String>(1);
        let writer = thread::Builder::new()
            .name("p2pc-host-report-pipe".into())
            .spawn(move || {
                for line in pending {
                    if stdin.write_all(line.as_bytes()).and_then(|()| stdin.flush()).is_err() {
                        break;
                    }
                }
            });
        if writer.is_err() {
            let _ = child.kill();
            let _ = child.wait();
            return Err("no thread for its standard input".to_owned());
        }
        Ok(Box::new(WslChild {
            child,
            lines: Some(lines),
        }))
    }
}

/// `%SystemRoot%\System32\wsl.exe` on Windows, as `p2pc_wsl::runner` resolves it.
fn wsl_program() -> std::path::PathBuf {
    #[cfg(windows)]
    if let Some(root) = std::env::var_os("SystemRoot").filter(|r| !r.is_empty()) {
        return std::path::PathBuf::from(root).join("System32").join(WSL_EXE);
    }
    std::path::PathBuf::from(WSL_EXE)
}

struct WslChild {
    child: Child,
    lines: Option<SyncSender<String>>,
}

impl ReportChild for WslChild {
    fn send(&mut self, line: &str) -> Result<(), ChildGone> {
        match self.lines.as_ref().map(|l| l.try_send(line.to_owned())) {
            // The writer has not finished the last line yet: this sample is dropped, the next one comes in 5 s.
            Some(Ok(()) | Err(TrySendError::Full(_))) => Ok(()),
            Some(Err(TrySendError::Disconnected(_))) | None => Err(ChildGone),
        }
    }

    fn exited(&mut self) -> Option<String> {
        match self.child.try_wait() {
            Ok(Some(status)) => Some(status.to_string()),
            Ok(None) => None,
            // Its state cannot be read: taken as ended, and killed and reaped so that none is left behind.
            Err(_) => Some(self.kill()),
        }
    }

    fn kill(&mut self) -> String {
        // Closing its standard input first lets the writer thread end.
        self.lines = None;
        let _ = self.child.kill();
        match self.child.wait() {
            Ok(status) => status.to_string(),
            Err(e) => format!("not reaped: {:?}", e.kind()),
        }
    }
}

/// Windows' readings on this OS: the real calls on Windows; elsewhere none (the app ships for Windows only, §8.1).
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemReading;

impl HostReading for SystemReading {
    fn memory(&mut self) -> Option<MemoryStatus> {
        os::memory()
    }

    fn power(&mut self) -> Option<RawPower> {
        crate::keep_awake::system_power()
    }
}

#[cfg(not(windows))]
mod os {
    use super::MemoryStatus;

    /// No Windows here: nothing is read, and no line is written.
    pub(super) fn memory() -> Option<MemoryStatus> {
        None
    }
}

#[cfg(windows)]
mod os {
    use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};

    use super::MemoryStatus;

    /// `GlobalMemoryStatusEx`.
    #[allow(unsafe_code)]
    pub(super) fn memory() -> Option<MemoryStatus> {
        let mut status = MEMORYSTATUSEX {
            dwLength: u32::try_from(std::mem::size_of::<MEMORYSTATUSEX>()).ok()?,
            ..Default::default()
        };
        // SAFETY: `status` is a valid, writable `MEMORYSTATUSEX` whose `dwLength` is its size, as the call requires, and
        // it lives for the whole call; the function only writes into it.
        unsafe { GlobalMemoryStatusEx(&mut status) }.ok()?;
        Some(MemoryStatus {
            total_bytes: status.ullTotalPhys,
            available_bytes: status.ullAvailPhys,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::core::{Core, NodeSeen};
    use crate::live::{LimitedBy, LiveCapacity, MemoryMode, OnBattery};
    use crate::node::control::WslNode;
    use crate::node::monitor::Monitor;
    use crate::setup::hub::HubError;
    use crate::state::{Machine, Role, State};
    use crate::testkit::{FakePause, FakeRunner, output, wsl};

    const GIB: u64 = 1 << 30;
    const RUNNING: [&str; 3] = ["--list", "--running", "--quiet"];

    fn raw(ac_line_status: u8, battery_flag: u8) -> Option<RawPower> {
        Some(RawPower {
            ac_line_status,
            battery_flag,
        })
    }

    #[test]
    fn windows_power_flags_map_to_the_agent_s_words_and_a_doubt_never_pauses() {
        // (ACLineStatus, BatteryFlag) -> power
        let cases = [
            ((1, 128), HostPower::NoBattery), // desktop: "no system battery"
            ((0, 128), HostPower::NoBattery), // a desktop that misreports its AC line still has no battery
            ((255, 128), HostPower::NoBattery),
            ((1, 255), HostPower::NoBattery), // "unknown status" has bit 128 set: never a pause
            ((0, 255), HostPower::NoBattery),
            ((1, 1), HostPower::Ac),        // laptop on AC, battery high
            ((1, 8), HostPower::Ac),        // laptop on AC, charging
            ((1, 0), HostPower::Ac),        // laptop on AC, battery between low and high
            ((0, 1), HostPower::Battery),   // laptop on battery
            ((0, 4), HostPower::Battery),   // laptop on battery, critical
            ((255, 1), HostPower::Unknown), // AC line unknown
            ((2, 1), HostPower::Unknown),   // a value Windows does not define
        ];
        for ((ac, flag), power) in cases {
            assert_eq!(
                host_power(raw(ac, flag)),
                power,
                "ACLineStatus {ac}, BatteryFlag {flag}"
            );
        }
        // The call failed.
        assert_eq!(host_power(None), HostPower::Unknown);
    }

    #[test]
    fn the_line_is_the_spec_s_with_its_fields_in_order() {
        let memory = |total_bytes, available_bytes| MemoryStatus {
            total_bytes,
            available_bytes,
        };
        // (total bytes, available bytes, power) -> line
        let cases = [
            (
                memory(32 * GIB, 9 * GIB),
                HostPower::Ac,
                r#"{"v":1,"total_mb":32768,"available_mb":9216,"power":"ac"}"#,
            ),
            // MiB rounded down.
            (
                memory(16 * GIB + (1 << 20) - 1, (1 << 20) - 1),
                HostPower::Battery,
                r#"{"v":1,"total_mb":16384,"available_mb":0,"power":"battery"}"#,
            ),
            // Available above total (two reads apart): clamped.
            (
                memory(8 * GIB, 9 * GIB),
                HostPower::NoBattery,
                r#"{"v":1,"total_mb":8192,"available_mb":8192,"power":"no_battery"}"#,
            ),
            // More than the agent accepts: clamped to 16 TiB.
            (
                memory(u64::MAX, u64::MAX),
                HostPower::Unknown,
                r#"{"v":1,"total_mb":16777216,"available_mb":16777216,"power":"unknown"}"#,
            ),
            (
                memory(0, 0),
                HostPower::Ac,
                r#"{"v":1,"total_mb":0,"available_mb":0,"power":"ac"}"#,
            ),
        ];
        for (memory, power, expected) in cases {
            let text = line(&Report::of(memory, power));
            assert_eq!(text, format!("{expected}\n"), "{memory:?} {power:?}");
            assert!(text.len() <= 256, "the agent reads at most 256 bytes per line");
        }
    }

    #[test]
    fn the_child_is_the_agent_s_host_report_in_the_distro() {
        let invocation = report_invocation();
        assert_eq!(invocation.program(), "wsl.exe");
        assert_eq!(
            invocation.arguments(),
            [
                "-d",
                "p2pc-node",
                "-u",
                "root",
                "--exec",
                "/usr/local/bin/p2pc-agent",
                "--config",
                "/var/lib/p2pc/agent.toml",
                "host-report"
            ]
        );
    }

    // --- The reporter's rules, on a clock the test moves ---

    /// What the fakes saw, shared with the test.
    #[derive(Debug, Default)]
    struct Seen {
        spawned: u32,
        killed: u32,
        lines: Vec<String>,
        log: Vec<String>,
        /// A child the test ends: its exit status.
        exit: Option<String>,
        /// Children refuse lines from now on.
        refuse: bool,
        /// Spawning fails.
        spawn_fails: bool,
        /// Children alive now: never more than one.
        alive: u32,
        most_alive: u32,
    }

    type Shared = Arc<Mutex<Seen>>;

    struct FakeChild(Shared);

    impl ReportChild for FakeChild {
        fn send(&mut self, line: &str) -> Result<(), ChildGone> {
            let mut seen = self.0.lock().expect("lock");
            if seen.refuse {
                return Err(ChildGone);
            }
            seen.lines.push(line.to_owned());
            Ok(())
        }

        fn exited(&mut self) -> Option<String> {
            let mut seen = self.0.lock().expect("lock");
            let status = seen.exit.take();
            if status.is_some() {
                seen.alive -= 1;
            }
            status
        }

        fn kill(&mut self) -> String {
            let mut seen = self.0.lock().expect("lock");
            seen.killed += 1;
            seen.alive -= 1;
            "exit code: 1".to_owned()
        }
    }

    /// Records each start in the shared record and, when it has one, as the invocation in a fake runner: the test can
    /// then look for `wsl.exe -d p2pc-node` among everything the app ran.
    struct FakeSpawn {
        seen: Shared,
        runner: Option<FakeRunner>,
    }

    impl Spawn for FakeSpawn {
        fn spawn(&mut self) -> Result<Box<dyn ReportChild>, String> {
            if let Some(runner) = &self.runner {
                use p2pc_wsl::runner::CommandRunner as _;
                let _ = runner.run(&report_invocation());
            }
            let mut seen = self.seen.lock().expect("lock");
            if seen.spawn_fails {
                return Err("NotFound".to_owned());
            }
            seen.spawned += 1;
            seen.alive += 1;
            seen.most_alive = seen.most_alive.max(seen.alive);
            Ok(Box::new(FakeChild(Arc::clone(&self.seen))))
        }
    }

    /// A Windows with 32 GiB, 9 GiB of it available, on AC power.
    struct FakeReading;

    impl HostReading for FakeReading {
        fn memory(&mut self) -> Option<MemoryStatus> {
            Some(MemoryStatus {
                total_bytes: 32 * GIB,
                available_bytes: 9 * GIB,
            })
        }

        fn power(&mut self) -> Option<RawPower> {
            raw(1, 1)
        }
    }

    struct Rig {
        seen: Shared,
        distro: Arc<AtomicBool>,
        reporter: Reporter,
        now: Duration,
    }

    fn rig() -> Rig {
        let seen = Shared::default();
        let distro = Arc::new(AtomicBool::new(true));
        let log = Arc::clone(&seen);
        let running = Arc::clone(&distro);
        let reporter = Reporter::new(
            FakeSpawn {
                seen: Arc::clone(&seen),
                runner: None,
            },
            FakeReading,
            move || Some(running.load(Ordering::SeqCst)),
            move |line: &str| log.lock().expect("lock").log.push(line.to_owned()),
        );
        Rig {
            seen,
            distro,
            reporter,
            now: Duration::ZERO,
        }
    }

    impl Rig {
        /// One step at `now`, then the clock moves by what the reporter asked to wait.
        fn step(&mut self, allowed: bool) -> Duration {
            let wait = self.reporter.step(self.now, allowed);
            self.now += wait;
            wait
        }

        fn at(&mut self, now: Duration, allowed: bool) -> Duration {
            self.now = now;
            self.reporter.step(now, allowed)
        }

        fn seen(&self) -> std::sync::MutexGuard<'_, Seen> {
            self.seen.lock().expect("lock")
        }

        /// (spawned, killed, alive), under one lock: two guards in one statement would deadlock.
        fn counts(&self) -> (u32, u32, u32) {
            let seen = self.seen();
            (seen.spawned, seen.killed, seen.alive)
        }

        /// The child ends by itself.
        fn child_ends(&self, status: &str) {
            self.seen().exit = Some(status.to_owned());
        }

        fn restarts(&self) -> Vec<String> {
            self.seen()
                .log
                .iter()
                .filter(|l| l.contains("starting it again"))
                .cloned()
                .collect()
        }
    }

    #[test]
    fn it_starts_when_allowed_and_writes_a_line_at_once_and_every_five_seconds() {
        let mut r = rig();
        assert_eq!(r.step(true), SAMPLE_INTERVAL);
        assert_eq!(r.seen().spawned, 1);
        assert_eq!(r.seen().lines.len(), 1, "the first line at once");
        for _ in 0..3 {
            assert_eq!(r.step(true), SAMPLE_INTERVAL);
        }
        let seen = r.seen();
        assert_eq!(seen.spawned, 1, "one long-lived child");
        assert_eq!(seen.lines.len(), 4);
        assert!(
            seen.lines
                .iter()
                .all(|l| l == "{\"v\":1,\"total_mb\":32768,\"available_mb\":9216,\"power\":\"ac\"}\n")
        );
        // The log says that it started, once: never a line per sample, never a figure.
        assert_eq!(seen.log, ["host report: started"]);
    }

    #[test]
    fn a_step_between_samples_writes_nothing() {
        let mut r = rig();
        r.at(Duration::ZERO, true);
        assert_eq!(r.at(Duration::from_secs(2), true), Duration::from_secs(3));
        assert_eq!(r.seen().lines.len(), 1);
    }

    #[test]
    fn it_never_starts_when_not_allowed_and_stops_the_child_when_no_longer_allowed() {
        let mut r = rig();
        for _ in 0..5 {
            r.step(false);
        }
        assert_eq!(r.counts(), (0, 0, 0));
        assert!(r.seen().lines.is_empty());
        r.step(true);
        assert!(r.reporter.running());
        r.step(false);
        assert!(!r.reporter.running());
        assert_eq!(r.seen().killed, 1, "killed and reaped");
        assert_eq!(r.seen().alive, 0);
        assert!(r.seen().log.last().expect("a line").starts_with("host report: stopped"));
        // Allowed again: a new child at once, without a backoff (a stop is not a failure).
        r.step(true);
        assert_eq!(r.seen().spawned, 2);
    }

    #[test]
    fn it_never_starts_the_distro() {
        let mut r = rig();
        r.distro.store(false, Ordering::SeqCst);
        for _ in 0..10 {
            r.step(true);
        }
        assert_eq!(r.seen().spawned, 0);
        // Said once, not at every step.
        assert_eq!(
            r.seen().log,
            ["host report: waiting for P2PC's Linux environment to run"]
        );
        r.distro.store(true, Ordering::SeqCst);
        r.step(true);
        assert_eq!(r.seen().spawned, 1);
    }

    #[test]
    fn an_ended_child_is_started_again_after_a_backoff_doubling_to_thirty_seconds() {
        let mut r = rig();
        r.step(true);
        let mut waits = Vec::new();
        for _ in 0..8 {
            r.child_ends("exit code: 1");
            // The step that notices the end waits for the backoff, then starts a new child.
            let wait = r.reporter.step(r.now, true);
            waits.push(wait.as_secs());
            let before = r.seen().spawned;
            r.now += wait;
            r.reporter.step(r.now, true);
            assert_eq!(r.seen().spawned, before + 1, "started again after {wait:?}");
        }
        assert_eq!(waits, [1, 2, 4, 8, 16, 30, 30, 30]);
        assert_eq!(r.seen().most_alive, 1, "one child at most at any time");
        let restarts = r.restarts();
        assert_eq!(
            restarts[0],
            "host report: ended (exit code: 1); starting it again in 1 s"
        );
        assert_eq!(
            restarts[5],
            "host report: ended (exit code: 1); starting it again in 30 s"
        );
    }

    #[test]
    fn a_child_that_ran_for_a_minute_starts_the_backoff_again() {
        let mut r = rig();
        r.step(true);
        for _ in 0..4 {
            r.child_ends("exit code: 1");
            let wait = r.reporter.step(r.now, true);
            r.now += wait;
            r.reporter.step(r.now, true);
        }
        // The backoff is at 16 s now. This child runs for a minute before it ends.
        let started = r.now;
        while r.now < started + RESET_AFTER {
            r.step(true);
        }
        r.child_ends("exit code: 0");
        assert_eq!(r.reporter.step(r.now, true), FIRST_BACKOFF);
        // One that ends early again doubles from there.
        r.now += FIRST_BACKOFF;
        r.reporter.step(r.now, true);
        r.child_ends("exit code: 1");
        assert_eq!(r.reporter.step(r.now, true), Duration::from_secs(2));
    }

    #[test]
    fn a_child_that_takes_no_more_lines_is_killed_and_started_again() {
        let mut r = rig();
        r.step(true);
        r.seen().refuse = true;
        assert_eq!(r.step(true), FIRST_BACKOFF);
        assert_eq!((r.counts().1, r.counts().2), (1, 0));
        r.seen().refuse = false;
        r.step(true);
        assert_eq!(r.seen().spawned, 2);
        assert!(r.restarts()[0].starts_with("host report: stopped taking lines (exit code: 1)"));
    }

    #[test]
    fn a_child_that_cannot_be_started_is_tried_again_with_the_backoff() {
        let mut r = rig();
        r.seen().spawn_fails = true;
        let waits: Vec<u64> = (0..7).map(|_| r.step(true).as_secs()).collect();
        assert_eq!(waits, [1, 2, 4, 8, 16, 30, 30]);
        assert_eq!(r.seen().spawned, 0);
        assert_eq!(
            r.restarts()[0],
            "host report: could not start (NotFound); starting it again in 1 s"
        );
        r.seen().spawn_fails = false;
        r.step(true);
        assert_eq!(r.seen().spawned, 1);
    }

    #[test]
    fn a_halt_kills_and_reaps_the_child_and_a_later_allowed_step_starts_one_at_once() {
        let mut r = rig();
        r.step(true);
        r.child_ends("exit code: 1");
        r.reporter.step(r.now, true);
        // In a backoff when the halt comes.
        r.reporter.halt("an action on the node");
        r.step(true);
        assert_eq!(r.seen().spawned, 2, "no backoff after a halt");
        r.reporter.halt("an action on the node");
        assert_eq!((r.counts().1, r.counts().2), (1, 0));
        assert!(!r.reporter.running());
    }

    #[test]
    fn the_log_never_carries_the_figures() {
        let mut r = rig();
        r.step(true);
        r.child_ends("exit code: 1");
        r.step(true);
        r.step(true);
        r.seen().refuse = true;
        r.step(true);
        r.step(false);
        for line in &r.seen().log {
            for figure in ["32768", "9216", "\"ac\"", "total_mb", "available_mb"] {
                assert!(!line.contains(figure), "{line}");
            }
        }
    }

    // --- The thread ---

    /// A generous bound for waiting on the thread; reached only when a test is about to fail.
    const PATIENCE: Duration = Duration::from_secs(30);

    /// A spawner that tells the test about each start, so that the test waits on a channel, never on a sleep.
    struct SignallingSpawn {
        inner: FakeSpawn,
        started: Sender<()>,
    }

    impl Spawn for SignallingSpawn {
        fn spawn(&mut self) -> Result<Box<dyn ReportChild>, String> {
            let child = self.inner.spawn();
            let _ = self.started.send(());
            child
        }
    }

    fn thread_rig(gate: Arc<AtomicBool>) -> (HostReporter, Shared, mpsc::Receiver<()>) {
        let seen = Shared::default();
        let (started, starts) = mpsc::channel();
        let reporter = Reporter::new(
            SignallingSpawn {
                inner: FakeSpawn {
                    seen: Arc::clone(&seen),
                    runner: None,
                },
                started,
            },
            FakeReading,
            || Some(true),
            |_: &str| {},
        );
        let thread = HostReporter::start(reporter, move || gate.load(Ordering::SeqCst), || Duration::ZERO);
        (thread, seen, starts)
    }

    #[test]
    fn halt_returns_once_the_child_is_reaped_and_the_closed_gate_keeps_it_down() {
        let gate = Arc::new(AtomicBool::new(true));
        let (thread, seen, starts) = thread_rig(Arc::clone(&gate));
        starts.recv_timeout(PATIENCE).expect("a child started");
        // The caller takes the app's slot (the gate closes), then halts.
        gate.store(false, Ordering::SeqCst);
        assert!(thread.halt());
        assert_eq!(seen.lock().expect("lock").alive, 0, "reaped before halt returned");
        thread.wake();
        // The action is over: the slot is free, and the next wake starts a child again.
        gate.store(true, Ordering::SeqCst);
        thread.wake();
        starts.recv_timeout(PATIENCE).expect("started again");
        drop(thread);
        let seen = seen.lock().expect("lock");
        assert_eq!((seen.spawned, seen.alive, seen.most_alive), (2, 0, 1));
    }

    #[test]
    fn quitting_the_app_kills_and_reaps_the_child() {
        let (thread, seen, starts) = thread_rig(Arc::new(AtomicBool::new(true)));
        starts.recv_timeout(PATIENCE).expect("a child started");
        drop(thread);
        let seen = seen.lock().expect("lock");
        assert_eq!((seen.killed, seen.alive), (1, 0));
    }

    #[test]
    fn after_shutdown_no_child_is_started_again_even_with_the_gate_open() {
        // Quitting, or starting the uninstaller: the gate may still be open (the app is sharing).
        let (thread, seen, starts) = thread_rig(Arc::new(AtomicBool::new(true)));
        starts.recv_timeout(PATIENCE).expect("a child started");
        assert!(thread.shutdown());
        assert_eq!(seen.lock().expect("lock").alive, 0, "reaped before shutdown returned");
        // The thread is gone: what comes after asks nothing of it, and does not wait.
        thread.wake();
        assert!(thread.halt());
        assert!(thread.shutdown());
        drop(thread);
        assert!(starts.try_recv().is_err(), "a child started after shutdown");
        let seen = seen.lock().expect("lock");
        assert_eq!((seen.spawned, seen.killed, seen.alive), (1, 1, 0));
    }

    #[test]
    fn a_closed_gate_starts_nothing_on_the_thread() {
        let (thread, seen, starts) = thread_rig(Arc::new(AtomicBool::new(false)));
        thread.wake();
        assert!(thread.halt());
        drop(thread);
        assert!(starts.try_recv().is_err());
        assert_eq!(seen.lock().expect("lock").spawned, 0);
    }

    /// A node whose stop says whether a child was still alive then.
    struct StopProbe {
        seen: Shared,
        alive_at_stop: Mutex<Option<u32>>,
    }

    impl Probe for StopProbe {
        fn stop_code(&self) -> Option<u32> {
            None
        }

        fn distro_running(&self) -> Option<bool> {
            Some(true)
        }

        fn task_enabled(&self) -> Option<bool> {
            Some(true)
        }

        fn status(&self) -> Option<AgentStatus> {
            None
        }

        fn stop_node(&self) -> bool {
            *self.alive_at_stop.lock().expect("lock") = Some(self.seen.lock().expect("lock").alive);
            true
        }
    }

    #[test]
    fn the_monitor_s_stop_for_good_halts_the_child_first() {
        let gate = Arc::new(AtomicBool::new(true));
        let (thread, seen, starts) = thread_rig(Arc::clone(&gate));
        starts.recv_timeout(PATIENCE).expect("a child started");
        let probe = StopProbe {
            seen: Arc::clone(&seen),
            alive_at_stop: Mutex::new(None),
        };
        // The monitor holds the slot (the gate closes), then stops the node.
        gate.store(false, Ordering::SeqCst);
        assert!(
            HaltBeforeStop {
                probe: &probe,
                reporter: &thread,
            }
            .stop_node()
        );
        assert_eq!(
            *probe.alive_at_stop.lock().expect("lock"),
            Some(0),
            "no child while the node stops"
        );
    }

    // --- With the app's state: stopped means no `wsl.exe -d p2pc-node` at all ---

    #[derive(Debug, Default)]
    struct NoHub;

    impl crate::node::control::HubSide for NoHub {
        fn cancel_jobs_on(&self, _: &str) -> Result<usize, HubError> {
            Err(HubError::NotAvailable)
        }

        fn close(&self) {}
    }

    fn live() -> LiveCapacity {
        LiveCapacity {
            memory_mode: MemoryMode::Available,
            on_battery: OnBattery::Pause,
            memory_cap_mb: Some(12288),
            offered_memory_mb: Some(6656),
            memory_limited_by: Some(LimitedBy::WindowsFreeMemory),
            battery_paused: false,
            host_report_stale: false,
        }
    }

    /// The app's pieces over one fake runner: the node (status poll), the core (the gate) and the reporter, whose
    /// distro check and spawns go to the same runner.
    struct App {
        runner: FakeRunner,
        core: Mutex<Core>,
        monitor: Monitor,
        reporter: Reporter,
        seen: Shared,
        node: WslNode<FakeRunner, FakePause>,
        now: Duration,
    }

    fn app(state: State) -> App {
        let runner = FakeRunner::default();
        let seen = Shared::default();
        let node = WslNode::new(runner.clone(), FakePause::default(), None, Arc::new(NoHub));
        let check = WslNode::new(runner.clone(), FakePause::default(), None, Arc::new(NoHub));
        let reporter = Reporter::new(
            FakeSpawn {
                seen: Arc::clone(&seen),
                runner: Some(runner.clone()),
            },
            FakeReading,
            move || check.distro_running(),
            |_: &str| {},
        );
        App {
            runner,
            core: Mutex::new(Core::new(Machine::settled(Role::Joined, state).expect("settled"))),
            monitor: Monitor::new(None),
            reporter,
            seen,
            node,
            now: Duration::ZERO,
        }
    }

    impl App {
        /// One status poll and two reporter steps, ten seconds of the app's life.
        fn live_ten_seconds(&mut self) {
            self.monitor.tick(&self.core, &self.node, self.now);
            for _ in 0..2 {
                let allowed = self.core.lock().expect("lock").reporter_allowed();
                self.reporter.step(self.now, allowed);
                self.now += SAMPLE_INTERVAL;
            }
        }

        fn ran_in_the_distro(&self) -> bool {
            self.runner
                .lines()
                .iter()
                .any(|l| l.starts_with("wsl.exe -d p2pc-node"))
        }
    }

    #[test]
    fn stopped_never_runs_wsl_exe_in_the_distro() {
        let mut a = app(State::Stopped);
        // Even with the status of a running node at hand and the distro listed as running: the state decides.
        a.core.lock().expect("lock").set_node_seen(NodeSeen::Read(Some(live())));
        a.runner.on(wsl(&RUNNING), output(0, "p2pc-node\n"));
        a.runner.on(crate::testkit::powershell(), output(0, "state=Disabled\n"));
        for _ in 0..30 {
            a.live_ten_seconds();
        }
        assert!(!a.ran_in_the_distro(), "{:?}", a.runner.lines());
        assert_eq!(a.seen.lock().expect("lock").spawned, 0);
    }

    #[test]
    fn stop_kills_the_child_and_start_brings_it_back_within_one_tick() {
        use crate::node::agent::STATUS_COMMAND;
        use crate::testkit::runs;
        let mut a = app(State::Sharing);
        let status = serde_json::json!({
            "enrolled": true,
            "agent_running": true,
            "connection": "connected",
            "owner_paused": false,
            "live_capacity": {"memory_mode": "available", "on_battery": "pause", "notes": []},
        });
        a.runner.on(runs(&STATUS_COMMAND), output(0, &status.to_string()));
        // The distro and the task as the controls leave them: up while sharing, down once stopped.
        let up = Arc::new(AtomicBool::new(true));
        let (listed, enabled) = (Arc::clone(&up), Arc::clone(&up));
        a.runner.on(
            move |i| wsl(&RUNNING)(i) && listed.load(Ordering::SeqCst),
            output(0, "p2pc-node\n"),
        );
        a.runner.on(wsl(&RUNNING), output(0, ""));
        let powershell = crate::testkit::powershell();
        a.runner.on(
            move |i| powershell(i) && enabled.load(Ordering::SeqCst),
            output(0, "state=Ready\n"),
        );
        a.runner.on(crate::testkit::powershell(), output(0, "state=Disabled\n"));
        a.live_ten_seconds();
        assert!(a.reporter.running(), "sharing: the child runs");
        // "Stop sharing": the control holds the slot, the reporter is halted before the node is stopped.
        let ticket = a.core.lock().expect("lock").begin("stop_sharing").expect("offered");
        a.reporter.halt("an action on the node");
        up.store(false, Ordering::SeqCst);
        let _ = a.core.lock().expect("lock").finish(ticket, Ok(()));
        let killed = a.seen.lock().expect("lock").killed;
        assert_eq!((killed, a.seen.lock().expect("lock").alive), (1, 0));
        let calls_when_stopped = a.runner.lines().len();
        for _ in 0..6 {
            a.live_ten_seconds();
        }
        assert!(!a.reporter.running());
        assert!(
            !a.runner.lines()[calls_when_stopped..]
                .iter()
                .any(|l| l.starts_with("wsl.exe -d p2pc-node")),
            "nothing ran in the stopped distro"
        );
        // "Start sharing": the next look reads the node, and the reporter's next tick starts the child.
        let ticket = a.core.lock().expect("lock").begin("start").expect("offered");
        up.store(true, Ordering::SeqCst);
        let _ = a.core.lock().expect("lock").finish(ticket, Ok(()));
        a.monitor.tick(&a.core, &a.node, a.now);
        let allowed = a.core.lock().expect("lock").reporter_allowed();
        a.reporter.step(a.now, allowed);
        assert!(a.reporter.running(), "within one tick of the reporter");
        assert_eq!(a.seen.lock().expect("lock").spawned, 2);
    }

    #[test]
    fn an_old_agent_gets_no_reporter() {
        use crate::node::agent::STATUS_COMMAND;
        use crate::testkit::runs;
        let mut a = app(State::Sharing);
        // The agent's status before §8.10: no `live_capacity`.
        let status = serde_json::json!({"enrolled": true, "agent_running": true, "connection": "connected"});
        a.runner.on(runs(&STATUS_COMMAND), output(0, &status.to_string()));
        a.runner.on(wsl(&RUNNING), output(0, "p2pc-node\n"));
        a.runner.on(crate::testkit::powershell(), output(0, "state=Ready\n"));
        for _ in 0..5 {
            a.live_ten_seconds();
        }
        assert_eq!(a.seen.lock().expect("lock").spawned, 0);
        assert!(
            !a.runner.lines().iter().any(|l| l.contains("host-report")),
            "{:?}",
            a.runner.lines()
        );
    }
}
