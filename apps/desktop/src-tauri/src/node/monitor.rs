// SPDX-License-Identifier: Apache-2.0

//! The status poll (H2 §8.4 "Status", §8.8): what this PC's node reports, turned into the app's states and errors.
//!
//! One [`Monitor::tick`] looks at the node and moves the state machine:
//!
//! | What is seen | What the app does |
//! |---|---|
//! | the wrapper's stop record with the agent's exit 7 (or 8), except in `stopped`, or a status that says `not_enrolled` | `node_removed` |
//! | the node waits for approval on the hub PC | the `join_pending` notice, with the node phrase |
//! | a joined PC's agent has tried to reach its hub for [`UNREACHABLE_AFTER`] | `hub_unreachable`, cleared when it connects |
//! | the same, without a break, for [`GONE_AFTER`] of observed time | H1 `-Stop`, then `hub_gone` |
//! | the hub PC's removed node is welcomed again | the mark is cleared (`NodeRejoined`) |
//! | the owner's pause differs from the app's state | the app follows the node |
//! | the task was disabled, or enabled again, outside the app | `stopped`, or started |
//! | the agent's live capacity (§8.10), or that the status could not be read | kept in [`Core`] ([`NodeSeen`]): "On battery", the switches, the host reporter's gate |
//!
//! Rules it keeps:
//!
//! - it never starts the distro: the status is read only while the distro already runs;
//! - it does nothing in `setup` and `updating`, while an action runs, or after a final error (`hub_gone` "never
//!   retries on its own", §8.8);
//! - what it saw is dropped when the state changed while it looked.
//!
//! **The 14 days of `hub_gone`** count the time the app *saw* the agent trying: the time between two looks at most
//! [`MAX_GAP`] apart that both found it trying. A PC that was off, asleep or stopped adds nothing, and one look that
//! finds the agent connected starts the count again. The count is kept in [`TIMER_FILE`], so it survives a restart of
//! the app or of the PC.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use p2pc_wsl::runner::{CommandRunner, Pause};
use p2pc_wsl::task;
use serde_json::{Value, json};

use super::agent::{self, AgentStatus, Connection};
use super::control::WslNode;
use crate::core::{Core, JoinPending, NodeSeen};
use crate::state::{AttentionCode, Control, Event, Machine, Role, State};

/// How often the app looks at its node.
pub const POLL_INTERVAL: Duration = Duration::from_secs(10);
/// A joined PC's agent that has tried this long without connecting is `hub_unreachable`.
pub const UNREACHABLE_AFTER: Duration = Duration::from_secs(60);
/// `hub_unreachable` without a break for this long is `hub_gone` (§8.8).
pub const GONE_AFTER: Duration = Duration::from_secs(14 * 24 * 60 * 60);
/// Two looks further apart than this say nothing about the time between them.
pub const MAX_GAP: Duration = Duration::from_secs(5 * 60);
/// The unreachable time is written to disk when it grew by this much.
pub const SAVE_STEP: Duration = Duration::from_secs(10 * 60);
/// The file under `%LOCALAPPDATA%\P2PC` that keeps the unreachable time.
pub const TIMER_FILE: &str = "hub-unreachable.json";
/// The format of [`TIMER_FILE`].
const TIMER_VERSION: u64 = 1;
/// More than [`TIMER_FILE`] ever holds.
const TIMER_FILE_LIMIT: u64 = 4096;

/// The agent's exit codes that mean this PC is in no cloud: 7 (`not_enrolled`: the hub removed it) and 8 (its
/// `agent.toml` names no cloud). After first run the way back is the same for both: "Join again".
pub const REMOVED_EXIT_CODES: [u32; 2] = [7, 8];

/// What the poll can look at, and the one thing it does.
pub trait Probe {
    /// The agent's exit code in the wrapper's record of a terminal stop (`stopped-by-node`), when there is one.
    fn stop_code(&self) -> Option<u32>;
    /// Whether the distro runs. `None` when that could not be read.
    fn distro_running(&self) -> Option<bool>;
    /// Whether the node's task is enabled. `None` when that could not be read.
    fn task_enabled(&self) -> Option<bool>;
    /// `p2pc-agent status --json`. It starts the distro: asked only while the distro runs.
    fn status(&self) -> Option<AgentStatus>;
    /// H1 `-Stop`, for `hub_gone`. Whether the node is stopped.
    fn stop_node(&self) -> bool;
}

impl<R: CommandRunner, P: Pause> Probe for WslNode<R, P> {
    fn stop_code(&self) -> Option<u32> {
        self.layout().and_then(task::read_stop_record)?.code
    }

    fn distro_running(&self) -> Option<bool> {
        WslNode::distro_running(self)
    }

    fn task_enabled(&self) -> Option<bool> {
        WslNode::task_enabled(self)
    }

    fn status(&self) -> Option<AgentStatus> {
        agent::read_status(self.host())
    }

    fn stop_node(&self) -> bool {
        self.stop().is_ok()
    }
}

/// The time a joined PC's agent was seen trying to reach its hub, without a break.
#[derive(Debug)]
pub struct Unreachable {
    file: Option<PathBuf>,
    /// Seen since the last break. Never more than [`GONE_AFTER`].
    total: Duration,
    /// Seen since the last break or the last look that saw nothing: what `hub_unreachable` waits for.
    streak: Duration,
    /// The last look that found the agent trying.
    last: Option<Duration>,
    /// `total` as the file has it.
    saved: Duration,
    gone: bool,
}

impl Unreachable {
    /// The count kept in `file`. A file that is missing or unreadable is a count of zero.
    pub fn load(file: Option<PathBuf>) -> Self {
        let (total, gone) = file.as_deref().and_then(read_timer).unwrap_or_default();
        Self {
            file,
            total,
            streak: Duration::ZERO,
            last: None,
            saved: total,
            gone,
        }
    }

    /// The time seen so far.
    pub fn total(&self) -> Duration {
        self.total
    }

    /// `hub_gone` was reached, and the user has not started the node again.
    pub fn gone(&self) -> bool {
        self.gone
    }

    /// A look at `now` found the agent trying.
    fn trying(&mut self, now: Duration) {
        match self.last.map(|last| now.saturating_sub(last)) {
            Some(between) if between <= MAX_GAP => {
                self.total = (self.total + between).min(GONE_AFTER);
                self.streak += between;
            }
            // The first look, or one too long after the last: nobody saw the time between them.
            _ => self.streak = Duration::ZERO,
        }
        self.last = Some(now);
        if self.total.saturating_sub(self.saved) >= SAVE_STEP {
            self.save();
        }
    }

    /// A look saw neither a try nor a connection: the time around it is not counted, and it is not a break.
    fn nothing_seen(&mut self) {
        self.last = None;
        self.streak = Duration::ZERO;
    }

    /// A break (the agent is connected), or a new start by the user: the count starts again.
    fn reset(&mut self) {
        let kept = !self.saved.is_zero() || self.gone;
        self.total = Duration::ZERO;
        self.streak = Duration::ZERO;
        self.last = None;
        self.gone = false;
        if kept {
            self.save();
        }
    }

    fn mark_gone(&mut self) {
        self.gone = true;
        self.save();
    }

    /// Writes the count, or removes the file for a count of zero. A count that cannot be written is kept in memory:
    /// the worst case is a later `hub_gone`.
    fn save(&mut self) {
        self.saved = self.total;
        let Some(file) = &self.file else {
            return;
        };
        if self.total.is_zero() && !self.gone {
            let _ = fs::remove_file(file);
            return;
        }
        let text = json!({
            "version": TIMER_VERSION,
            "unreachable_secs": self.total.as_secs(),
            "gone": self.gone,
        })
        .to_string();
        // Written beside the file, then renamed over it: a crash leaves the old count or the new one.
        let temp = file.with_extension("json.tmp");
        if fs::write(&temp, text).is_err() || fs::rename(&temp, file).is_err() {
            let _ = fs::remove_file(&temp);
        }
    }
}

/// The count and the `gone` mark in `file`, when it is this app's JSON object.
fn read_timer(file: &Path) -> Option<(Duration, bool)> {
    if fs::metadata(file).ok()?.len() > TIMER_FILE_LIMIT {
        return None;
    }
    let value: Value = serde_json::from_slice(&fs::read(file).ok()?).ok()?;
    let object = value.as_object()?;
    if object.get("version").and_then(Value::as_u64) != Some(TIMER_VERSION) {
        return None;
    }
    let seen = object.get("unreachable_secs").and_then(Value::as_u64)?;
    let gone = object.get("gone").and_then(Value::as_bool).unwrap_or(false);
    Some((Duration::from_secs(seen).min(GONE_AFTER), gone))
}

/// What one look found.
enum Found {
    /// Events for the state machine, in order, the `join_pending` notice, and what the node said of its live capacity.
    Plan(Vec<Event>, Option<JoinPending>, NodeSeen),
    /// The fourteen days are over: the node is stopped first, then `hub_gone` is raised.
    Gone,
}

impl Found {
    fn nothing() -> Self {
        Found::Plan(Vec::new(), None, NodeSeen::NotRead)
    }

    fn event(event: Event) -> Self {
        Found::Plan(vec![event], None, NodeSeen::NotRead)
    }
}

/// The poll and what it remembers between two looks.
#[derive(Debug)]
pub struct Monitor {
    timer: Unreachable,
    /// A look was applied since the app started: the state machine starts in `sharing` whatever the node does, so
    /// the first look also asks what a later one need not (the task's state, a `hub_gone` of an earlier run).
    settled: bool,
}

impl Monitor {
    /// A poll that keeps its unreachable time in `timer_file` (`None`: in memory only).
    pub fn new(timer_file: Option<PathBuf>) -> Self {
        Self {
            timer: Unreachable::load(timer_file),
            settled: false,
        }
    }

    /// The unreachable time.
    pub fn unreachable(&self) -> &Unreachable {
        &self.timer
    }

    /// One look at the node, at `now` on a clock that only moves forward. Returns whether what the window and the
    /// tray show changed.
    pub fn tick(&mut self, core: &Mutex<Core>, probe: &dyn Probe, now: Duration) -> bool {
        let (machine, epoch) = {
            let Ok(core) = core.lock() else {
                return false;
            };
            if core.busy() {
                return false;
            }
            (core.machine().clone(), core.epoch())
        };
        let Some(role) = machine.role() else {
            return false;
        };
        if matches!(machine.state(), State::Setup | State::Updating) {
            return false;
        }
        // Everything below runs without the lock: it starts programs.
        let applied = match self.look(&machine, role, probe, now) {
            Found::Plan(events, pending, seen) => apply(core, epoch, &events, pending, seen),
            Found::Gone => self.stop_for_good(core, epoch, probe),
        };
        if applied.is_some() {
            self.settled = true;
        }
        applied.unwrap_or(false)
    }

    fn look(&mut self, machine: &Machine, role: Role, probe: &dyn Probe, now: Duration) -> Found {
        let first = !self.settled;
        // A final error is final: nothing is looked at, and nothing brings the node back on its own.
        if machine.attention().is_some_and(AttentionCode::is_terminal) {
            return Found::nothing();
        }
        if self.timer.gone() {
            if first {
                // An earlier run of the app stopped the node for `hub_gone`: it is still why the node is stopped.
                return Found::event(Event::Fault(AttentionCode::HubGone));
            }
            if matches!(machine.state(), State::Sharing | State::Paused) {
                // The user started the node again: the fourteen days start again with it.
                self.timer.reset();
            }
        }
        // On the hub PC the mark is set once; the hub keeps running, and so does this poll.
        let removed = || match machine.node_removed() {
            true => Found::nothing(),
            false => Found::event(Event::Fault(AttentionCode::NodeRemoved)),
        };
        let state = machine.state();
        // The wrapper's record stays on disk until the node is started again (H1 `-Start` clears it). In `stopped`
        // it is not read: the error it gave was cleared, or the node was stopped with it (§8.4), and raised again it
        // would never let a joined PC stay `stopped`. A node that is started again and is still out of its cloud
        // exits 7 again, and the new record raises the error then.
        if state != State::Stopped && probe.stop_code().is_some_and(|code| REMOVED_EXIT_CODES.contains(&code)) {
            self.timer.nothing_seen();
            return removed();
        }

        let stop = Event::Control(match role {
            Role::Joined => Control::StopSharing,
            Role::Hub => Control::TurnOffCloud,
        });
        // PowerShell is started for the task's state only when it can change the answer: on the first look, and
        // when the distro's state does not fit the app's.
        let known_task = first.then(|| probe.task_enabled());
        if state != State::Stopped && known_task == Some(Some(false)) {
            self.timer.nothing_seen();
            return Found::event(stop);
        }
        let running = probe.distro_running();
        let task_enabled = || known_task.unwrap_or_else(|| probe.task_enabled());
        if state == State::Stopped {
            // "Nothing runs", and this poll does not change that. A node started outside the app is followed; a
            // shell in the distro is not a running node, so the task decides.
            return match running == Some(true) && task_enabled() == Some(true) {
                true => Found::event(Event::Control(Control::Start)),
                false => Found::nothing(),
            };
        }
        if running != Some(true) {
            self.timer.nothing_seen();
            // Stopped outside the app, or between two runs of the watchdog: the task says which.
            return match running == Some(false) && task_enabled() == Some(false) {
                true => Found::event(stop),
                false => Found::nothing(),
            };
        }
        let Some(status) = probe.status() else {
            self.timer.nothing_seen();
            return Found::nothing();
        };
        if status.connection == Connection::NotEnrolled || !status.enrolled {
            self.timer.nothing_seen();
            return removed();
        }

        let mut events = Vec::new();
        let connected = status.agent_running && status.connection == Connection::Connected;
        if machine.node_removed() && connected {
            events.push(Event::NodeRejoined);
        }
        if role == Role::Joined {
            if connected {
                self.timer.reset();
                if machine.attention() == Some(AttentionCode::HubUnreachable) {
                    events.push(Event::FaultCleared);
                }
            } else if status.agent_running && status.connection.is_trying() {
                self.timer.trying(now);
                if self.timer.total >= GONE_AFTER {
                    return Found::Gone;
                }
                if self.timer.streak >= UNREACHABLE_AFTER && machine.attention() != Some(AttentionCode::HubUnreachable)
                {
                    events.push(Event::Fault(AttentionCode::HubUnreachable));
                }
            } else {
                // A word of a run that ended, or one that is neither: nothing is known about the hub.
                self.timer.nothing_seen();
            }
        }
        // The owner's pause, as the node has it. Whether the state offers the control is asked when it is applied,
        // after the events before it.
        match (state, status.owner_paused) {
            (State::Sharing, Some(true)) => events.push(Event::Control(Control::Pause)),
            (State::Paused, Some(false)) => events.push(Event::Control(Control::Resume)),
            _ => {}
        }
        let pending = status
            .pending_approval
            .then(|| JoinPending::new(status.node_phrase.clone()));
        Found::Plan(events, pending, NodeSeen::Read(status.live))
    }

    /// `hub_gone` (§8.8): the app stops the watchdog (H1 `-Stop`) and never retries on its own. The app's slot is
    /// held meanwhile, like for a control. A node that could not be stopped is tried again at the next look.
    fn stop_for_good(&mut self, core: &Mutex<Core>, epoch: u64, probe: &dyn Probe) -> Option<bool> {
        let reserved = {
            let mut core = core.lock().ok()?;
            if core.busy() || core.epoch() != epoch {
                return None;
            }
            core.reserve(|_| true).ok()?
        };
        let stopped = probe.stop_node();
        if stopped {
            self.timer.mark_gone();
        }
        let mut core = core.lock().ok()?;
        let before = core.machine().clone();
        let _ = core.release(reserved, stopped.then_some(Event::Fault(AttentionCode::HubGone)));
        let notice = core.set_join_pending(None);
        Some(notice || *core.machine() != before)
    }
}

/// Applies what a look found, unless the state changed or an action started while it looked: then it is older than
/// what happened, and dropped (`None`). An event the state refuses changes nothing.
fn apply(
    core: &Mutex<Core>,
    epoch: u64,
    events: &[Event],
    pending: Option<JoinPending>,
    seen: NodeSeen,
) -> Option<bool> {
    let mut core = core.lock().ok()?;
    if core.busy() || core.epoch() != epoch {
        return None;
    }
    let before = core.machine().clone();
    // Before the events: one that leaves the node not running forgets that it was read.
    let live = core.set_node_seen(seen);
    for event in events {
        let _ = core.apply(*event);
    }
    let notice = core.set_join_pending(pending);
    Some(notice || live || *core.machine() != before)
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};

    use super::*;
    use crate::core::{ControlError, JoinPending};
    use crate::node::agent::{Connection, RunningLeases};
    use crate::state::{AttentionCode, Control, Event, Machine, Role, State};
    use crate::tray::JOIN_PENDING_NOTICE;

    const PHRASE: &str = "amber otter violet harbor";

    fn agent(connection: Connection) -> AgentStatus {
        AgentStatus {
            enrolled: true,
            node_id: Some("node_01JBQ6Z5E8Y1V8Y6Y3C8V9N2W4".to_owned()),
            node_phrase: Some(PHRASE.to_owned()),
            agent_running: true,
            connection,
            pending_approval: false,
            owner_paused: Some(false),
            server_version: None,
            running_leases: RunningLeases::NotSaid,
            live: None,
        }
    }

    /// A node that runs and is connected, until a test says otherwise. Every look is recorded.
    struct FakeProbe {
        stop_code: Cell<Option<u32>>,
        running: Cell<Option<bool>>,
        task: Cell<Option<bool>>,
        status: RefCell<Option<AgentStatus>>,
        stops: Cell<bool>,
        looks: RefCell<Vec<&'static str>>,
    }

    impl Default for FakeProbe {
        fn default() -> Self {
            Self {
                stop_code: Cell::new(None),
                running: Cell::new(Some(true)),
                task: Cell::new(Some(true)),
                status: RefCell::new(Some(agent(Connection::Connected))),
                stops: Cell::new(true),
                looks: RefCell::new(Vec::new()),
            }
        }
    }

    impl FakeProbe {
        fn says(&self, status: AgentStatus) {
            *self.status.borrow_mut() = Some(status);
        }

        fn connection(&self, connection: Connection) {
            self.says(agent(connection));
        }

        fn looks(&self) -> Vec<&'static str> {
            std::mem::take(&mut *self.looks.borrow_mut())
        }
    }

    impl Probe for FakeProbe {
        fn stop_code(&self) -> Option<u32> {
            self.looks.borrow_mut().push("stop_code");
            self.stop_code.get()
        }

        fn distro_running(&self) -> Option<bool> {
            self.looks.borrow_mut().push("distro_running");
            self.running.get()
        }

        fn task_enabled(&self) -> Option<bool> {
            self.looks.borrow_mut().push("task_enabled");
            self.task.get()
        }

        fn status(&self) -> Option<AgentStatus> {
            self.looks.borrow_mut().push("status");
            self.status.borrow().clone()
        }

        fn stop_node(&self) -> bool {
            self.looks.borrow_mut().push("stop_node");
            self.stops.get()
        }
    }

    struct World {
        core: Mutex<Core>,
        probe: FakeProbe,
        monitor: Monitor,
        now: Duration,
        dir: tempfile::TempDir,
    }

    impl World {
        fn new(role: Role) -> Self {
            Self::in_state(role, State::Sharing)
        }

        fn in_state(role: Role, state: State) -> Self {
            let dir = tempfile::tempdir().expect("a temp dir");
            Self {
                core: Mutex::new(Core::new(Machine::settled(role, state).expect("a settled state"))),
                probe: FakeProbe::default(),
                monitor: Monitor::new(Some(dir.path().join(TIMER_FILE))),
                now: Duration::ZERO,
                dir,
            }
        }

        /// The app is started again: a new poll over the same file, and a state machine that starts in `sharing`.
        fn restart(&mut self) {
            let role = self.machine().role().expect("a role");
            self.core = Mutex::new(Core::new(Machine::settled(role, State::Sharing).expect("settled")));
            self.monitor = Monitor::new(Some(self.dir.path().join(TIMER_FILE)));
        }

        /// One look, `after` the last one.
        fn look_after(&mut self, after: Duration) -> bool {
            self.now += after;
            self.monitor.tick(&self.core, &self.probe, self.now)
        }

        fn look(&mut self) -> bool {
            self.look_after(POLL_INTERVAL)
        }

        fn machine(&self) -> Machine {
            self.core.lock().expect("lock").machine().clone()
        }

        fn state(&self) -> (State, Option<AttentionCode>) {
            let m = self.machine();
            (m.state(), m.attention())
        }

        fn apply(&self, event: Event) {
            self.core.lock().expect("lock").apply(event).expect("a legal event");
        }

        fn pick(&self, control: Control) {
            let mut core = self.core.lock().expect("lock");
            let ticket = core.begin(control.as_str()).expect("an offered control");
            core.finish(ticket, Ok(())).expect("applied");
        }

        fn pending(&self) -> Option<JoinPending> {
            self.core.lock().expect("lock").status().join_pending
        }
    }

    #[test]
    fn a_healthy_node_changes_nothing_and_only_the_first_look_reads_the_task() {
        let mut w = World::new(Role::Joined);
        assert!(!w.look());
        assert_eq!(
            w.probe.looks(),
            ["stop_code", "task_enabled", "distro_running", "status"]
        );
        assert!(!w.look());
        // Later looks do not start PowerShell for a node that runs.
        assert_eq!(w.probe.looks(), ["stop_code", "distro_running", "status"]);
        assert_eq!(w.state(), (State::Sharing, None));
    }

    #[test]
    fn nothing_is_looked_at_in_setup_while_updating_or_while_an_action_runs() {
        let probe = FakeProbe::default();
        let mut monitor = Monitor::new(None);
        // First run has not finished.
        let core = Mutex::new(Core::default());
        assert!(!monitor.tick(&core, &probe, Duration::from_secs(10)));
        assert!(probe.looks().is_empty());
        // An update runs.
        let mut w = World::new(Role::Hub);
        w.apply(Event::UpdateStarted);
        assert!(!w.look());
        assert!(w.probe.looks().is_empty());
        w.apply(Event::UpdateFinished);
        // A control runs: the node is between two states.
        let ticket = w.core.lock().expect("lock").begin("pause").expect("offered");
        assert!(!w.look());
        assert!(w.probe.looks().is_empty());
        w.core
            .lock()
            .expect("lock")
            .finish(ticket, Err(ControlError::Failed))
            .expect_err("the control failed");
        assert!(!w.look());
        assert!(!w.probe.looks().is_empty());
    }

    fn live(battery_paused: bool) -> crate::live::LiveCapacity {
        crate::live::LiveCapacity {
            memory_mode: crate::live::MemoryMode::Available,
            on_battery: crate::live::OnBattery::Pause,
            memory_cap_mb: Some(12288),
            offered_memory_mb: Some(6656),
            memory_limited_by: Some(crate::live::LimitedBy::FreeMemory),
            battery_paused,
            host_report_stale: false,
        }
    }

    #[test]
    fn the_node_s_live_capacity_reaches_the_core_and_on_battery_shows_at_once() {
        let mut w = World::new(Role::Joined);
        w.probe.says(AgentStatus {
            live: Some(live(false)),
            ..agent(Connection::Connected)
        });
        // The switches appear: what the window shows changed.
        assert!(w.look());
        assert!(w.core.lock().expect("lock").reporter_allowed());
        w.probe.says(AgentStatus {
            live: Some(live(true)),
            ..agent(Connection::Connected)
        });
        assert!(w.look(), "the tray turns yellow");
        let view = w.core.lock().expect("lock").status();
        assert_eq!((view.state, view.label), (State::Paused, "On battery"));
        // The owner did not pause: the machine is not moved to `paused`, and no Resume is followed.
        assert_eq!(w.state(), (State::Sharing, None));
        assert!(!w.look(), "nothing new");
    }

    #[test]
    fn a_look_that_does_not_read_the_status_closes_the_host_reporter_s_gate() {
        let mut w = World::new(Role::Joined);
        w.probe.says(AgentStatus {
            live: Some(live(false)),
            ..agent(Connection::Connected)
        });
        w.look();
        assert!(w.core.lock().expect("lock").reporter_allowed());
        // The distro was terminated outside the app, between two runs of the watchdog.
        w.probe.running.set(Some(false));
        w.look();
        assert!(!w.core.lock().expect("lock").reporter_allowed());
        w.probe.running.set(Some(true));
        w.look();
        assert!(w.core.lock().expect("lock").reporter_allowed());
        // The status cannot be read.
        *w.probe.status.borrow_mut() = None;
        w.look();
        assert!(!w.core.lock().expect("lock").reporter_allowed());
        // An agent from before §8.10.
        w.probe.connection(Connection::Connected);
        w.look();
        let core = w.core.lock().expect("lock");
        assert!(!core.reporter_allowed());
        assert_eq!(core.status().live, None);
    }

    #[test]
    fn the_distro_is_never_started_to_read_a_status() {
        // Not running, or not known to run: the status is not read (`wsl.exe -d` would start the distro).
        for running in [Some(false), None] {
            let mut w = World::new(Role::Joined);
            w.probe.running.set(running);
            w.look();
            w.look();
            assert!(!w.probe.looks().contains(&"status"), "{running:?}");
            // Between two runs of the watchdog: still `sharing`.
            assert_eq!(w.state(), (State::Sharing, None));
        }
        // `stopped`: "nothing runs", and the app does not change that.
        let mut w = World::in_state(Role::Hub, State::Stopped);
        w.probe.running.set(Some(false));
        w.look();
        w.look();
        assert!(!w.probe.looks().contains(&"status"));
        assert_eq!(w.state(), (State::Stopped, None));
    }

    #[test]
    fn a_joined_pc_whose_agent_exited_7_is_removed_for_good() {
        let mut w = World::new(Role::Joined);
        w.probe.stop_code.set(Some(7));
        w.probe.running.set(Some(false));
        w.probe.task.set(Some(false));
        assert!(w.look());
        assert_eq!(w.state(), (State::Attention, Some(AttentionCode::NodeRemoved)));
        // The record is read first, and it is enough: no PowerShell, no `wsl.exe`.
        assert_eq!(w.probe.looks(), ["stop_code"]);
        // A final error: the app looks at nothing more, and nothing brings the node back on its own.
        assert!(!w.look());
        assert!(w.probe.looks().is_empty());
        // "Stop sharing" is still offered, and leads to `stopped`, where the app stays (§8.4). The record stays on
        // disk until the node is started again, and it is not raised a second time.
        w.pick(Control::StopSharing);
        for _ in 0..5 {
            assert!(!w.look());
            assert_eq!(w.state(), (State::Stopped, None));
        }
        assert!(!w.probe.looks().contains(&"stop_code"));
    }

    #[test]
    fn a_cleared_node_removed_stays_cleared_until_the_node_runs_again() {
        // Cleared without a control (§8.4: "clearing a final error also leads to `stopped`"), or by an update.
        let clears: [&[Event]; 2] = [&[Event::FaultCleared], &[Event::UpdateStarted, Event::UpdateFinished]];
        for clear in clears {
            let mut w = World::new(Role::Joined);
            w.probe.stop_code.set(Some(7));
            w.probe.running.set(Some(false));
            w.probe.task.set(Some(false));
            assert!(w.look());
            assert_eq!(w.state(), (State::Attention, Some(AttentionCode::NodeRemoved)));
            for event in clear {
                w.apply(*event);
            }
            for _ in 0..5 {
                assert!(!w.look(), "{clear:?}");
                assert_eq!(w.state(), (State::Stopped, None), "{clear:?}");
            }
            // "Start sharing": H1 `-Start` clears the record and starts the node. The PC is still out of its cloud,
            // so the agent exits 7 again and the wrapper records it again: the error is back.
            w.pick(Control::Start);
            w.probe.running.set(Some(true));
            w.probe.task.set(Some(true));
            assert!(w.look());
            assert_eq!(w.state(), (State::Attention, Some(AttentionCode::NodeRemoved)));
        }

        // The app keeps no state between two runs and starts in `sharing`: after a restart the record is why the
        // node is stopped, and the app says so again, as it does for `hub_gone`.
        let mut w = World::new(Role::Joined);
        w.probe.stop_code.set(Some(7));
        w.probe.running.set(Some(false));
        w.probe.task.set(Some(false));
        w.look();
        w.apply(Event::FaultCleared);
        assert!(!w.look());
        assert_eq!(w.state(), (State::Stopped, None));
        w.restart();
        assert!(w.look());
        assert_eq!(w.state(), (State::Attention, Some(AttentionCode::NodeRemoved)));
    }

    #[test]
    fn the_agent_s_exit_8_is_read_like_7_and_other_codes_are_not_a_removal() {
        let mut w = World::new(Role::Joined);
        w.probe.stop_code.set(Some(8));
        assert!(w.look());
        assert_eq!(w.state(), (State::Attention, Some(AttentionCode::NodeRemoved)));
        // 6 (`agent_too_old`) is not this poll's error; the node is stopped, and the app says `stopped`.
        let mut w = World::new(Role::Joined);
        w.probe.stop_code.set(Some(6));
        w.probe.running.set(Some(false));
        w.probe.task.set(Some(false));
        assert!(w.look());
        assert_eq!(w.state(), (State::Stopped, None));
    }

    #[test]
    fn a_status_that_says_not_enrolled_is_a_removed_node() {
        // The agent says so before the wrapper has stopped the node.
        let mut w = World::new(Role::Joined);
        w.probe.connection(Connection::NotEnrolled);
        assert!(w.look());
        assert_eq!(w.state(), (State::Attention, Some(AttentionCode::NodeRemoved)));
        // A node whose config no longer names a hub (`p2pc-agent leave`) is not in the cloud either.
        let mut w = World::new(Role::Joined);
        w.probe.says(AgentStatus {
            enrolled: false,
            ..agent(Connection::NotSaid)
        });
        assert!(w.look());
        assert_eq!(w.state(), (State::Attention, Some(AttentionCode::NodeRemoved)));
    }

    #[test]
    fn on_the_hub_pc_a_removed_node_is_marked_and_the_cloud_keeps_running() {
        let mut w = World::new(Role::Hub);
        w.probe.connection(Connection::NotEnrolled);
        assert!(w.look());
        // Not `attention`: the hub runs. The node is marked, and the only control is "Turn off my cloud".
        assert_eq!(w.state(), (State::Paused, None));
        assert!(w.machine().node_removed());
        assert_eq!(w.machine().controls(), [Control::TurnOffCloud]);
        // The app keeps looking, and says nothing twice.
        assert!(!w.look());
        assert_eq!(w.probe.looks().last(), Some(&"status"));
        assert_eq!(w.state(), (State::Paused, None));
    }

    #[test]
    fn the_hub_pc_s_node_that_is_welcomed_again_loses_its_mark_and_shares() {
        let mut w = World::new(Role::Hub);
        w.probe.connection(Connection::NotEnrolled);
        w.look();
        assert!(w.machine().node_removed());
        // "Join again" worked: the agent restarts and connects.
        w.probe.connection(Connection::Connecting);
        assert!(!w.look());
        assert!(w.machine().node_removed(), "not welcomed yet");
        w.probe.connection(Connection::Connected);
        assert!(w.look());
        assert!(!w.machine().node_removed());
        // The node is not paused by its owner: the app follows it out of `paused`.
        assert_eq!(w.state(), (State::Sharing, None));
    }

    #[test]
    fn the_app_follows_the_owner_s_pause() {
        for role in [Role::Joined, Role::Hub] {
            let mut w = World::new(role);
            // Paused from a terminal in the distro (`p2pc-agent share set --paused true`).
            w.probe.says(AgentStatus {
                owner_paused: Some(true),
                ..agent(Connection::Connected)
            });
            assert!(w.look());
            assert_eq!(w.state(), (State::Paused, None));
            assert!(!w.look());
            // An agent that does not say leaves the app where it is.
            w.probe.says(AgentStatus {
                owner_paused: None,
                ..agent(Connection::Connected)
            });
            assert!(!w.look());
            assert_eq!(w.state(), (State::Paused, None));
            w.probe.says(agent(Connection::Connected));
            assert!(w.look());
            assert_eq!(w.state(), (State::Sharing, None));
        }
    }

    #[test]
    fn a_node_stopped_outside_the_app_is_stopped() {
        // The app starts while the node is stopped (the state is not kept between two runs of the app).
        for (role, running) in [(Role::Joined, Some(false)), (Role::Hub, Some(true))] {
            let mut w = World::new(role);
            w.probe.task.set(Some(false));
            w.probe.running.set(running);
            assert!(w.look());
            assert_eq!(w.state(), (State::Stopped, None));
            assert_eq!(w.machine().controls(), [Control::Start]);
            assert!(!w.probe.looks().contains(&"status"));
        }
        // Later: `install.ps1 -Stop` from a terminal. The distro is gone, and the task says why.
        let mut w = World::new(Role::Joined);
        w.look();
        w.probe.looks();
        w.probe.running.set(Some(false));
        w.probe.task.set(Some(false));
        assert!(w.look());
        assert_eq!(w.probe.looks(), ["stop_code", "distro_running", "task_enabled"]);
        assert_eq!(w.state(), (State::Stopped, None));
        // A task whose state cannot be read stops nothing.
        let mut w = World::new(Role::Joined);
        w.probe.running.set(Some(false));
        w.probe.task.set(None);
        assert!(!w.look());
        assert_eq!(w.state(), (State::Sharing, None));
    }

    #[test]
    fn a_node_started_outside_the_app_is_followed() {
        let mut w = World::in_state(Role::Joined, State::Stopped);
        w.probe.running.set(Some(false));
        w.look();
        w.probe.looks();
        // A shell in the distro is not a running node: the task decides. In `stopped` the wrapper's record is not
        // read: what it says was seen before the node stopped.
        w.probe.running.set(Some(true));
        w.probe.task.set(Some(false));
        assert!(!w.look());
        assert_eq!(w.probe.looks(), ["distro_running", "task_enabled"]);
        assert_eq!(w.state(), (State::Stopped, None));
        // `install.ps1 -Start` from a terminal.
        w.probe.task.set(Some(true));
        assert!(w.look());
        assert_eq!(w.state(), (State::Sharing, None));
    }

    #[test]
    fn a_joined_pc_that_cannot_reach_its_hub_is_hub_unreachable_until_it_connects() {
        let mut w = World::new(Role::Joined);
        w.look();
        w.probe.connection(Connection::BackingOff);
        // The first look that finds it trying starts the count: a short break of the connection is not an error.
        let mut looks = 0;
        while w.state() == (State::Sharing, None) {
            assert!(looks < 10, "never raised");
            w.look();
            looks += 1;
        }
        assert_eq!(w.state(), (State::Attention, Some(AttentionCode::HubUnreachable)));
        // One look to start, then UNREACHABLE_AFTER of observed trying.
        assert_eq!(
            looks,
            1 + (UNREACHABLE_AFTER.as_secs() / POLL_INTERVAL.as_secs()) as usize
        );
        // It retries: the app keeps looking, and the error goes when the agent connects.
        w.probe.connection(Connection::Connecting);
        assert!(!w.look());
        assert_eq!(w.probe.looks().last(), Some(&"status"));
        w.probe.connection(Connection::Connected);
        assert!(w.look());
        assert_eq!(w.state(), (State::Sharing, None));
        assert_eq!(w.monitor.unreachable().total(), Duration::ZERO);
    }

    #[test]
    fn an_agent_that_does_not_run_is_not_trying() {
        let mut w = World::new(Role::Joined);
        // The state file of a run that ended: its last word is stale.
        w.probe.says(AgentStatus {
            agent_running: false,
            ..agent(Connection::Connecting)
        });
        for _ in 0..20 {
            assert!(!w.look());
        }
        assert_eq!(w.state(), (State::Sharing, None));
        assert_eq!(w.monitor.unreachable().total(), Duration::ZERO);
        // Words that are not "trying" count nothing either.
        for word in [
            Connection::Stopped,
            Connection::NotSaid,
            Connection::WrongOwner,
            Connection::AgentTooOld,
        ] {
            w.probe.connection(word);
            for _ in 0..20 {
                assert!(!w.look(), "{word:?}");
            }
        }
        assert_eq!(w.monitor.unreachable().total(), Duration::ZERO);
    }

    #[test]
    fn the_hub_pc_is_never_hub_unreachable_or_hub_gone() {
        let mut w = World::new(Role::Hub);
        w.probe.connection(Connection::BackingOff);
        for _ in 0..100 {
            assert!(!w.look());
        }
        assert_eq!(w.state(), (State::Sharing, None));
        assert_eq!(w.monitor.unreachable().total(), Duration::ZERO);
        assert!(!w.dir.path().join(TIMER_FILE).exists());
    }

    /// Looks every minute until `total` more of trying was observed. Bounded: a count that does not grow fails.
    fn try_for(w: &mut World, total: Duration) {
        let step = Duration::from_secs(60);
        w.probe.connection(Connection::BackingOff);
        let target = w.monitor.unreachable().total() + total;
        let most = total.as_secs().div_ceil(step.as_secs()) + 2;
        w.look_after(step);
        let mut looks = 0;
        while w.monitor.unreachable().total() < target {
            assert!(looks < most, "the unreachable time does not grow");
            w.look_after(step);
            looks += 1;
        }
    }

    #[test]
    fn fourteen_days_of_hub_unreachable_stop_the_node_and_are_hub_gone() {
        let mut w = World::new(Role::Joined);
        try_for(&mut w, GONE_AFTER - Duration::from_secs(60));
        assert_eq!(w.state(), (State::Attention, Some(AttentionCode::HubUnreachable)));
        assert!(!w.probe.looks().contains(&"stop_node"));
        assert!(!w.monitor.unreachable().gone());
        // The last minute.
        assert!(w.look_after(Duration::from_secs(60)));
        assert_eq!(w.state(), (State::Attention, Some(AttentionCode::HubGone)));
        assert_eq!(w.probe.looks().iter().filter(|l| **l == "stop_node").count(), 1);
        assert!(w.monitor.unreachable().gone());
        // "Never retries on its own": nothing is looked at any more, and nothing clears it.
        w.probe.connection(Connection::Connected);
        w.probe.running.set(Some(false));
        for _ in 0..5 {
            assert!(!w.look());
        }
        assert!(w.probe.looks().is_empty());
        assert_eq!(w.state(), (State::Attention, Some(AttentionCode::HubGone)));
    }

    #[test]
    fn a_node_that_cannot_be_stopped_is_not_hub_gone_yet() {
        let mut w = World::new(Role::Joined);
        w.probe.stops.set(false);
        try_for(&mut w, GONE_AFTER);
        assert_eq!(w.state(), (State::Attention, Some(AttentionCode::HubUnreachable)));
        assert!(!w.monitor.unreachable().gone());
        // The next look tries again.
        w.probe.stops.set(true);
        assert!(w.look());
        assert_eq!(w.state(), (State::Attention, Some(AttentionCode::HubGone)));
    }

    #[test]
    fn time_nobody_saw_does_not_count() {
        let mut w = World::new(Role::Joined);
        try_for(&mut w, Duration::from_secs(3600));
        let seen = w.monitor.unreachable().total();
        // The PC sleeps for a month, and the agent is trying again when it wakes.
        w.look_after(Duration::from_secs(30 * 24 * 3600));
        assert_eq!(w.monitor.unreachable().total(), seen);
        // The same for looks that could not read a status (the distro was restarting).
        w.probe.running.set(Some(false));
        w.look_after(MAX_GAP);
        w.probe.running.set(Some(true));
        w.look_after(MAX_GAP);
        assert_eq!(w.monitor.unreachable().total(), seen);
        // Two looks at most MAX_GAP apart count in full.
        w.look_after(MAX_GAP);
        assert_eq!(w.monitor.unreachable().total(), seen + MAX_GAP);
        assert_ne!(w.state().1, Some(AttentionCode::HubGone));
    }

    #[test]
    fn one_connection_is_a_break_and_the_fourteen_days_start_again() {
        let mut w = World::new(Role::Joined);
        try_for(&mut w, GONE_AFTER - Duration::from_secs(3600));
        w.probe.connection(Connection::Connected);
        w.look();
        assert_eq!(w.state(), (State::Sharing, None));
        assert_eq!(w.monitor.unreachable().total(), Duration::ZERO);
        try_for(&mut w, Duration::from_secs(2 * 3600));
        assert_eq!(w.state(), (State::Attention, Some(AttentionCode::HubUnreachable)));
        // The break is kept on disk too.
        w.restart();
        assert!(w.monitor.unreachable().total() < Duration::from_secs(3 * 3600));
    }

    #[test]
    fn the_unreachable_time_survives_a_restart_of_the_app() {
        let mut w = World::new(Role::Joined);
        try_for(&mut w, Duration::from_secs(5 * 24 * 3600));
        let seen = w.monitor.unreachable().total();
        w.restart();
        let kept = w.monitor.unreachable().total();
        // At most one step is lost, never gained.
        assert!(kept <= seen && seen - kept < SAVE_STEP, "{kept:?} of {seen:?}");
        try_for(&mut w, GONE_AFTER - kept);
        assert_eq!(w.state(), (State::Attention, Some(AttentionCode::HubGone)));
    }

    #[test]
    fn hub_gone_is_remembered_until_the_user_starts_the_node_again() {
        let mut w = World::new(Role::Joined);
        try_for(&mut w, GONE_AFTER);
        assert_eq!(w.state().1, Some(AttentionCode::HubGone));
        // The app is started again (the next sign-in): the node is stopped, and the app still says why.
        w.restart();
        w.probe.looks();
        w.probe.running.set(Some(false));
        w.probe.task.set(Some(false));
        assert!(w.look());
        assert_eq!(w.state(), (State::Attention, Some(AttentionCode::HubGone)));
        assert!(w.probe.looks().is_empty(), "known without a look at the node");
        // The user stops, and the app stays `stopped`; then starts again: the count starts again with the node.
        w.pick(Control::StopSharing);
        for _ in 0..5 {
            assert!(!w.look());
            assert_eq!(w.state(), (State::Stopped, None));
        }
        assert!(w.monitor.unreachable().gone(), "`stopped` forgets nothing");
        w.pick(Control::Start);
        w.probe.running.set(Some(true));
        w.probe.task.set(Some(true));
        w.probe.connection(Connection::BackingOff);
        assert!(!w.look());
        assert!(!w.monitor.unreachable().gone());
        assert_eq!(w.monitor.unreachable().total(), Duration::ZERO);
        assert_eq!(w.state(), (State::Sharing, None));
        w.restart();
        assert!(!w.monitor.unreachable().gone());
    }

    #[test]
    fn a_timer_file_that_is_not_the_app_s_object_is_a_count_of_zero() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let file = dir.path().join(TIMER_FILE);
        for text in [
            "",
            "not json",
            "[1, true]",
            "null",
            "{\"version\": 2, \"unreachable_secs\": 99, \"gone\": true}",
        ] {
            std::fs::write(&file, text).expect("written");
            let timer = Unreachable::load(Some(file.clone()));
            assert_eq!((timer.total(), timer.gone()), (Duration::ZERO, false), "{text:?}");
        }
        std::fs::write(&file, "{\"version\": 1, \"unreachable_secs\": 7200, \"gone\": false}").expect("written");
        let timer = Unreachable::load(Some(file.clone()));
        assert_eq!((timer.total(), timer.gone()), (Duration::from_secs(7200), false));
        // A count nobody could have seen is not believed.
        std::fs::write(
            &file,
            "{\"version\": 1, \"unreachable_secs\": 18446744073709551615, \"gone\": false}",
        )
        .expect("written");
        assert_eq!(Unreachable::load(Some(file)).total(), GONE_AFTER);
    }

    #[test]
    fn a_node_that_waits_for_approval_shows_join_pending_with_its_phrase() {
        let mut w = World::new(Role::Joined);
        w.probe.says(AgentStatus {
            pending_approval: true,
            ..agent(Connection::Connected)
        });
        assert!(w.look());
        assert_eq!(
            w.pending(),
            Some(JoinPending {
                message: JOIN_PENDING_NOTICE,
                node_phrase: Some(PHRASE.to_owned()),
            })
        );
        // It waits: the state is unchanged, and the same look twice changes nothing.
        assert_eq!(w.state(), (State::Sharing, None));
        assert!(!w.look());
        // Approved on the hub PC (`NodeApproved`, or the next `Welcome`).
        w.probe.says(agent(Connection::Connected));
        assert!(w.look());
        assert_eq!(w.pending(), None);
        // A node that is stopped waits for nothing.
        w.probe.says(AgentStatus {
            pending_approval: true,
            ..agent(Connection::Connected)
        });
        w.look();
        assert!(w.pending().is_some());
        w.probe.running.set(Some(false));
        w.probe.task.set(Some(false));
        assert!(w.look());
        assert_eq!((w.state().0, w.pending()), (State::Stopped, None));
    }

    #[test]
    fn what_was_seen_while_the_state_changed_is_dropped() {
        let mut w = World::new(Role::Joined);
        w.probe.connection(Connection::BackingOff);
        // One look short of `hub_unreachable`.
        for _ in 0..(UNREACHABLE_AFTER.as_secs() / POLL_INTERVAL.as_secs()) {
            assert!(!w.look());
        }
        // While the next look reads the status, the user's "Stop sharing" finishes.
        let stop = || {
            let mut core = w.core.lock().expect("lock");
            let ticket = core.begin("stop_sharing").expect("offered");
            core.finish(ticket, Ok(())).expect("applied");
        };
        let probe = PausingProbe {
            inner: &w.probe,
            act: &stop,
        };
        w.now += POLL_INTERVAL;
        assert!(!w.monitor.tick(&w.core, &probe, w.now));
        // What the look saw is older than the stop: a stopped node is not "hub unreachable".
        assert_eq!(w.state(), (State::Stopped, None));
        // The next look starts from the state as it is: the node is stopped, and stays so.
        w.probe.running.set(Some(false));
        w.probe.task.set(Some(false));
        assert!(!w.look());
        assert_eq!(w.state(), (State::Stopped, None));
    }

    #[test]
    fn the_node_s_own_probe_reads_the_stop_record_and_the_status_and_stops_with_h1_s_stop() {
        use crate::node::agent::STATUS_COMMAND;
        use crate::node::control::HubSide;
        use crate::setup::hub::HubError;
        use crate::testkit::{FakePause, FakeRunner, output, powershell, runs, schtasks, wsl};

        struct NoHub;
        impl HubSide for NoHub {
            fn cancel_jobs_on(&self, _: &str) -> Result<usize, HubError> {
                Err(HubError::NotAvailable)
            }
            fn close(&self) {}
        }

        let dir = tempfile::tempdir().expect("a temp dir");
        let layout = p2pc_wsl::Layout::new(dir.path());
        std::fs::create_dir_all(layout.root()).expect("the P2PC dir");
        let runner = FakeRunner::default();
        let node = WslNode::new(
            runner.clone(),
            FakePause::default(),
            Some(layout.clone()),
            std::sync::Arc::new(NoHub),
        );
        let probe: &dyn Probe = &node;

        // No record: no code. A record: the agent's exit code in it.
        assert_eq!(probe.stop_code(), None);
        std::fs::write(
            layout.stop_record(),
            "exit_code=7\ntime=2026-11-12T10:00:00Z\nreason=not_enrolled\n",
        )
        .expect("the stop record");
        assert_eq!(probe.stop_code(), Some(7));
        assert!(runner.calls().is_empty(), "a file read, no program");

        runner.on(
            runs(&STATUS_COMMAND),
            output(0, "{\"enrolled\": true, \"connection\": \"backing_off\"}"),
        );
        assert_eq!(probe.status().map(|s| s.connection), Some(Connection::BackingOff));

        runner.on(schtasks("/DISABLE"), output(0, ""));
        runner.on(schtasks("/End"), output(0, ""));
        runner.on(wsl(&["--terminate", "p2pc-node"]), output(0, ""));
        runner.on(powershell(), output(0, "state=Disabled\n"));
        runner.on(wsl(&["--list", "--running", "--quiet"]), output(0, ""));
        assert!(probe.stop_node());
        assert!(
            runner
                .lines()
                .contains(&"schtasks.exe /Change /DISABLE /TN \\P2PC node".to_owned())
        );
    }

    /// A probe that runs `act` while the status is read.
    struct PausingProbe<'a> {
        inner: &'a FakeProbe,
        act: &'a dyn Fn(),
    }

    impl Probe for PausingProbe<'_> {
        fn stop_code(&self) -> Option<u32> {
            self.inner.stop_code()
        }

        fn distro_running(&self) -> Option<bool> {
            self.inner.distro_running()
        }

        fn task_enabled(&self) -> Option<bool> {
            self.inner.task_enabled()
        }

        fn status(&self) -> Option<AgentStatus> {
            let status = self.inner.status();
            (self.act)();
            status
        }

        fn stop_node(&self) -> bool {
            self.inner.stop_node()
        }
    }
}
