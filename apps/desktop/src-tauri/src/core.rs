// SPDX-License-Identifier: Apache-2.0

//! The app core behind the window's commands and the tray: the state machine, the one control in flight, and what the
//! window is shown (H2 §8.4, §8.9).
//!
//! A control runs in three steps, so that the slow part (driving `wsl.exe`) never holds the lock:
//! 1. [`Core::begin`] validates the name the webview sent, checks that the current state offers it and that no other
//!    control is running, and returns a [`Ticket`];
//! 2. the caller runs [`NodeControl::run`] without the lock (on a blocking thread);
//! 3. [`Core::finish`] applies the transition only if the action succeeded, and frees the slot.
//!
//! The node actions themselves (`p2pc-agent share set --paused …` and H1 `-Stop` through `p2pc-wsl`) sit behind
//! [`NodeControl`]; the real one is [`crate::node::control::WslNode`]. An action that fails or is not available
//! changes nothing, so the app never shows a state the node is not in.
//!
//! An action that is not a control (a share change, "Join again", a Settings change that restarts the node) takes
//! the same slot through [`run_reserved`], and the status poll ([`crate::node::monitor`]) stays out while the slot is
//! taken and drops what it saw when [`Core::epoch`] moved meanwhile.
//!
//! The poll also leaves here what the node said about live capacity (§8.10, [`NodeSeen`]). Two things follow from it:
//! - **"On battery"**: while only the agent's battery pause holds, the window and the tray show `paused` with "On
//!   battery", yellow, and no "Resume" (it would not end that pause). The state machine stays in `sharing`: the
//!   battery pause is the agent's, not the owner's, and ends by itself about a minute after the PC is plugged in;
//! - **the host reporter's gate** ([`Core::reporter_allowed`]).

use serde::Serialize;

use crate::live::{LiveCapacity, LiveView, ON_BATTERY_LABEL, ON_BATTERY_NOTICE};
use crate::state::{AttentionCode, Control, Event, Machine, Role, State, TrayColor};
use crate::tray::{HUB_NOTICE, JOIN_PENDING_NOTICE, NODE_REMOVED_HUB_NOTICE, needs_confirmation, state_label};

/// The node actions behind the controls.
pub trait NodeControl: Send + Sync {
    /// Carries out `control` on this PC (`role` decides what "stop" means, §8.4). Blocking.
    fn run(&self, control: Control, role: Role) -> Result<(), ControlError>;
}

/// Why a node action failed. Fixed codes only: never raw command output (§8.2 "Errors").
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ControlError {
    /// This build cannot carry out the action yet.
    #[error("not available in this build")]
    NotAvailable,
    /// The action ran and failed.
    #[error("the action failed")]
    Failed,
}

/// The error a window command returns: a fixed code, serialized as its snake-case name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, thiserror::Error)]
#[serde(rename_all = "snake_case")]
pub enum CommandError {
    /// An argument is not one the command accepts.
    #[error("invalid argument")]
    InvalidArgument,
    /// The current state does not offer this control.
    #[error("not allowed now")]
    NotAllowed,
    /// Another control is still running.
    #[error("another action is running")]
    Busy,
    /// This build cannot do it yet.
    #[error("not available in this build")]
    NotAvailable,
    /// The action failed.
    #[error("the action failed")]
    Failed,
    /// The app's own state is broken (a poisoned lock); restarting the app clears it.
    #[error("internal error")]
    Internal,
}

impl From<ControlError> for CommandError {
    fn from(e: ControlError) -> Self {
        match e {
            ControlError::NotAvailable => CommandError::NotAvailable,
            ControlError::Failed => CommandError::Failed,
        }
    }
}

/// A control offered to the window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ControlView {
    /// The name to send back to the `control` command.
    pub id: Control,
    /// The spec's words for it on this PC.
    pub label: &'static str,
    /// Whether the window must confirm it first (§8.4).
    pub confirm: bool,
}

/// What the `status` command returns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StatusView {
    /// The state of §8.4.
    pub state: State,
    /// Its words.
    pub label: &'static str,
    /// The tray icon's colour.
    pub tray: TrayColor,
    /// Hub PC or joined PC, once first run has finished.
    pub role: Option<Role>,
    /// The §8.8 error, in `attention`.
    pub attention: Option<AttentionCode>,
    /// The controls offered now.
    pub controls: Vec<ControlView>,
    /// The §8.6 sentence, on the hub PC.
    pub hub_notice: Option<&'static str>,
    /// Hub PC only: this PC's own node was removed from the cloud while the hub keeps running (§8.5, §8.8).
    pub node_removed: bool,
    /// The words for `node_removed`.
    pub node_notice: Option<&'static str>,
    /// `join_pending` (§8.8): this PC's node waits to be approved on the hub PC.
    pub join_pending: Option<JoinPending>,
    /// Whether a control is running.
    pub busy: bool,
    /// A control the user picked in the tray that the window must now ask to confirm (§8.4).
    pub ask_confirm: Option<Control>,
    /// "On battery" (§8.10): what the window says instead of offering "Resume".
    pub battery_notice: Option<&'static str>,
    /// Live capacity as the node last said it (§8.10). `None` for an agent from before it (or before the first
    /// look): the window then hides the two switches.
    pub live: Option<LiveView>,
}

/// `join_pending` (§8.8): the node is enrolled and waits to be approved on the hub PC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JoinPending {
    /// The fixed words of §8.8.
    pub message: &'static str,
    /// The node phrase to compare on the hub PC (§5.5), when the node says it.
    pub node_phrase: Option<String>,
}

impl JoinPending {
    /// The notice for a node with this phrase.
    pub fn new(node_phrase: Option<String>) -> Self {
        Self {
            message: JOIN_PENDING_NOTICE,
            node_phrase,
        }
    }
}

/// The slot, taken by [`Core::reserve`] for an action that is not a control. It must be handed back to
/// [`Core::release`].
#[derive(Debug, PartialEq, Eq)]
#[must_use = "a reservation must be handed back to Core::release, or nothing else can run"]
pub struct Reserved(());

/// A control that [`Core::begin`] accepted and that must be handed back to [`Core::finish`].
#[derive(Debug, PartialEq, Eq)]
#[must_use = "a ticket must be handed back to Core::finish, or no other control can run"]
pub struct Ticket {
    control: Control,
    role: Role,
}

impl Ticket {
    /// The control to run.
    pub fn control(&self) -> Control {
        self.control
    }

    /// The PC's role.
    pub fn role(&self) -> Role {
        self.role
    }
}

/// What one look of the status poll found out about the node's live capacity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeSeen {
    /// The look did not read the agent's status (the distro does not run, or the status could not be read).
    NotRead,
    /// The look read it: with its `live_capacity`, or `None` for an agent from before §8.10.
    Read(Option<LiveCapacity>),
}

/// The state machine plus the one control in flight.
#[derive(Debug, Clone, Default)]
pub struct Core {
    machine: Machine,
    busy: bool,
    /// Set by the tray for a control that needs confirmation; shown once by the window ([`Core::take_status`]).
    pending_confirm: Option<Control>,
    /// Moves with every change of the state or the slot ([`Core::epoch`]).
    epoch: u64,
    /// The node waits to be approved on the hub PC, as the status poll found it.
    join_pending: Option<JoinPending>,
    /// Live capacity as the node last said it. Kept when a look cannot read the status, for the window; cleared
    /// whenever the state leaves the ones where the node runs.
    live: Option<LiveCapacity>,
    /// The last look read the agent's status. Cleared whenever the state leaves the ones where the node runs.
    node_read: bool,
}

impl Core {
    /// A core starting from `machine`.
    pub fn new(machine: Machine) -> Self {
        Self {
            machine,
            busy: false,
            pending_confirm: None,
            epoch: 0,
            join_pending: None,
            live: None,
            node_read: false,
        }
    }

    /// Records that the user picked `control` in the tray and the window must ask to confirm it. Refused (`false`)
    /// for a control that needs no confirmation or that the state does not offer.
    pub fn ask_confirmation(&mut self, control: Control) -> bool {
        let ok = needs_confirmation(control) && self.machine.allows(control);
        if ok {
            self.pending_confirm = Some(control);
        }
        ok
    }

    /// What the window shows, handing over a pending confirmation once: the window's `status` command.
    pub fn take_status(&mut self) -> StatusView {
        let view = self.status();
        self.pending_confirm = None;
        view
    }

    /// The state machine.
    pub fn machine(&self) -> &Machine {
        &self.machine
    }

    /// Only the agent's battery pause holds: the app is `sharing` and the node says `battery_paused` (§8.10). When the
    /// owner's pause holds too, the app is `paused` and shows that pause, with its "Resume".
    pub fn on_battery(&self) -> bool {
        self.machine.state() == State::Sharing && self.live.as_ref().is_some_and(|l| l.battery_paused)
    }

    /// The state the window and the tray show: `paused` while [`Core::on_battery`], else the machine's.
    pub fn shown_state(&self) -> State {
        if self.on_battery() {
            State::Paused
        } else {
            self.machine.state()
        }
    }

    /// The tray's tooltip words for the shown state.
    pub fn shown_label(&self) -> &'static str {
        if self.on_battery() {
            ON_BATTERY_LABEL
        } else {
            state_label(self.machine.state())
        }
    }

    /// Live capacity as the node last said it.
    pub fn live(&self) -> Option<&LiveCapacity> {
        self.live.as_ref()
    }

    /// The last look of the status poll read the agent's status, from a distro that runs, and the state has not left
    /// `sharing`, `paused` or `attention` since: [`Self::live`] is what the agent says now, not what it said before.
    pub fn status_read(&self) -> bool {
        self.node_read
    }

    /// Whether the host reporter (§8.10 "WSL2", [`crate::host_report`]) may run now: first run has finished, the
    /// state is `sharing`, `paused` or `attention` (not after a final error), no action holds the slot (a control, a
    /// share change, a join or a restart of the node), the last look read the agent's status, and that agent has live
    /// capacity. Never in `setup`, `stopped` or `updating`: starting `wsl.exe -d p2pc-node` starts a stopped distro.
    pub fn reporter_allowed(&self) -> bool {
        self.node_runs() && self.machine.role().is_some() && !self.busy && self.node_read && self.live.is_some()
    }

    /// The state is one where the node runs: `sharing`, `paused`, or `attention` without a final error (`hub_gone`,
    /// `node_removed`). Out of these the monitor reads no status: the live reading ends with them.
    fn node_runs(&self) -> bool {
        match self.machine.state() {
            State::Sharing | State::Paused => true,
            State::Attention => !self.machine.attention().is_some_and(AttentionCode::is_terminal),
            State::Setup | State::Stopped | State::Updating => false,
        }
    }

    /// Records what a look of the status poll found. Returns whether that changed what the window or the tray show.
    pub fn set_node_seen(&mut self, seen: NodeSeen) -> bool {
        let before = (self.shown_state(), self.live.as_ref().map(LiveCapacity::view));
        match seen {
            NodeSeen::NotRead => self.node_read = false,
            // Read just before a stop, and recorded after it: dropped, as the stop forgot the last one.
            NodeSeen::Read(_) if !self.node_runs() => {}
            NodeSeen::Read(live) => {
                self.node_read = true;
                self.live = live;
            }
        }
        before != (self.shown_state(), self.live.as_ref().map(LiveCapacity::view))
    }

    /// What the window shows.
    pub fn status(&self) -> StatusView {
        let m = &self.machine;
        let controls = match m.role() {
            Some(role) if !self.busy => m
                .controls()
                .into_iter()
                .map(|c| ControlView {
                    id: c,
                    label: c.label(role),
                    confirm: needs_confirmation(c),
                })
                .collect(),
            _ => Vec::new(),
        };
        StatusView {
            state: self.shown_state(),
            label: self.shown_label(),
            tray: self.shown_state().tray_color(),
            role: m.role(),
            attention: m.attention(),
            controls,
            hub_notice: (m.role() == Some(Role::Hub)).then_some(HUB_NOTICE),
            node_removed: m.node_removed(),
            node_notice: m.node_removed().then_some(NODE_REMOVED_HUB_NOTICE),
            join_pending: self.join_pending.clone(),
            busy: self.busy,
            // Only while the state still offers it (a stale request is dropped).
            ask_confirm: self.pending_confirm.filter(|c| !self.busy && m.allows(*c)),
            battery_notice: self.on_battery().then_some(ON_BATTERY_NOTICE),
            // `state_changed` forgets it out of the states where the node runs; asked again here as a second guard.
            live: self.live.as_ref().filter(|_| self.node_runs()).map(LiveCapacity::view),
        }
    }

    /// Step 1: accepts the control named `name` if the current state offers it and nothing else runs.
    pub fn begin(&mut self, name: &str) -> Result<Ticket, CommandError> {
        let control = Control::parse(name).ok_or(CommandError::InvalidArgument)?;
        if self.busy {
            return Err(CommandError::Busy);
        }
        let role = self.machine.role().ok_or(CommandError::NotAllowed)?;
        if !self.machine.allows(control) {
            return Err(CommandError::NotAllowed);
        }
        self.busy = true;
        self.moved();
        // The user acted: a confirmation asked from the tray is no longer pending.
        self.pending_confirm = None;
        Ok(Ticket { control, role })
    }

    /// Step 3: frees the slot and, if the action succeeded, applies its transition.
    pub fn finish(&mut self, ticket: Ticket, outcome: Result<(), ControlError>) -> Result<StatusView, CommandError> {
        self.busy = false;
        self.moved();
        outcome?;
        self.machine
            .apply(Event::Control(ticket.control))
            .map_err(|_| CommandError::NotAllowed)?;
        self.state_changed();
        Ok(self.status())
    }

    /// Applies an event that does not come from the user (setup done, update, fault).
    pub fn apply(&mut self, event: Event) -> Result<State, crate::state::IllegalTransition> {
        self.moved();
        let applied = self.machine.apply(event);
        self.state_changed();
        applied
    }

    /// Whether an action runs now.
    pub fn busy(&self) -> bool {
        self.busy
    }

    /// A number that moves whenever the state or the slot may have changed. A watcher that looked at the node
    /// without the lock compares it, and drops what it saw when something happened meanwhile.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    fn moved(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
    }

    /// After the machine moved: a state where the node does not run ([`Self::node_runs`]) forgets the status and
    /// that it was read. The window shows no offer, no follow note, no "On battery" and no "Share on battery" from a
    /// reading of a node that no longer runs, and the host reporter waits for a new look after the node starts again.
    fn state_changed(&mut self) {
        if !self.node_runs() {
            self.node_read = false;
            self.live = None;
        }
    }

    /// Takes the slot for an action that is not a control (a share change, "Join again", a Settings change that
    /// restarts the node), if `permitted` says the state allows it and nothing else runs.
    pub fn reserve(&mut self, permitted: impl FnOnce(&Machine) -> bool) -> Result<Reserved, CommandError> {
        if self.busy {
            return Err(CommandError::Busy);
        }
        if !permitted(&self.machine) {
            return Err(CommandError::NotAllowed);
        }
        self.busy = true;
        self.moved();
        self.pending_confirm = None;
        Ok(Reserved(()))
    }

    /// Frees the slot, and applies what the action did to the node. An event the state refuses changes nothing.
    pub fn release(&mut self, reserved: Reserved, event: Option<Event>) -> StatusView {
        let Reserved(()) = reserved;
        self.busy = false;
        self.moved();
        if let Some(event) = event {
            let _ = self.machine.apply(event);
            self.state_changed();
        }
        self.status()
    }

    /// Sets or clears `join_pending`, as the status poll found it. Returns whether that changed what is shown.
    pub fn set_join_pending(&mut self, pending: Option<JoinPending>) -> bool {
        let changed = self.join_pending != pending;
        self.join_pending = pending;
        changed
    }
}

/// Runs an action that is not a control with the app's slot held: [`Core::reserve`], `work` without the lock (it is
/// slow), then [`Core::release`] with the event `work` returns beside its result.
pub fn run_reserved<T>(
    core: &std::sync::Mutex<Core>,
    permitted: impl FnOnce(&Machine) -> bool,
    work: impl FnOnce() -> (T, Option<Event>),
) -> Result<T, CommandError> {
    let reserved = core.lock().map_err(|_| CommandError::Internal)?.reserve(permitted)?;
    let (result, event) = work();
    let _ = core
        .lock()
        .map_err(|_| CommandError::Internal)?
        .release(reserved, event);
    Ok(result)
}

/// A share change (§8.4), then the agent's status read again at once, both with the app's slot held: `change` runs
/// `share set`, and only once it succeeded (the distro is known to run) does `read` read the status; no stop can come
/// between them. `read` gives the status' live capacity, or `None` when it could not read it (the last look stays).
/// Its outer `Err` is the slot's: the state does not permit it, or another action runs.
pub fn change_then_read<T>(
    core: &std::sync::Mutex<Core>,
    permitted: impl FnOnce(&Machine) -> bool,
    change: impl FnOnce() -> Result<T, CommandError>,
    read: impl FnOnce() -> Option<Option<LiveCapacity>>,
) -> Result<Result<T, CommandError>, CommandError> {
    run_reserved(core, permitted, || {
        let changed = change();
        if changed.is_ok()
            && let Some(live) = read()
            && let Ok(mut core) = core.lock()
        {
            core.set_node_seen(NodeSeen::Read(live));
        }
        (changed, None)
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    /// Records the actions and answers with a canned outcome.
    #[derive(Debug)]
    struct FakeNode {
        outcome: Result<(), ControlError>,
        ran: Mutex<Vec<(Control, Role)>>,
    }

    impl FakeNode {
        fn answering(outcome: Result<(), ControlError>) -> Self {
            Self {
                outcome,
                ran: Mutex::new(Vec::new()),
            }
        }
    }

    impl NodeControl for FakeNode {
        fn run(&self, control: Control, role: Role) -> Result<(), ControlError> {
            self.ran.lock().expect("lock").push((control, role));
            self.outcome
        }
    }

    fn sharing(role: Role) -> Core {
        Core::new(Machine::settled(role, State::Sharing).expect("settled"))
    }

    fn run(core: &mut Core, node: &dyn NodeControl, name: &str) -> Result<StatusView, CommandError> {
        let ticket = core.begin(name)?;
        let outcome = node.run(ticket.control(), ticket.role());
        core.finish(ticket, outcome)
    }

    #[test]
    fn a_successful_control_changes_the_state() {
        let node = FakeNode::answering(Ok(()));
        let mut core = sharing(Role::Joined);
        let view = run(&mut core, &node, "pause").expect("pause");
        assert_eq!(view.state, State::Paused);
        assert_eq!(view.tray, TrayColor::Yellow);
        assert_eq!(*node.ran.lock().expect("lock"), vec![(Control::Pause, Role::Joined)]);
    }

    #[test]
    fn a_failed_control_changes_nothing_and_frees_the_slot() {
        for (outcome, error) in [
            (ControlError::Failed, CommandError::Failed),
            (ControlError::NotAvailable, CommandError::NotAvailable),
        ] {
            let node = FakeNode::answering(Err(outcome));
            let mut core = sharing(Role::Hub);
            assert_eq!(run(&mut core, &node, "pause"), Err(error));
            assert_eq!(core.machine().state(), State::Sharing);
            assert!(!core.status().busy);
        }
    }

    #[test]
    fn a_node_whose_actions_are_not_available_refuses_every_control_and_keeps_its_state() {
        // A PC without the P2PC folder, or an OS without WSL: the real node answers "not available" for every action.
        let node = FakeNode::answering(Err(ControlError::NotAvailable));
        for role in [Role::Hub, Role::Joined] {
            let mut core = sharing(role);
            for control in core.machine().controls() {
                assert_eq!(run(&mut core, &node, control.as_str()), Err(CommandError::NotAvailable));
                assert_eq!(core.machine().state(), State::Sharing);
            }
        }
    }

    #[test]
    fn unknown_names_are_invalid_and_run_nothing() {
        let node = FakeNode::answering(Ok(()));
        let mut core = sharing(Role::Joined);
        for name in ["", "PAUSE", "rm -rf /", "pause;resume", "control:pause"] {
            assert_eq!(
                run(&mut core, &node, name),
                Err(CommandError::InvalidArgument),
                "{name:?}"
            );
        }
        assert!(node.ran.lock().expect("lock").is_empty());
    }

    #[test]
    fn controls_the_state_does_not_offer_are_refused_and_run_nothing() {
        let node = FakeNode::answering(Ok(()));
        let mut core = sharing(Role::Joined);
        for name in ["resume", "start", "turn_off_cloud", "stop_sharing_this_pc"] {
            assert_eq!(run(&mut core, &node, name), Err(CommandError::NotAllowed), "{name:?}");
        }
        let mut setup = Core::default();
        assert_eq!(run(&mut setup, &node, "pause"), Err(CommandError::NotAllowed));
        assert!(node.ran.lock().expect("lock").is_empty());
    }

    #[test]
    fn only_one_control_runs_at_a_time() {
        let mut core = sharing(Role::Hub);
        let first = core.begin("pause").expect("first");
        assert_eq!(core.begin("turn_off_cloud"), Err(CommandError::Busy));
        assert!(core.status().busy);
        assert!(core.status().controls.is_empty(), "no control offered while one runs");
        core.finish(first, Ok(())).expect("finish");
        assert!(core.begin("resume").is_ok());
    }

    #[test]
    fn a_state_change_while_running_refuses_the_late_transition() {
        let mut core = sharing(Role::Joined);
        let ticket = core.begin("pause").expect("begin");
        core.apply(Event::Fault(AttentionCode::DistroUnhealthy)).expect("fault");
        assert_eq!(core.finish(ticket, Ok(())), Err(CommandError::NotAllowed));
        assert_eq!(core.machine().state(), State::Attention);
        assert!(!core.status().busy);
    }

    #[test]
    fn the_status_shows_controls_with_their_words_and_confirmations() {
        let view = sharing(Role::Hub).status();
        assert_eq!(view.hub_notice, Some(HUB_NOTICE));
        let shown: Vec<_> = view.controls.iter().map(|c| (c.id, c.label, c.confirm)).collect();
        assert_eq!(
            shown,
            vec![
                (Control::Pause, "Pause", false),
                (Control::StopSharingThisPc, "Stop sharing this PC", true),
                (Control::TurnOffCloud, "Turn off my cloud", true),
            ]
        );
        assert_eq!(sharing(Role::Joined).status().hub_notice, None);
    }

    #[test]
    fn the_status_of_a_new_app_is_setup() {
        let view = Core::default().status();
        let json = serde_json::to_value(&view).expect("serialize");
        assert_eq!(
            json,
            serde_json::json!({
                "state": "setup",
                "label": "Setting up",
                "tray": "grey",
                "role": null,
                "attention": null,
                "controls": [],
                "hub_notice": null,
                "node_removed": false,
                "node_notice": null,
                "join_pending": null,
                "busy": false,
                "ask_confirm": null,
                "battery_notice": null,
                "live": null,
            })
        );
    }

    #[test]
    fn an_action_that_is_not_a_control_takes_the_same_slot() {
        let mut core = sharing(Role::Hub);
        let reserved = core
            .reserve(|m| m.state() == State::Sharing)
            .expect("free and permitted");
        assert!(core.busy());
        assert!(core.status().busy && core.status().controls.is_empty());
        // Nothing else runs meanwhile.
        assert_eq!(core.begin("pause"), Err(CommandError::Busy));
        assert_eq!(core.reserve(|_| true), Err(CommandError::Busy));
        let view = core.release(reserved, None);
        assert!(!view.busy && !core.busy());
        assert_eq!(view.state, State::Sharing);
        // Released with what the action did to the node.
        let reserved = core.reserve(|_| true).expect("free");
        assert!(
            core.release(reserved, Some(Event::Fault(AttentionCode::NodeRemoved)))
                .node_removed
        );
        let reserved = core.reserve(|_| true).expect("free");
        assert!(!core.release(reserved, Some(Event::NodeRejoined)).node_removed);
        // An event the state refuses changes nothing, and the slot is free again.
        let reserved = core.reserve(|_| true).expect("free");
        let view = core.release(reserved, Some(Event::NodeRejoined));
        assert_eq!(
            (view.busy, view.state, view.node_removed),
            (false, State::Paused, false)
        );
    }

    #[test]
    fn an_action_the_state_does_not_permit_is_refused_and_takes_no_slot() {
        let mut core = Core::default();
        assert_eq!(core.reserve(|m| m.role().is_some()), Err(CommandError::NotAllowed));
        assert!(!core.busy());
        assert!(core.reserve(|_| true).is_ok());
    }

    #[test]
    fn the_epoch_moves_with_every_change_of_the_state_or_the_slot() {
        let mut core = sharing(Role::Joined);
        let mut last = core.epoch();
        let mut moved = |core: &Core| {
            let now = core.epoch();
            let moved = now != last;
            last = now;
            moved
        };
        let ticket = core.begin("pause").expect("offered");
        assert!(moved(&core), "a control began");
        core.finish(ticket, Ok(())).expect("applied");
        assert!(moved(&core), "a control finished");
        core.apply(Event::Fault(AttentionCode::HubUnreachable)).expect("legal");
        assert!(moved(&core), "an event");
        let reserved = core.reserve(|_| true).expect("free");
        assert!(moved(&core), "a reservation");
        let _ = core.release(reserved, None);
        assert!(moved(&core), "a release");
        // Looking changes nothing, and neither does a refused control.
        let _ = (core.status(), core.take_status(), core.machine().state());
        assert_eq!(core.begin("resume"), Err(CommandError::NotAllowed));
        assert!(!moved(&core));
    }

    #[test]
    fn a_reserved_action_runs_without_the_lock_and_its_event_is_applied() {
        let core = Mutex::new(sharing(Role::Hub));
        // The work sees the slot taken, and can lock the core itself: the lock is not held while it runs.
        let result = run_reserved(
            &core,
            |m| m.role() == Some(Role::Hub),
            || {
                let busy = core.lock().expect("not held").busy();
                (busy, Some(Event::Fault(AttentionCode::NodeRemoved)))
            },
        );
        assert_eq!(result, Ok(true));
        let after = core.lock().expect("lock");
        assert!(!after.busy() && after.machine().node_removed());
        drop(after);
        // Refused: the work never runs.
        let mut ran = false;
        let refused = run_reserved(
            &core,
            |_| false,
            || {
                ran = true;
                ((), None)
            },
        );
        assert_eq!((refused, ran), (Err(CommandError::NotAllowed), false));
        let ticket = core.lock().expect("lock").begin("turn_off_cloud").expect("offered");
        assert_eq!(run_reserved(&core, |_| true, || ((), None)), Err(CommandError::Busy));
        let _ = core.lock().expect("lock").finish(ticket, Err(ControlError::Failed));
    }

    #[test]
    fn join_pending_is_shown_with_its_fixed_words_until_it_is_cleared() {
        let mut core = sharing(Role::Joined);
        assert_eq!(core.status().join_pending, None);
        let pending = JoinPending::new(Some("amber otter".to_owned()));
        assert!(core.set_join_pending(Some(pending.clone())));
        assert!(
            !core.set_join_pending(Some(pending.clone())),
            "the same again is no change"
        );
        assert_eq!(core.status().join_pending, Some(pending));
        let json = serde_json::to_value(core.status()).expect("serialize");
        assert_eq!(
            json["join_pending"],
            serde_json::json!({
                "message": "Approve this PC in the P2PC app on your hub PC",
                "node_phrase": "amber otter",
            })
        );
        assert!(core.set_join_pending(None));
        assert!(!core.set_join_pending(None));
        assert_eq!(core.status().join_pending, None);
    }

    #[test]
    fn the_hub_pc_shows_its_node_as_removed_and_says_the_cloud_keeps_running() {
        // §8.8 `node_removed` ("This PC was removed from your cloud") on the hub PC, where §8.5 keeps the hub running.
        let mut core = sharing(Role::Hub);
        assert!(!core.status().node_removed);
        assert_eq!(core.status().node_notice, None);
        // No `FaultCleared` is needed or sent: nothing would ever clear this error.
        assert_eq!(core.apply(Event::Fault(AttentionCode::NodeRemoved)), Ok(State::Paused));
        let view = core.status();
        // The hub keeps running: `paused`, not `stopped` (the whole cloud offline), and no error is shown.
        assert_eq!(view.state, State::Paused);
        assert_eq!(view.attention, None);
        assert!(view.node_removed);
        assert_eq!(view.node_notice, Some(NODE_REMOVED_HUB_NOTICE));
        // The hub PC keeps its §8.6 sentence, and its only control is the cloud's own.
        assert_eq!(view.hub_notice, Some(HUB_NOTICE));
        let ids: Vec<_> = view.controls.iter().map(|c| c.id).collect();
        assert_eq!(ids, vec![Control::TurnOffCloud]);
        assert!(NODE_REMOVED_HUB_NOTICE.contains("removed from your cloud"));
        assert!(NODE_REMOVED_HUB_NOTICE.contains("keeps running"));
    }

    #[test]
    fn a_joined_pc_has_no_removed_node_mark_its_node_removed_error_is_final() {
        let mut core = sharing(Role::Joined);
        core.apply(Event::Fault(AttentionCode::NodeRemoved)).expect("fault");
        let view = core.status();
        assert_eq!(view.attention, Some(AttentionCode::NodeRemoved));
        assert!(!view.node_removed);
        assert_eq!(view.node_notice, None);
        core.apply(Event::FaultCleared).expect("cleared");
        assert_eq!(core.status().state, State::Stopped);
    }

    #[test]
    fn a_tray_confirmation_is_handed_to_the_window_once() {
        let mut core = sharing(Role::Joined);
        assert!(core.ask_confirmation(Control::StopSharing));
        // A plain read (the tray) does not consume it; the window's `status` does, once.
        assert_eq!(core.status().ask_confirm, Some(Control::StopSharing));
        assert_eq!(core.take_status().ask_confirm, Some(Control::StopSharing));
        assert_eq!(core.take_status().ask_confirm, None);
    }

    #[test]
    fn only_offered_controls_that_need_confirmation_are_asked() {
        let mut core = sharing(Role::Joined);
        assert!(!core.ask_confirmation(Control::Pause), "no confirmation needed");
        assert!(!core.ask_confirmation(Control::TurnOffCloud), "hub-only control");
        assert_eq!(core.take_status().ask_confirm, None);
    }

    #[test]
    fn a_stale_confirmation_is_dropped() {
        // Asked while sharing; the state moved on before the window looked.
        let mut core = Core::new(Machine::settled(Role::Hub, State::Sharing).expect("settled"));
        assert!(core.ask_confirmation(Control::StopSharingThisPc));
        core.apply(Event::Fault(AttentionCode::HubUnreachable)).expect("fault");
        assert_eq!(core.take_status().ask_confirm, None);
        // And a control that starts clears it.
        let mut core = sharing(Role::Joined);
        assert!(core.ask_confirmation(Control::StopSharing));
        let ticket = core.begin("pause").expect("begin");
        core.finish(ticket, Ok(())).expect("finish");
        assert_eq!(core.take_status().ask_confirm, None);
    }

    #[test]
    fn command_errors_serialize_as_fixed_codes() {
        assert_eq!(
            serde_json::to_value(CommandError::InvalidArgument).expect("serialize"),
            serde_json::json!("invalid_argument")
        );
        assert_eq!(
            serde_json::to_value(CommandError::NotAvailable).expect("serialize"),
            serde_json::json!("not_available")
        );
    }

    fn live(battery_paused: bool) -> LiveCapacity {
        LiveCapacity {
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
    fn on_battery_the_app_shows_paused_without_resume_and_says_when_it_ends() {
        for (role, controls) in [
            (Role::Joined, vec![Control::Pause, Control::StopSharing]),
            (
                Role::Hub,
                vec![Control::Pause, Control::StopSharingThisPc, Control::TurnOffCloud],
            ),
        ] {
            let mut core = sharing(role);
            assert!(
                core.set_node_seen(NodeSeen::Read(Some(live(true)))),
                "the window and the tray change"
            );
            let view = core.status();
            assert_eq!(
                (view.state, view.label, view.tray),
                (State::Paused, "On battery", TrayColor::Yellow)
            );
            assert_eq!(view.battery_notice, Some(ON_BATTERY_NOTICE));
            let ids: Vec<_> = view.controls.iter().map(|c| c.id).collect();
            assert!(!ids.contains(&Control::Resume), "Resume would not end a battery pause");
            assert_eq!(ids, controls);
            // The state machine stays where the owner left it: the pause is the agent's.
            assert_eq!(core.machine().state(), State::Sharing);
            assert_eq!(core.shown_label(), "On battery");
            // Plugged in: the agent says so, and the app shows sharing again.
            assert!(core.set_node_seen(NodeSeen::Read(Some(live(false)))));
            let view = core.status();
            assert_eq!(
                (view.state, view.label, view.battery_notice),
                (State::Sharing, "Sharing", None)
            );
        }
    }

    #[test]
    fn with_both_pauses_the_owner_s_pause_shows_with_its_resume() {
        let mut core = Core::new(Machine::settled(Role::Joined, State::Paused).expect("settled"));
        core.set_node_seen(NodeSeen::Read(Some(live(true))));
        let view = core.status();
        assert_eq!(
            (view.state, view.label, view.battery_notice),
            (State::Paused, "Paused", None)
        );
        assert!(view.controls.iter().any(|c| c.id == Control::Resume));
        // An agent from before §8.10 never shows it.
        let mut old = sharing(Role::Joined);
        assert!(!old.set_node_seen(NodeSeen::Read(None)));
        assert_eq!((old.status().state, old.status().live), (State::Sharing, None));
    }

    #[test]
    fn a_look_that_cannot_read_the_status_keeps_what_the_window_shows() {
        let mut core = sharing(Role::Joined);
        core.set_node_seen(NodeSeen::Read(Some(live(true))));
        assert!(!core.set_node_seen(NodeSeen::NotRead));
        assert!(core.on_battery());
        assert!(core.status().live.is_some());
    }

    #[test]
    fn the_host_reporter_runs_only_where_the_node_runs_and_its_status_was_read() {
        let allowed = |core: &Core| core.reporter_allowed();
        for role in [Role::Hub, Role::Joined] {
            for state in State::ALL {
                let mut core = match state {
                    State::Setup => Core::default(),
                    State::Sharing | State::Paused | State::Stopped => {
                        Core::new(Machine::settled(role, state).expect("settled"))
                    }
                    State::Updating => {
                        let mut core = sharing(role);
                        core.apply(Event::UpdateStarted).expect("update");
                        core
                    }
                    State::Attention => {
                        let mut core = sharing(role);
                        core.apply(Event::Fault(AttentionCode::HubUnreachable)).expect("fault");
                        core
                    }
                };
                core.set_node_seen(NodeSeen::Read(Some(live(false))));
                let runs = matches!(state, State::Sharing | State::Paused | State::Attention);
                assert_eq!(allowed(&core), runs, "{role:?} {state:?}");
                // Never without a status read by the last look, nor for an agent from before §8.10.
                core.set_node_seen(NodeSeen::NotRead);
                assert!(!allowed(&core), "{role:?} {state:?}: not read");
                core.set_node_seen(NodeSeen::Read(None));
                assert!(!allowed(&core), "{role:?} {state:?}: an old agent");
            }
        }
    }

    #[test]
    fn the_host_reporter_waits_while_an_action_holds_the_slot_and_after_a_final_error() {
        let mut core = sharing(Role::Joined);
        core.set_node_seen(NodeSeen::Read(Some(live(false))));
        assert!(core.reporter_allowed());
        let ticket = core.begin("pause").expect("offered");
        assert!(!core.reporter_allowed(), "a control runs");
        core.finish(ticket, Ok(())).expect("paused");
        assert!(core.reporter_allowed(), "paused: the node runs");
        let reserved = core.reserve(|_| true).expect("free");
        assert!(!core.reporter_allowed(), "a share change, a join or a restart runs");
        let _ = core.release(reserved, None);
        assert!(core.reporter_allowed());
        for code in [AttentionCode::HubGone, AttentionCode::NodeRemoved] {
            let mut core = sharing(Role::Joined);
            core.set_node_seen(NodeSeen::Read(Some(live(false))));
            core.apply(Event::Fault(code)).expect("fault");
            assert!(!core.reporter_allowed(), "{code:?}");
        }
    }

    #[test]
    fn stopping_forgets_the_status_so_a_start_waits_for_a_new_look() {
        let mut core = sharing(Role::Joined);
        core.set_node_seen(NodeSeen::Read(Some(live(false))));
        let ticket = core.begin("stop_sharing").expect("offered");
        core.finish(ticket, Ok(())).expect("stopped");
        assert!(!core.reporter_allowed());
        let ticket = core.begin("start").expect("offered");
        core.finish(ticket, Ok(())).expect("started");
        assert_eq!(core.machine().state(), State::Sharing);
        assert!(
            !core.reporter_allowed(),
            "the node has not been looked at since it started"
        );
        core.set_node_seen(NodeSeen::Read(Some(live(false))));
        assert!(core.reporter_allowed());
    }

    /// Every way out of the states where the node runs, from `sharing` with a reading of the agent.
    fn leave_the_running_states(role: Role) -> Vec<(&'static str, Core)> {
        let read = |mut core: Core| {
            core.set_node_seen(NodeSeen::Read(Some(live(true))));
            core
        };
        let mut stopped = read(sharing(role));
        // The hub PC's "Stop sharing this PC" pauses its node: "Turn off my cloud" is its stop.
        let stop = if role == Role::Hub {
            "turn_off_cloud"
        } else {
            "stop_sharing"
        };
        let ticket = stopped.begin(stop).expect("offered");
        stopped.finish(ticket, Ok(())).expect("stopped");
        let mut updating = read(sharing(role));
        updating.apply(Event::UpdateStarted).expect("update");
        let mut hub_gone = read(sharing(role));
        hub_gone.apply(Event::Fault(AttentionCode::HubGone)).expect("fault");
        let mut left = vec![("stopped", stopped), ("updating", updating), ("hub_gone", hub_gone)];
        // On the hub PC a removed node is a mark, not a final error: the cloud keeps running, and sharing too.
        if role == Role::Joined {
            let mut node_removed = read(sharing(role));
            node_removed
                .apply(Event::Fault(AttentionCode::NodeRemoved))
                .expect("fault");
            left.push(("node_removed", node_removed));
        }
        left
    }

    #[test]
    fn the_live_reading_ends_with_the_states_where_the_node_runs() {
        for (what, core) in [Role::Hub, Role::Joined].into_iter().flat_map(leave_the_running_states) {
            let view = core.status();
            // No offer line, no follow note, no "Share on battery" in Settings: the window shows them from `live`.
            assert_eq!(view.live, None, "{what}");
            assert_eq!(core.live(), None, "{what}");
            assert!(!core.on_battery() && view.battery_notice.is_none(), "{what}");
            assert!(!core.status_read() && !core.reporter_allowed(), "{what}");
        }
    }

    #[test]
    fn stop_then_start_does_not_show_on_battery_from_the_old_reading() {
        let mut core = sharing(Role::Joined);
        core.set_node_seen(NodeSeen::Read(Some(live(true))));
        assert!(core.on_battery());
        let ticket = core.begin("stop_sharing").expect("offered");
        core.finish(ticket, Ok(())).expect("stopped");
        let ticket = core.begin("start").expect("offered");
        let view = core.finish(ticket, Ok(())).expect("started");
        assert_eq!(
            (view.state, view.label, view.battery_notice),
            (State::Sharing, "Sharing", None)
        );
        assert_eq!(view.live, None, "the first look after the start says it again");
        assert!(core.set_node_seen(NodeSeen::Read(Some(live(true)))));
        assert!(core.on_battery());
    }

    #[test]
    fn a_reading_that_lands_after_the_node_stopped_is_dropped() {
        for (what, mut core) in [Role::Hub, Role::Joined].into_iter().flat_map(leave_the_running_states) {
            // A status read just before the stop, and recorded just after it.
            assert!(!core.set_node_seen(NodeSeen::Read(Some(live(true)))), "{what}");
            assert!(!core.status_read(), "{what}");
            assert_eq!(core.status().live, None, "{what}");
        }
    }

    #[test]
    fn a_share_change_reads_the_status_again_with_the_slot_held() {
        let core = Mutex::new(sharing(Role::Joined));
        let reads = std::cell::Cell::new(0);
        let changed = change_then_read(
            &core,
            |_| true,
            || {
                assert!(core.lock().expect("lock").busy(), "the change runs with the slot held");
                Ok("changed")
            },
            || {
                reads.set(reads.get() + 1);
                let mut core = core.lock().expect("lock");
                assert!(
                    core.busy(),
                    "the read too: no stop can come between the change and the read"
                );
                assert_eq!(core.begin("stop_sharing").err(), Some(CommandError::Busy));
                Some(Some(live(false)))
            },
        );
        assert_eq!(changed, Ok(Ok("changed")));
        assert_eq!(reads.get(), 1);
        let mut core = core.into_inner().expect("lock");
        assert!(!core.busy() && core.status_read() && core.live().is_some());
        // A stop that lands after the share change: the status is not read again, and nothing says it was.
        let ticket = core.begin("stop_sharing").expect("offered");
        core.finish(ticket, Ok(())).expect("stopped");
        assert_eq!(reads.get(), 1);
        assert!(!core.status_read() && core.status().live.is_none());
    }

    #[test]
    fn a_failed_share_change_reads_nothing_and_an_unreadable_status_keeps_the_last_look() {
        let core = Mutex::new(sharing(Role::Joined));
        let failed = change_then_read(
            &core,
            |_| true,
            || Err::<(), _>(CommandError::Failed),
            || unreachable!(),
        );
        assert_eq!(failed, Ok(Err(CommandError::Failed)));
        core.lock()
            .expect("lock")
            .set_node_seen(NodeSeen::Read(Some(live(false))));
        let unread = change_then_read(&core, |_| true, || Ok(()), || None);
        assert_eq!(unread, Ok(Ok(())));
        let core = core.into_inner().expect("lock");
        assert!(!core.busy() && core.status_read() && core.live().is_some());
    }

    #[test]
    fn a_share_change_the_state_does_not_permit_runs_and_reads_nothing() {
        let mut stopped = sharing(Role::Joined);
        let ticket = stopped.begin("stop_sharing").expect("offered");
        stopped.finish(ticket, Ok(())).expect("stopped");
        let core = Mutex::new(stopped);
        let refused = change_then_read(
            &core,
            |m| matches!(m.state(), State::Sharing | State::Paused),
            || -> Result<(), CommandError> { unreachable!() },
            || unreachable!(),
        );
        assert_eq!(refused, Err(CommandError::NotAllowed));
    }
}
