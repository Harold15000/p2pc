// SPDX-License-Identifier: Apache-2.0

//! The controls of §8.4, carried out on this PC's node over `p2pc-wsl`.
//!
//! | Control | What runs |
//! |---|---|
//! | Pause, Resume | `p2pc-agent share set --paused true|false` in the distro |
//! | Stop sharing, Turn off my cloud | H1 `-Stop`: the task disabled and ended, the distro terminated |
//! | Stop sharing this PC | the pause, then the hub cancels this node's running jobs; the hub stays up |
//! | Start | H1 `-Start`: a terminal stop cleared, then the task enabled and started |
//!
//! Every program is an argument vector run through `p2pc_wsl::runner`. A failure is one of the two fixed codes of
//! [`ControlError`]: what a command printed never reaches the window.

use std::sync::Arc;
use std::time::Duration;

use p2pc_wsl::Layout;
use p2pc_wsl::runner::{CommandRunner, Host, Invocation, Pause, WSL_EXE, in_distro};
use p2pc_wsl::task::{self, NODE_RUN_STATUS_PATH, TaskState};

use super::agent;
use crate::core::{ControlError, NodeControl};
use crate::setup::hub::HubError;
use crate::setup::wsl_host::{AGENT_BIN, AGENT_CONFIG};
use crate::state::{Control, Role};
use crate::update::distro::is_running;

/// The time limit of `p2pc-agent share set`, and of the other short commands in the distro.
pub const SHARE_SET_TIMEOUT: Duration = Duration::from_secs(60);
/// The time limit of `wsl --list --running --quiet`.
pub const LIST_TIMEOUT: Duration = Duration::from_secs(30);

/// The hub's part of a control, over the app's device connection.
pub trait HubSide: Send + Sync {
    /// Cancels the jobs that are assigned to this node or run on it. Returns how many.
    fn cancel_jobs_on(&self, node_id: &str) -> Result<usize, HubError>;

    /// Ends the connection to the hub: the hub was stopped.
    fn close(&self);
}

/// The real [`NodeControl`].
pub struct WslNode<R, P> {
    runner: R,
    pause: P,
    layout: Option<Layout>,
    hub: Arc<dyn HubSide>,
}

impl<R, P> std::fmt::Debug for WslNode<R, P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WslNode")
            .field("layout", &self.layout)
            .finish_non_exhaustive()
    }
}

impl<R: CommandRunner, P: Pause> WslNode<R, P> {
    /// The node of this PC. `layout` is `None` where there is no `%LOCALAPPDATA%` (not Windows): nothing is read
    /// from or removed in it then.
    pub fn new(runner: R, pause: P, layout: Option<Layout>, hub: Arc<dyn HubSide>) -> Self {
        Self {
            runner,
            pause,
            layout,
            hub,
        }
    }

    /// The handle `p2pc-wsl` takes.
    pub fn host(&self) -> Host<'_> {
        Host::new(&self.runner, &self.pause)
    }

    /// Where P2PC keeps its files on Windows.
    pub fn layout(&self) -> Option<&Layout> {
        self.layout.as_ref()
    }

    /// Whether the distro runs now (`wsl --list --running --quiet`). `None` when `wsl.exe` did not answer. It never
    /// starts the distro.
    pub fn distro_running(&self) -> Option<bool> {
        let list = Invocation::new(WSL_EXE)
            .args(["--list", "--running", "--quiet"])
            .timeout(LIST_TIMEOUT);
        // `wsl.exe` exits 1 with a sentence when no distro runs: any answer is read as the list it is.
        let out = self.host().run_wsl(&list).ok()?;
        Some(is_running(&out.stdout_text()))
    }

    /// Whether the node's scheduled task is enabled. `None` when its state could not be read.
    pub fn task_enabled(&self) -> Option<bool> {
        match task::state(self.host()) {
            Ok(TaskState::Disabled | TaskState::NotRegistered) => Some(false),
            Ok(TaskState::Ready | TaskState::Running | TaskState::Queued) => Some(true),
            Ok(TaskState::Other(_)) | Err(_) => None,
        }
    }

    /// H1 `-Stop`: the task disabled and ended, the distro terminated. It succeeded when the task can no longer
    /// start the node and the distro does not run; what cannot be read counts as stopped only if no step failed.
    pub fn stop(&self) -> Result<(), ControlError> {
        let clean = task::suspend(self.host()).is_empty();
        let task_off = self.task_enabled().map_or(clean, |enabled| !enabled);
        let distro_off = self.distro_running().map_or(clean, |running| !running);
        if task_off && distro_off {
            // The hub stopped with the distro.
            self.hub.close();
            Ok(())
        } else {
            Err(ControlError::Failed)
        }
    }

    /// H1 `-Start`: a terminal stop cleared, then the task enabled and started.
    fn start(&self) -> Result<(), ControlError> {
        self.clear_stop();
        task::resume(self.host()).map_err(|_| ControlError::Failed)
    }

    /// `Clear-NodeStop`, as `install.ps1 -Start` runs it when the wrapper recorded a terminal stop: the record is
    /// removed, and so is the supervisor's own in the distro, or the next run would stop at once. Best effort, as
    /// there: a record that stays is found again by the wrapper.
    fn clear_stop(&self) {
        let Some(record) = self.layout.as_ref().map(Layout::stop_record) else {
            return;
        };
        if !record.exists() {
            return;
        }
        let _ = std::fs::remove_file(&record);
        let clear = in_distro(&["/bin/rm", "-f", NODE_RUN_STATUS_PATH]).timeout(SHARE_SET_TIMEOUT);
        let _ = self.host().run_wsl(&clear);
    }

    /// `p2pc-agent share set --paused …` (§8.4): running jobs and services continue.
    fn set_paused(&self, paused: bool) -> Result<(), ControlError> {
        let value = if paused { "true" } else { "false" };
        let command = in_distro(&[AGENT_BIN, "--config", AGENT_CONFIG, "share", "set", "--paused", value])
            .timeout(SHARE_SET_TIMEOUT);
        match self.host().run_wsl(&command) {
            Ok(out) if out.success() => Ok(()),
            _ => Err(ControlError::Failed),
        }
    }

    /// "Stop sharing this PC" on the hub PC: the pause first, so that no new job is assigned to this node, then
    /// the hub cancels the jobs it has. The hub stays up.
    fn stop_sharing_this_pc(&self) -> Result<(), ControlError> {
        self.set_paused(true)?;
        let node_id = agent::read_status(self.host())
            .and_then(|status| status.node_id)
            .ok_or(ControlError::Failed)?;
        match self.hub.cancel_jobs_on(&node_id) {
            Ok(_) => Ok(()),
            Err(HubError::NotAvailable) => Err(ControlError::NotAvailable),
            Err(_) => Err(ControlError::Failed),
        }
    }
}

impl<R: CommandRunner + Send + Sync, P: Pause + Send + Sync> NodeControl for WslNode<R, P> {
    fn run(&self, control: Control, _role: Role) -> Result<(), ControlError> {
        // The role decided which controls were offered (§8.4); each one means one thing here.
        match control {
            Control::Pause => self.set_paused(true),
            Control::Resume => self.set_paused(false),
            Control::StopSharing | Control::TurnOffCloud => self.stop(),
            Control::StopSharingThisPc => self.stop_sharing_this_pc(),
            Control::Start => self.start(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use p2pc_wsl::runner::Output;
    use serde_json::json;

    use super::*;
    use crate::node::agent::STATUS_COMMAND;
    use crate::testkit::{FakePause, FakeRunner, output, powershell, runs, schtasks, wsl};

    const NODE: &str = "node_01JBQ6Z5E8Y1V8Y6Y3C8V9N2W4";
    const PAUSE: [&str; 7] = [
        "/usr/local/bin/p2pc-agent",
        "--config",
        "/var/lib/p2pc/agent.toml",
        "share",
        "set",
        "--paused",
        "true",
    ];
    const RESUME: [&str; 7] = [
        "/usr/local/bin/p2pc-agent",
        "--config",
        "/var/lib/p2pc/agent.toml",
        "share",
        "set",
        "--paused",
        "false",
    ];
    const RUNNING: [&str; 3] = ["--list", "--running", "--quiet"];
    const TERMINATE: [&str; 2] = ["--terminate", "p2pc-node"];
    const CLEAR: [&str; 3] = ["/bin/rm", "-f", "/var/lib/p2pc/node-run.status"];

    /// The hub's side, recorded.
    #[derive(Debug, Default)]
    struct FakeHub {
        answer: Mutex<Option<HubError>>,
        cancelled: Mutex<Vec<String>>,
        closed: Mutex<u32>,
    }

    impl FakeHub {
        fn failing(error: HubError) -> Self {
            Self {
                answer: Mutex::new(Some(error)),
                ..Self::default()
            }
        }
    }

    impl HubSide for FakeHub {
        fn cancel_jobs_on(&self, node_id: &str) -> Result<usize, HubError> {
            self.cancelled.lock().expect("lock").push(node_id.to_owned());
            match *self.answer.lock().expect("lock") {
                Some(error) => Err(error),
                None => Ok(2),
            }
        }

        fn close(&self) {
            *self.closed.lock().expect("lock") += 1;
        }
    }

    struct World {
        node: WslNode<FakeRunner, FakePause>,
        runner: FakeRunner,
        hub: Arc<FakeHub>,
        dir: tempfile::TempDir,
    }

    impl World {
        fn new() -> Self {
            Self::with(FakeHub::default())
        }

        fn with(hub: FakeHub) -> Self {
            let dir = tempfile::tempdir().expect("a temp dir");
            let layout = Layout::new(dir.path());
            std::fs::create_dir_all(layout.root()).expect("the P2PC dir");
            let (runner, hub) = (FakeRunner::default(), Arc::new(hub));
            let node = WslNode::new(runner.clone(), FakePause::default(), Some(layout), hub.clone());
            Self { node, runner, hub, dir }
        }

        fn layout(&self) -> Layout {
            Layout::new(self.dir.path())
        }

        /// The task and the distro answer as after a clean `-Stop`.
        fn stops_cleanly(&self) {
            self.runner.on(schtasks("/DISABLE"), output(0, ""));
            self.runner.on(schtasks("/End"), output(0, ""));
            self.runner.on(wsl(&TERMINATE), output(0, ""));
            self.runner.on(powershell(), output(0, "state=Disabled\n"));
            self.runner.on(wsl(&RUNNING), output(0, ""));
        }

        fn closed(&self) -> u32 {
            *self.hub.closed.lock().expect("lock")
        }
    }

    fn status(node_id: serde_json::Value) -> Output {
        output(
            0,
            &json!({"enrolled": true, "node_id": node_id, "connection": "connected"}).to_string(),
        )
    }

    #[test]
    fn pause_and_resume_set_the_owner_s_pause_through_the_agent() {
        for role in [Role::Joined, Role::Hub] {
            let w = World::new();
            w.runner.on(runs(&PAUSE), output(0, ""));
            w.runner.on(runs(&RESUME), output(0, ""));
            assert_eq!(w.node.run(Control::Pause, role), Ok(()));
            assert_eq!(w.node.run(Control::Resume, role), Ok(()));
            assert_eq!(w.runner.distro_commands(), [PAUSE.to_vec(), RESUME.to_vec()]);
            assert_eq!(w.runner.calls()[0].time_limit(), Some(SHARE_SET_TIMEOUT));
            // Nothing else ran: the task and the hub are left alone.
            assert_eq!(w.runner.calls().len(), 2);
            assert_eq!(w.closed(), 0);
        }
    }

    #[test]
    fn a_pause_the_agent_refuses_is_a_failed_control() {
        let w = World::new();
        w.runner.on(runs(&PAUSE), output(1, "error: the agent says no\n"));
        assert_eq!(w.node.run(Control::Pause, Role::Joined), Err(ControlError::Failed));
        // `wsl.exe` cannot start.
        let w = World::new();
        w.runner.fails(runs(&RESUME), "no wsl.exe");
        assert_eq!(w.node.run(Control::Resume, Role::Hub), Err(ControlError::Failed));
    }

    #[test]
    fn stop_sharing_and_turn_off_my_cloud_are_h1_s_stop() {
        for (control, role) in [(Control::StopSharing, Role::Joined), (Control::TurnOffCloud, Role::Hub)] {
            let w = World::new();
            w.stops_cleanly();
            assert_eq!(w.node.run(control, role), Ok(()), "{control:?}");
            assert_eq!(
                w.runner.lines(),
                [
                    // Disabled first, so that neither the watchdog nor a sign-in starts the node again meanwhile.
                    "schtasks.exe /Change /DISABLE /TN \\P2PC node",
                    "schtasks.exe /End /TN \\P2PC node",
                    "wsl.exe --terminate p2pc-node",
                    // Then the app checks what it did.
                    "powershell",
                    "wsl.exe --list --running --quiet",
                ]
            );
            // The hub stopped with the distro: the app's connection to it is ended.
            assert_eq!(w.closed(), 1);
            // The agent is not asked to pause: "nothing runs" is the task's doing.
            assert!(w.runner.distro_commands().is_empty());
        }
    }

    #[test]
    fn a_stop_that_leaves_the_task_enabled_fails() {
        let w = World::new();
        w.runner
            .on(schtasks("/DISABLE"), output(1, "ERROR: Access is denied.\n"));
        w.runner.on(schtasks("/End"), output(0, ""));
        w.runner.on(wsl(&TERMINATE), output(0, ""));
        w.runner.on(powershell(), output(0, "state=Ready\n"));
        w.runner.on(wsl(&RUNNING), output(0, ""));
        // The watchdog would start the node again within minutes: the user must not be told it stopped.
        assert_eq!(
            w.node.run(Control::StopSharing, Role::Joined),
            Err(ControlError::Failed)
        );
        assert_eq!(w.closed(), 0);
    }

    #[test]
    fn a_stop_that_leaves_the_distro_running_fails() {
        let w = World::new();
        w.runner.on(schtasks("/DISABLE"), output(0, ""));
        w.runner.on(schtasks("/End"), output(0, ""));
        w.runner.on(wsl(&TERMINATE), output(1, "The operation timed out.\n"));
        w.runner.on(powershell(), output(0, "state=Disabled\n"));
        w.runner.on(wsl(&RUNNING), output(0, "Ubuntu\np2pc-node\n"));
        assert_eq!(w.node.run(Control::TurnOffCloud, Role::Hub), Err(ControlError::Failed));
        assert_eq!(w.closed(), 0);
    }

    #[test]
    fn a_stop_whose_result_cannot_be_read_succeeds_only_without_a_warning() {
        // The task's state cannot be read, and every step answered 0: stopped.
        let w = World::new();
        w.runner.on(schtasks("/DISABLE"), output(0, ""));
        w.runner.on(schtasks("/End"), output(0, ""));
        w.runner.on(wsl(&TERMINATE), output(0, ""));
        w.runner.on(powershell(), output(1, ""));
        w.runner.on(wsl(&RUNNING), output(0, ""));
        assert_eq!(w.node.run(Control::StopSharing, Role::Joined), Ok(()));
        // The same, with a step that failed: not known to be stopped.
        let w = World::new();
        w.runner.on(schtasks("/DISABLE"), output(1, "ERROR\n"));
        w.runner.on(schtasks("/End"), output(0, ""));
        w.runner.on(wsl(&TERMINATE), output(0, ""));
        w.runner.on(powershell(), output(1, ""));
        w.runner.on(wsl(&RUNNING), output(0, ""));
        assert_eq!(
            w.node.run(Control::StopSharing, Role::Joined),
            Err(ControlError::Failed)
        );
        // A task that is not registered cannot start the node either.
        let w = World::new();
        w.runner.on(
            schtasks("/DISABLE"),
            output(1, "ERROR: The system cannot find the file specified.\n"),
        );
        w.runner.on(schtasks("/End"), output(1, "ERROR\n"));
        w.runner.on(wsl(&TERMINATE), output(0, ""));
        w.runner.on(powershell(), output(0, "state=none\n"));
        w.runner.on(wsl(&RUNNING), output(0, ""));
        assert_eq!(w.node.run(Control::StopSharing, Role::Joined), Ok(()));
    }

    #[test]
    fn start_enables_and_starts_the_task() {
        for role in [Role::Joined, Role::Hub] {
            let w = World::new();
            w.runner.on(schtasks("/ENABLE"), output(0, ""));
            w.runner.on(schtasks("/Run"), output(0, ""));
            assert_eq!(w.node.run(Control::Start, role), Ok(()));
            assert_eq!(
                w.runner.lines(),
                [
                    "schtasks.exe /Change /ENABLE /TN \\P2PC node",
                    "schtasks.exe /Run /TN \\P2PC node"
                ]
            );
        }
    }

    #[test]
    fn start_clears_a_terminal_stop_first() {
        // The wrapper's record of a terminal stop (the agent's exit 7), as `install.ps1 -Start` clears it.
        let w = World::new();
        let record = w.layout().stop_record();
        std::fs::write(
            &record,
            "exit_code=7\ntime=2026-11-12T10:00:00Z\nreason=not_enrolled\ndisabled=yes\n",
        )
        .expect("the stop record");
        w.runner.on(runs(&CLEAR), output(0, ""));
        w.runner.on(schtasks("/ENABLE"), output(0, ""));
        w.runner.on(schtasks("/Run"), output(0, ""));
        assert_eq!(w.node.run(Control::Start, Role::Joined), Ok(()));
        assert!(!record.exists(), "the stop record is removed");
        assert_eq!(
            w.runner.lines(),
            [
                "wsl.exe -d p2pc-node -u root --exec /bin/rm -f /var/lib/p2pc/node-run.status",
                "schtasks.exe /Change /ENABLE /TN \\P2PC node",
                "schtasks.exe /Run /TN \\P2PC node"
            ]
        );
    }

    #[test]
    fn a_start_the_task_refuses_is_a_failed_control() {
        let w = World::new();
        w.runner
            .on(schtasks("/ENABLE"), output(1, "ERROR: Access is denied.\n"));
        w.runner.on(schtasks("/Run"), output(0, ""));
        assert_eq!(w.node.run(Control::Start, Role::Hub), Err(ControlError::Failed));
    }

    #[test]
    fn stop_sharing_this_pc_pauses_then_cancels_this_node_s_jobs_and_the_hub_stays_up() {
        let w = World::new();
        w.runner.on(runs(&PAUSE), output(0, ""));
        w.runner.on(runs(&STATUS_COMMAND), status(json!(NODE)));
        assert_eq!(w.node.run(Control::StopSharingThisPc, Role::Hub), Ok(()));
        // The pause comes first: no new job is assigned to this node while its jobs are cancelled.
        assert_eq!(w.runner.distro_commands(), [PAUSE.to_vec(), STATUS_COMMAND.to_vec()]);
        assert_eq!(*w.hub.cancelled.lock().expect("lock"), [NODE]);
        // Neither the task nor the distro is touched, and the connection stays.
        assert_eq!(w.runner.calls().len(), 2);
        assert_eq!(w.closed(), 0);
    }

    #[test]
    fn stop_sharing_this_pc_fails_when_the_jobs_cannot_be_cancelled() {
        // The pause failed: nothing else is tried.
        let w = World::new();
        w.runner.on(runs(&PAUSE), output(1, ""));
        assert_eq!(
            w.node.run(Control::StopSharingThisPc, Role::Hub),
            Err(ControlError::Failed)
        );
        assert!(w.hub.cancelled.lock().expect("lock").is_empty());
        // The node does not say which node it is.
        let w = World::new();
        w.runner.on(runs(&PAUSE), output(0, ""));
        w.runner.on(runs(&STATUS_COMMAND), status(json!(null)));
        assert_eq!(
            w.node.run(Control::StopSharingThisPc, Role::Hub),
            Err(ControlError::Failed)
        );
        assert!(w.hub.cancelled.lock().expect("lock").is_empty());
        // The hub refuses, or cannot be reached.
        for error in [
            HubError::Unreachable,
            HubError::Refused(409),
            HubError::NotPaired,
            HubError::BadAnswer,
        ] {
            let w = World::with(FakeHub::failing(error));
            w.runner.on(runs(&PAUSE), output(0, ""));
            w.runner.on(runs(&STATUS_COMMAND), status(json!(NODE)));
            assert_eq!(
                w.node.run(Control::StopSharingThisPc, Role::Hub),
                Err(ControlError::Failed),
                "{error:?}"
            );
        }
        // A build without a connection to its hub says so.
        let w = World::with(FakeHub::failing(HubError::NotAvailable));
        w.runner.on(runs(&PAUSE), output(0, ""));
        w.runner.on(runs(&STATUS_COMMAND), status(json!(NODE)));
        assert_eq!(
            w.node.run(Control::StopSharingThisPc, Role::Hub),
            Err(ControlError::NotAvailable)
        );
    }

    #[test]
    fn the_distro_and_the_task_are_asked_for_what_they_are() {
        let w = World::new();
        w.runner.on(wsl(&RUNNING), output(0, "Ubuntu\r\np2pc-node\r\n"));
        assert_eq!(w.node.distro_running(), Some(true));
        // `wsl.exe` exits 1 with a message when no distro runs.
        let w = World::new();
        w.runner
            .on(wsl(&RUNNING), output(1, "There are no running distributions.\n"));
        assert_eq!(w.node.distro_running(), Some(false));
        let w = World::new();
        w.runner.fails(wsl(&RUNNING), "no wsl.exe");
        assert_eq!(w.node.distro_running(), None);

        for (state, enabled) in [
            ("Ready", Some(true)),
            ("Running", Some(true)),
            ("Queued", Some(true)),
            ("Disabled", Some(false)),
            ("none", Some(false)),
            ("Unknown", None),
        ] {
            let w = World::new();
            w.runner.on(powershell(), output(0, &format!("state={state}\n")));
            assert_eq!(w.node.task_enabled(), enabled, "{state}");
        }
        let w = World::new();
        w.runner.on(powershell(), output(1, ""));
        assert_eq!(w.node.task_enabled(), None);
        // Reading either never starts the distro.
        assert!(w.runner.distro_commands().is_empty());
    }
}
