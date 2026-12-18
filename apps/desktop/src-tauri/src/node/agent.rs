// SPDX-License-Identifier: Apache-2.0

//! What `p2pc-agent status --json` says about this PC's node, as far as the app reads it (H2 §8.4 "Status", §8.8,
//! §14.2).
//!
//! The agent in the distro is upgraded on its own schedule (§14.2), so it can be older or newer than the app. The
//! status is therefore read key by key from a JSON object: a key the agent does not print takes the careful default,
//! a key the app does not know is ignored, and a connection word the app does not know is "not said".

use std::time::Duration;

use p2pc_wsl::runner::{Host, in_distro};
use semver::Version;
use serde_json::Value;

use crate::live::LiveCapacity;
use crate::setup::wsl_host::{AGENT_BIN, AGENT_CONFIG};

/// `p2pc-agent status --json`, inside the distro.
pub const STATUS_COMMAND: [&str; 5] = [AGENT_BIN, "--config", AGENT_CONFIG, "status", "--json"];

/// The time limit of that command.
pub const STATUS_TIMEOUT: Duration = Duration::from_secs(60);

/// The longest node phrase shown (§5.5: a few words).
pub const MAX_PHRASE_CHARS: usize = 96;

/// The longest id of the hub's API that is kept.
pub const MAX_ID_LEN: usize = 64;

/// The agent's connection to its hub, as its status names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Connection {
    /// Dialling the hub, or waiting for its `Welcome`.
    Connecting,
    /// Welcomed.
    Connected,
    /// The last try failed; waiting before the next one.
    BackingOff,
    /// The hub named another account than this node's owner: refused.
    WrongOwner,
    /// The hub says this machine is not enrolled: it was removed (agent exit 7).
    NotEnrolled,
    /// The hub refuses this agent's version (agent exit 6).
    AgentTooOld,
    /// `p2pc-agent run` stopped.
    Stopped,
    /// Not said (the agent has not run with this enrollment yet), or a word this app does not know.
    NotSaid,
}

impl Connection {
    /// The agent tries to reach its hub and has not.
    pub fn is_trying(self) -> bool {
        matches!(self, Connection::Connecting | Connection::BackingOff)
    }
}

/// What the agent says about the leases that run on this node now (`running_leases`, §14.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunningLeases {
    /// The agent does not print the key: an agent from before it.
    NotSaid,
    /// This many leases run now, whatever their phase. 0 when no agent runs.
    Count(u64),
    /// The agent runs but could not read its leases (`null`), or printed something this app cannot read.
    Unknown,
}

/// The node's status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentStatus {
    /// The node joined a cloud (`[server]` is set in its config). `true` when the agent does not say: only an
    /// agent that says it is in no cloud is shown as removed from one.
    pub enrolled: bool,
    /// This node's id on its hub.
    pub node_id: Option<String>,
    /// The node phrase (§5.5), cleaned for the window.
    pub node_phrase: Option<String>,
    /// `p2pc-agent run` runs. Taken as running when the agent does not say.
    pub agent_running: bool,
    /// The connection to the hub.
    pub connection: Connection,
    /// The node waits for approval on the hub PC (§5.5, `join_pending`).
    pub pending_approval: bool,
    /// The owner's pause (`owner_paused`), when the agent says.
    pub owner_paused: Option<bool>,
    /// The hub's version, from its last `Welcome`.
    pub server_version: Option<Version>,
    /// How many leases run on this node, when the agent says.
    pub running_leases: RunningLeases,
    /// Live capacity (§8.10), from the `live_capacity` object. `None` for an agent from before it: the app then
    /// sends none of its flags and starts no host reporter.
    pub live: Option<LiveCapacity>,
}

impl AgentStatus {
    /// The status in the command's standard output. `None` when that is not the agent's JSON object.
    pub fn parse(stdout: &[u8]) -> Option<Self> {
        let value: Value = serde_json::from_slice(stdout).ok()?;
        // An object only: a list or a bare word is not a status, whatever it holds.
        let object = value.as_object()?;
        let text = |key: &str| object.get(key).and_then(Value::as_str);
        let flag = |key: &str| object.get(key).and_then(Value::as_bool);
        Some(Self {
            enrolled: flag("enrolled").unwrap_or(true),
            node_id: text("node_id").filter(|id| is_id(id)).map(str::to_owned),
            node_phrase: text("node_phrase").and_then(clean_phrase),
            agent_running: flag("agent_running").unwrap_or(true),
            connection: text("connection").map_or(Connection::NotSaid, Connection::from_word),
            pending_approval: flag("pending_approval").unwrap_or(false),
            owner_paused: flag("owner_paused"),
            server_version: text("server_version").and_then(|v| Version::parse(v).ok()),
            running_leases: match object.get("running_leases") {
                None => RunningLeases::NotSaid,
                Some(leases) => leases.as_u64().map_or(RunningLeases::Unknown, RunningLeases::Count),
            },
            live: LiveCapacity::parse(object.get("live_capacity")),
        })
    }

    /// Whether work runs on this node now: the running leases when the agent counts them, and whether the agent
    /// runs at all when it is an agent from before the key. Leases the agent could not count are taken as running,
    /// so that the user is asked rather than interrupted.
    pub fn work_running(&self) -> bool {
        match self.running_leases {
            RunningLeases::Count(leases) => leases > 0,
            RunningLeases::Unknown => true,
            RunningLeases::NotSaid => self.agent_running,
        }
    }
}

impl Connection {
    /// The state the agent's status names with `word`.
    fn from_word(word: &str) -> Self {
        match word {
            "connecting" => Connection::Connecting,
            "connected" => Connection::Connected,
            "backing_off" => Connection::BackingOff,
            "wrong_owner" => Connection::WrongOwner,
            "not_enrolled" => Connection::NotEnrolled,
            "agent_too_old" => Connection::AgentTooOld,
            "stopped" => Connection::Stopped,
            _ => Connection::NotSaid,
        }
    }
}

/// An id as the hub writes one: it goes into a path of the hub's API, so anything else is dropped.
fn is_id(text: &str) -> bool {
    (1..=MAX_ID_LEN).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// The node phrase for the window: control characters become spaces, and the text is cut to [`MAX_PHRASE_CHARS`].
fn clean_phrase(text: &str) -> Option<String> {
    let shown: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .chars()
        .take(MAX_PHRASE_CHARS)
        .collect();
    let shown = shown.trim_end();
    (!shown.is_empty()).then(|| shown.to_owned())
}

/// What the distro's upgrade decision needs (§14.2): the hub's version, and whether work runs here. A status that
/// could not be read is taken as "work runs", so the user is asked rather than interrupted.
pub fn distro_facts(status: Option<&AgentStatus>) -> (Option<Version>, bool) {
    match status {
        Some(status) => (status.server_version.clone(), status.work_running()),
        None => (None, true),
    }
}

/// Runs `p2pc-agent status --json` in the distro. `None` when it could not run or did not print its status. It
/// starts the distro when the distro does not run: callers check that first.
pub fn read_status(host: Host<'_>) -> Option<AgentStatus> {
    let out = host.run_wsl(&in_distro(&STATUS_COMMAND).timeout(STATUS_TIMEOUT)).ok()?;
    if !out.success() {
        return None;
    }
    AgentStatus::parse(out.stdout_text().as_bytes())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::testkit::{FakePause, FakeRunner, output, runs};

    /// The status as an agent from before `running_leases` prints it: every key, always.
    fn full() -> Value {
        json!({
            "agent_version": "0.2.0",
            "iroh_node_id": "4f1c9d5c3b2a19e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b3a2f1e0d9c8b7a6f5e4",
            "node_phrase": "amber otter violet harbor",
            "enrolled": true,
            "node_id": "node_01JBQ6Z5E8Y1V8Y6Y3C8V9N2W4",
            "account_id": "acc_01JBQ6Z5E8Y1V8Y6Y3C8V9N2W4",
            "server_node_id": "0000000000000000000000000000000000000000000000000000000000000001",
            "agent_running": true,
            "connection": "connected",
            "connection_since": "2026-11-12T10:00:00Z",
            "last_welcome_at": "2026-11-12T10:00:00Z",
            "server_version": "0.2.1",
            "pending_approval": false,
            "owner_paused": false,
        })
    }

    fn parse(value: &Value) -> Option<AgentStatus> {
        AgentStatus::parse(value.to_string().as_bytes())
    }

    fn with(key: &str, value: Value) -> AgentStatus {
        let mut status = full();
        status[key] = value;
        parse(&status).expect("a status")
    }

    #[test]
    fn the_agent_s_status_is_read_key_by_key() {
        assert_eq!(
            parse(&full()),
            Some(AgentStatus {
                enrolled: true,
                node_id: Some("node_01JBQ6Z5E8Y1V8Y6Y3C8V9N2W4".to_owned()),
                node_phrase: Some("amber otter violet harbor".to_owned()),
                agent_running: true,
                connection: Connection::Connected,
                pending_approval: false,
                owner_paused: Some(false),
                server_version: Some(Version::new(0, 2, 1)),
                running_leases: RunningLeases::NotSaid,
                live: None,
            })
        );
        assert!(with("pending_approval", json!(true)).pending_approval);
        assert_eq!(with("owner_paused", json!(true)).owner_paused, Some(true));
        assert!(!with("agent_running", json!(false)).agent_running);
        assert!(!with("enrolled", json!(false)).enrolled);
    }

    #[test]
    fn what_the_agent_does_not_say_takes_the_careful_default() {
        // An agent that says nothing this app reads: nothing is known. (Today's agent prints every key.)
        for body in [json!({}), json!({"agent_version": "0.1.0", "from_a_newer_agent": [1]})] {
            assert_eq!(
                parse(&body),
                Some(AgentStatus {
                    // Unknown: taken as enrolled, so "removed from your cloud" is never shown on a guess.
                    enrolled: true,
                    node_id: None,
                    node_phrase: None,
                    // Unknown: taken as running, so nothing is interrupted on a guess.
                    agent_running: true,
                    connection: Connection::NotSaid,
                    pending_approval: false,
                    // Unknown: the app's state does not follow a pause nobody reported.
                    owner_paused: None,
                    server_version: None,
                    running_leases: RunningLeases::NotSaid,
                    live: None,
                }),
                "{body}"
            );
        }
        // `null`, and a value of another type, are "not said" too.
        let mut nulls = full();
        for key in [
            "node_phrase",
            "node_id",
            "connection",
            "server_version",
            "pending_approval",
            "owner_paused",
            "agent_running",
            "enrolled",
        ] {
            nulls[key] = Value::Null;
        }
        let status = parse(&nulls).expect("a status");
        assert_eq!(
            (status.enrolled, status.agent_running, status.owner_paused),
            (true, true, None)
        );
        assert_eq!(
            (status.node_id, status.node_phrase, status.server_version),
            (None, None, None)
        );
        assert_eq!(status.connection, Connection::NotSaid);
        assert_eq!(with("server_version", json!("not a version")).server_version, None);
        assert_eq!(with("owner_paused", json!("yes")).owner_paused, None);
    }

    #[test]
    fn every_connection_word_is_known_and_a_new_one_is_not_said() {
        for (word, connection) in [
            ("connecting", Connection::Connecting),
            ("connected", Connection::Connected),
            ("backing_off", Connection::BackingOff),
            ("wrong_owner", Connection::WrongOwner),
            ("not_enrolled", Connection::NotEnrolled),
            ("agent_too_old", Connection::AgentTooOld),
            ("stopped", Connection::Stopped),
            ("a_newer_agent_s_word", Connection::NotSaid),
            ("Connected", Connection::NotSaid),
        ] {
            assert_eq!(with("connection", json!(word)).connection, connection, "{word}");
        }
        assert!(Connection::Connecting.is_trying() && Connection::BackingOff.is_trying());
        for other in [
            Connection::Connected,
            Connection::WrongOwner,
            Connection::NotEnrolled,
            Connection::AgentTooOld,
            Connection::Stopped,
            Connection::NotSaid,
        ] {
            assert!(!other.is_trying(), "{other:?}");
        }
    }

    #[test]
    fn only_a_json_object_is_a_status() {
        for bad in [
            &b""[..],
            b"not json",
            b"null",
            b"[]",
            b"[true]",
            b"\"connected\"",
            b"{\"enrolled\": true",
        ] {
            assert_eq!(AgentStatus::parse(bad), None, "{:?}", String::from_utf8_lossy(bad));
        }
        assert!(AgentStatus::parse(b" \n{}\n").is_some());
    }

    #[test]
    fn live_capacity_is_read_from_its_object_and_an_older_agent_has_none() {
        use crate::live::{MemoryMode, OnBattery};
        // An agent from before §8.10 prints no `live_capacity` (`full()`), and `status_json` alone prints `null`.
        assert_eq!(parse(&full()).expect("a status").live, None);
        assert_eq!(with("live_capacity", Value::Null).live, None);
        let status = with(
            "live_capacity",
            json!({"memory_mode": "fixed", "on_battery": "run", "battery_paused": true, "notes": []}),
        );
        let live = status.live.expect("live capacity");
        assert_eq!((live.memory_mode, live.on_battery), (MemoryMode::Fixed, OnBattery::Run));
        assert!(live.battery_paused);
    }

    #[test]
    fn running_leases_are_a_count_and_anything_else_the_agent_prints_is_unknown() {
        assert_eq!(with("running_leases", json!(0)).running_leases, RunningLeases::Count(0));
        assert_eq!(with("running_leases", json!(2)).running_leases, RunningLeases::Count(2));
        // `null`: the agent runs but could not read its leases. So is anything this app cannot read as a count.
        for other in [
            json!(null),
            json!(-1),
            json!(1.5),
            json!("2"),
            json!([{"lease_id": "lse_1"}]),
            json!({"count": 2}),
            json!(true),
        ] {
            assert_eq!(
                with("running_leases", other.clone()).running_leases,
                RunningLeases::Unknown,
                "{other}"
            );
        }
        // An agent from before the key does not print it.
        assert_eq!(parse(&full()).expect("a status").running_leases, RunningLeases::NotSaid);
    }

    #[test]
    fn text_for_the_window_is_cleaned_and_an_id_that_is_not_one_is_dropped() {
        assert_eq!(
            with("node_phrase", json!("  amber\totter\nviolet\u{7} harbor ")).node_phrase,
            Some("amber otter violet  harbor".to_owned())
        );
        let long = "word ".repeat(100);
        let shown = with("node_phrase", json!(long)).node_phrase.expect("a phrase");
        assert!(shown.chars().count() <= MAX_PHRASE_CHARS, "{}", shown.len());
        assert_eq!(with("node_phrase", json!(" \n ")).node_phrase, None);
        // The id goes into a path of the hub's API: only an id is kept.
        for bad in ["", "node/../devices", "node 1", "node?x=1", "nöde"] {
            assert_eq!(with("node_id", json!(bad)).node_id, None, "{bad:?}");
        }
        assert_eq!(with("node_id", json!("x".repeat(65))).node_id, None);
    }

    #[test]
    fn work_runs_by_the_leases_when_reported_and_by_the_agent_otherwise() {
        let leases = |n: Option<Value>, running: bool| {
            let mut status = full();
            if let Some(n) = n {
                status["running_leases"] = n;
            }
            status["agent_running"] = json!(running);
            parse(&status).expect("a status").work_running()
        };
        // The agent says how many leases run: an idle node can be upgraded without asking.
        assert!(!leases(Some(json!(0)), true));
        assert!(leases(Some(json!(1)), true));
        // Unknown counts as something running, whatever else the status says: the user is asked.
        assert!(leases(Some(Value::Null), true));
        assert!(leases(Some(Value::Null), false));
        assert!(leases(Some(json!("many")), false));
        // An agent from before the key: today's rule, whether the agent runs.
        assert!(leases(None, true));
        assert!(!leases(None, false));
    }

    #[test]
    fn the_distro_decision_reads_the_hub_s_version_and_whether_work_runs() {
        // Unreadable: no version, and taken as running.
        assert_eq!(distro_facts(None), (None, true));
        let idle = with("running_leases", json!(0));
        assert_eq!(distro_facts(Some(&idle)), (Some(Version::new(0, 2, 1)), false));
        let busy = with("running_leases", json!(3));
        assert_eq!(distro_facts(Some(&busy)), (Some(Version::new(0, 2, 1)), true));
        let old_agent = with("server_version", Value::Null);
        assert_eq!(distro_facts(Some(&old_agent)), (None, true));
    }

    #[test]
    fn the_status_is_one_command_in_the_distro() {
        let runner = FakeRunner::default();
        runner.on(runs(&STATUS_COMMAND), output(0, &full().to_string()));
        let pause = FakePause::default();
        let status = read_status(Host::new(&runner, &pause)).expect("a status");
        assert_eq!(status.connection, Connection::Connected);
        assert_eq!(
            runner.distro_commands(),
            [[
                "/usr/local/bin/p2pc-agent",
                "--config",
                "/var/lib/p2pc/agent.toml",
                "status",
                "--json"
            ]]
        );
        assert_eq!(runner.calls()[0].time_limit(), Some(STATUS_TIMEOUT));
    }

    #[test]
    fn a_status_that_cannot_be_read_is_no_status() {
        let pause = FakePause::default();
        // The agent failed.
        let runner = FakeRunner::default();
        runner.on(runs(&STATUS_COMMAND), output(1, &full().to_string()));
        assert_eq!(read_status(Host::new(&runner, &pause)), None);
        // It printed something else.
        let runner = FakeRunner::default();
        runner.on(runs(&STATUS_COMMAND), output(0, "Enrolled: yes\n"));
        assert_eq!(read_status(Host::new(&runner, &pause)), None);
        // `wsl.exe` could not start.
        let runner = FakeRunner::default();
        runner.fails(runs(&STATUS_COMMAND), "no wsl.exe");
        assert_eq!(read_status(Host::new(&runner, &pause)), None);
    }
}
