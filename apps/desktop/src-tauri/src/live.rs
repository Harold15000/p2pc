// SPDX-License-Identifier: Apache-2.0

//! Live capacity as the app sees it (H2 spec §8.10, §8.2 step 3, §8.4 "Battery and free memory").
//!
//! - The two share switches: "Only use memory this PC is not using" ([`MemoryMode`], `share set --memory
//!   available|fixed`) and "Share on battery" ([`OnBattery`], `share set --on-battery pause|run`).
//! - What `p2pc-agent status --json` says about them ([`LiveCapacity`], its `live_capacity` object). An agent from
//!   before §8.10 prints no such object: the app then hides the switches, sends neither flag and starts no host
//!   reporter, so an old image keeps working as before (§14.3).
//! - What the window shows of it ([`LiveView`]): the switches' values in force and one line with what the node offers
//!   now and why.
//!
//! Everything here is read key by key, like the rest of the status ([`crate::node::agent`]): a word this app does not
//! know is "not said", never a guess.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::core::CommandError;

/// `share.memory_mode` (§8.10 "Two memory modes").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MemoryMode {
    /// The offer follows the memory that is free, within the owner's cap ("Only use memory this PC is not using").
    Available,
    /// The offer is the owner's figure (H1).
    Fixed,
}

impl MemoryMode {
    /// The word of `share set --memory` and of the status.
    pub fn as_str(self) -> &'static str {
        match self {
            MemoryMode::Available => "available",
            MemoryMode::Fixed => "fixed",
        }
    }

    fn from_word(word: &str) -> Option<Self> {
        [MemoryMode::Available, MemoryMode::Fixed]
            .into_iter()
            .find(|m| m.as_str() == word)
    }
}

/// `share.on_battery` (§8.10 "Battery").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OnBattery {
    /// No new jobs while the PC runs on battery (the agent's default; "Share on battery" off).
    Pause,
    /// New jobs on battery too ("Share on battery" on).
    Run,
}

impl OnBattery {
    /// The word of `share set --on-battery` and of the status.
    pub fn as_str(self) -> &'static str {
        match self {
            OnBattery::Pause => "pause",
            OnBattery::Run => "run",
        }
    }

    fn from_word(word: &str) -> Option<Self> {
        [OnBattery::Pause, OnBattery::Run]
            .into_iter()
            .find(|m| m.as_str() == word)
    }
}

/// What sets the memory offered now (`memory_limited_by`, §8.10 "Protocol").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LimitedBy {
    /// The owner's cap.
    Share,
    /// The VM's free memory.
    FreeMemory,
    /// Windows' free memory, from the host report.
    WindowsFreeMemory,
    /// Memory pressure (PSI).
    MemoryPressure,
}

impl LimitedBy {
    fn from_word(word: &str) -> Option<Self> {
        match word {
            "share" => Some(LimitedBy::Share),
            "free_memory" => Some(LimitedBy::FreeMemory),
            "windows_free_memory" => Some(LimitedBy::WindowsFreeMemory),
            "memory_pressure" => Some(LimitedBy::MemoryPressure),
            _ => None,
        }
    }

    /// Why the node offers what it offers, in the owner's words.
    pub fn reason(self) -> &'static str {
        match self {
            LimitedBy::Share => "your limit",
            LimitedBy::FreeMemory | LimitedBy::WindowsFreeMemory => "the rest is in use on this PC",
            LimitedBy::MemoryPressure => "this PC is short of memory right now",
        }
    }
}

/// The doctor note of a WSL2 node whose host report is missing or too old (§8.10 "WSL2").
pub const NOTE_HOST_REPORT_STALE: &str = "host_report_stale";

/// The status' `live_capacity` object, as far as the app reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveCapacity {
    /// The memory mode in force.
    pub memory_mode: MemoryMode,
    /// The battery rule in force.
    pub on_battery: OnBattery,
    /// The owner's cap, in MiB.
    pub memory_cap_mb: Option<u64>,
    /// The memory offered now, in MiB.
    pub offered_memory_mb: Option<u64>,
    /// What sets it (`available` mode), when it is a reason this app knows.
    pub memory_limited_by: Option<LimitedBy>,
    /// The node is paused for new jobs because it runs on battery. `false` when the agent does not say.
    pub battery_paused: bool,
    /// The status carries the note `host_report_stale`.
    pub host_report_stale: bool,
}

impl LiveCapacity {
    /// The `live_capacity` value of a status. `None` when it is not an object whose memory mode and battery rule are
    /// words this app knows: an agent from before §8.10 (no key, or `null`), or one whose words are newer than this
    /// app. The switches stay hidden then, and nothing of §8.10 is sent to it.
    pub fn parse(value: Option<&Value>) -> Option<Self> {
        let object = value?.as_object()?;
        let text = |key: &str| object.get(key).and_then(Value::as_str);
        let figure = |key: &str| object.get(key).and_then(Value::as_u64);
        Some(Self {
            memory_mode: text("memory_mode").and_then(MemoryMode::from_word)?,
            on_battery: text("on_battery").and_then(OnBattery::from_word)?,
            memory_cap_mb: figure("memory_cap_mb"),
            offered_memory_mb: figure("offered_memory_mb"),
            memory_limited_by: text("memory_limited_by").and_then(LimitedBy::from_word),
            battery_paused: object.get("battery_paused").and_then(Value::as_bool).unwrap_or(false),
            host_report_stale: object
                .get("notes")
                .and_then(Value::as_array)
                .is_some_and(|notes| notes.iter().any(|n| n.as_str() == Some(NOTE_HOST_REPORT_STALE))),
        })
    }

    /// The line under the share: what the node offers now and why. Only in `available` mode, and only with the
    /// offer, the cap and a reason this app knows.
    pub fn offer_line(&self) -> Option<String> {
        if self.memory_mode != MemoryMode::Available {
            return None;
        }
        let (offered, cap, why) = (self.offered_memory_mb?, self.memory_cap_mb?, self.memory_limited_by?);
        Some(format!(
            "Offering {} of memory now (of at most {}): {}.",
            gib(offered),
            gib(cap),
            why.reason()
        ))
    }

    /// What the window shows.
    pub fn view(&self) -> LiveView {
        let available = self.memory_mode == MemoryMode::Available;
        LiveView {
            memory_mode: self.memory_mode,
            on_battery: self.on_battery,
            offer: self.offer_line(),
            follow_note: (available && self.host_report_stale).then_some(FOLLOW_NOTE),
        }
    }
}

/// The words of the app's `paused` state when only the battery pause holds (§8.4, §8.10 "Where it shows").
pub const ON_BATTERY_LABEL: &str = "On battery";

/// What the window says instead of offering "Resume", which would not end a battery pause.
pub const ON_BATTERY_NOTICE: &str = "Sharing starts again about a minute after you plug in. To share on battery, turn \
     on Share on battery in Settings.";

/// What the window says when the agent has no fresh host report (the doctor note `host_report_stale`).
pub const FOLLOW_NOTE: &str = "Keep the P2PC app running so P2PC follows this PC's free memory.";

/// Live capacity as the window shows it (`StatusView.live`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LiveView {
    /// "Only use memory this PC is not using": on for `available`.
    pub memory_mode: MemoryMode,
    /// "Share on battery": on for `run`.
    pub on_battery: OnBattery,
    /// What the node offers now and why ([`LiveCapacity::offer_line`]).
    pub offer: Option<String>,
    /// [`FOLLOW_NOTE`], in `available` mode when the host report is stale.
    pub follow_note: Option<&'static str>,
}

/// MiB as GiB for the owner: up to two decimals, without trailing zeros ("6.5 GiB", "12 GiB", "6.25 GiB"). Rounded
/// down, so the window never shows more than is offered.
pub fn gib(mb: u64) -> String {
    let hundredths = u128::from(mb) * 100 / 1024;
    let (whole, part) = (hundredths / 100, hundredths % 100);
    match part {
        0 => format!("{whole} GiB"),
        p if p % 10 == 0 => format!("{whole}.{} GiB", p / 10),
        p => format!("{whole}.{p:02} GiB"),
    }
}

/// What the one-time switch to "Only use memory this PC is not using" should do now (§8.10 "Desktop app": PCs set up
/// before this version).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpgradeStep {
    /// Nothing now: done before, or not possible yet (first run not finished, the status not read, an old agent, or
    /// an attempt of this start already failed).
    Nothing,
    /// Nothing to run: the mode was already chosen with this app, or the agent already follows the free memory. Only
    /// the settings flag is written, so that it never runs.
    Record,
    /// `p2pc-agent share set --memory available`, once, keeping `memory_mb` as the cap.
    Run,
}

/// What the switch reads, at one moment.
#[derive(Debug, Clone, Copy)]
pub struct UpgradeFacts<'a> {
    /// The settings flag: the switch is done (or was never needed). It never runs again, so a later "off" sticks.
    pub done: bool,
    /// First run has finished on this PC.
    pub finished: bool,
    /// The mode this app sent with the share it recorded: `Some` when the share was chosen with the switches.
    pub recorded: Option<MemoryMode>,
    /// The agent's live capacity from its status. `None`: an agent from before §8.10, or not read yet.
    pub live: Option<&'a LiveCapacity>,
    /// The app's last look read the agent's status (the distro runs, and `live` is what it says now), not one kept
    /// from an earlier look ([`crate::core::Core::status_read`]).
    pub fresh: bool,
}

/// What came of an attempt ([`MemoryUpgrade::settle`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpgradeOutcome {
    /// The agent took it: the settings flag is written.
    Done,
    /// It did not run now (another action held the slot, or the state does not permit it): the next look tries
    /// again.
    TryLater,
    /// The command ran and failed: the next start of the app tries again.
    Failed,
}

/// The one-time switch: at most one attempt per start of the app, until one succeeds.
#[derive(Debug, Default)]
pub struct MemoryUpgrade {
    tried: bool,
}

impl MemoryUpgrade {
    /// What to do now.
    pub fn step(&self, facts: UpgradeFacts<'_>) -> UpgradeStep {
        // Only from a status read now: a `live` kept from an earlier look may be from before a stop or an upgrade.
        if facts.done || !facts.finished || !facts.fresh {
            return UpgradeStep::Nothing;
        }
        // An old agent has no `--memory`: skipped, and tried again once it has one (after an image upgrade).
        let Some(live) = facts.live else {
            return UpgradeStep::Nothing;
        };
        if facts.recorded.is_some() || live.memory_mode == MemoryMode::Available {
            return UpgradeStep::Record;
        }
        if self.tried {
            return UpgradeStep::Nothing;
        }
        UpgradeStep::Run
    }

    /// What came of an attempt: `ran` is `run_reserved`'s answer (its own error: the slot or the state refused)
    /// around `Setup::switch_to_available_memory`'s. Only a command that ran and failed waits for the next start;
    /// `Busy` (the slot, or first run's own lock) and `NotAllowed` (the state, or a status that is no longer fresh)
    /// are tried again at the next look.
    pub fn settle(&mut self, ran: Result<Result<(), CommandError>, CommandError>) -> UpgradeOutcome {
        match ran {
            Ok(Ok(())) => UpgradeOutcome::Done,
            Err(_) | Ok(Err(CommandError::Busy | CommandError::NotAllowed)) => UpgradeOutcome::TryLater,
            Ok(Err(_)) => {
                self.tried = true;
                UpgradeOutcome::Failed
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// The object as the FL-02 agent prints it on a WSL2 node in `available` mode.
    fn printed() -> Value {
        json!({
            "memory_mode": "available",
            "on_battery": "pause",
            "memory_cap_mb": 12288,
            "offered_memory_mb": 6656,
            "memory_limited_by": "windows_free_memory",
            "reserve_mb": 2048,
            "mem_available_mb": 9000,
            "psi_some_avg10": 0.0,
            "pressure": "normal",
            "power": "external",
            "battery_paused": false,
            "host_report": {"state": "fresh", "age_s": 3},
            "notes": [],
        })
    }

    fn with(key: &str, value: Value) -> Option<LiveCapacity> {
        let mut object = printed();
        object[key] = value;
        LiveCapacity::parse(Some(&object))
    }

    #[test]
    fn the_agent_s_live_capacity_is_read_key_by_key() {
        assert_eq!(
            LiveCapacity::parse(Some(&printed())),
            Some(LiveCapacity {
                memory_mode: MemoryMode::Available,
                on_battery: OnBattery::Pause,
                memory_cap_mb: Some(12288),
                offered_memory_mb: Some(6656),
                memory_limited_by: Some(LimitedBy::WindowsFreeMemory),
                battery_paused: false,
                host_report_stale: false,
            })
        );
        let fixed = with("memory_mode", json!("fixed")).expect("read");
        assert_eq!(fixed.memory_mode, MemoryMode::Fixed);
        assert_eq!(
            with("on_battery", json!("run")).expect("read").on_battery,
            OnBattery::Run
        );
        assert!(with("battery_paused", json!(true)).expect("read").battery_paused);
        let stale = with("notes", json!(["psi_unavailable", "host_report_stale"])).expect("read");
        assert!(stale.host_report_stale);
    }

    #[test]
    fn an_agent_from_before_live_capacity_has_none() {
        // No key, `null`, or something that is not the object.
        assert_eq!(LiveCapacity::parse(None), None);
        for value in [json!(null), json!("available"), json!([]), json!({})] {
            assert_eq!(LiveCapacity::parse(Some(&value)), None, "{value}");
        }
        // Words this app does not know: a newer agent's. Nothing is sent to it on a guess.
        assert_eq!(with("memory_mode", json!("auto")), None);
        assert_eq!(with("memory_mode", json!("Available")), None);
        assert_eq!(with("on_battery", json!("sometimes")), None);
        assert_eq!(with("on_battery", json!(null)), None);
    }

    #[test]
    fn what_the_agent_does_not_say_takes_the_careful_default() {
        let mut bare = json!({"memory_mode": "available", "on_battery": "pause"});
        let live = LiveCapacity::parse(Some(&bare)).expect("read");
        assert_eq!(
            (live.memory_cap_mb, live.offered_memory_mb, live.memory_limited_by),
            (None, None, None)
        );
        // Not said: not paused, and no note.
        assert!(!live.battery_paused && !live.host_report_stale);
        bare["memory_limited_by"] = json!("a_newer_reason");
        bare["battery_paused"] = json!("yes");
        bare["memory_cap_mb"] = json!(-1);
        bare["notes"] = json!("host_report_stale");
        let live = LiveCapacity::parse(Some(&bare)).expect("read");
        assert_eq!((live.memory_limited_by, live.memory_cap_mb), (None, None));
        assert!(!live.battery_paused && !live.host_report_stale);
    }

    #[test]
    fn the_offer_line_says_what_is_offered_now_and_why() {
        let live = LiveCapacity::parse(Some(&printed())).expect("read");
        assert_eq!(
            live.offer_line().as_deref(),
            Some("Offering 6.5 GiB of memory now (of at most 12 GiB): the rest is in use on this PC.")
        );
        for (word, why) in [
            ("share", "your limit"),
            ("free_memory", "the rest is in use on this PC"),
            ("windows_free_memory", "the rest is in use on this PC"),
            ("memory_pressure", "this PC is short of memory right now"),
        ] {
            let line = with("memory_limited_by", json!(word))
                .expect("read")
                .offer_line()
                .expect("a line");
            assert!(line.ends_with(&format!("): {why}.")), "{word}: {line}");
        }
    }

    #[test]
    fn the_offer_line_is_hidden_in_fixed_mode_and_without_the_figures() {
        assert_eq!(with("memory_mode", json!("fixed")).expect("read").offer_line(), None);
        for key in ["offered_memory_mb", "memory_cap_mb", "memory_limited_by"] {
            assert_eq!(with(key, json!(null)).expect("read").offer_line(), None, "{key}");
        }
        assert_eq!(
            with("memory_limited_by", json!("a_newer_reason"))
                .expect("read")
                .offer_line(),
            None
        );
    }

    #[test]
    fn the_window_is_asked_to_keep_the_app_running_only_when_the_report_is_stale() {
        let fresh = LiveCapacity::parse(Some(&printed())).expect("read").view();
        assert_eq!(fresh.follow_note, None);
        let stale = with("notes", json!(["host_report_stale"])).expect("read");
        assert_eq!(stale.view().follow_note, Some(FOLLOW_NOTE));
        // Fixed mode does not follow free memory: the sentence would not be true.
        let mut fixed = stale.clone();
        fixed.memory_mode = MemoryMode::Fixed;
        assert_eq!(fixed.view().follow_note, None);
        let json = serde_json::to_value(stale.view()).expect("serialize");
        assert_eq!(json["memory_mode"], json!("available"));
        assert_eq!(json["on_battery"], json!("pause"));
    }

    #[test]
    fn mib_are_shown_as_gib_rounded_down() {
        for (mb, shown) in [
            (12288, "12 GiB"),
            (6656, "6.5 GiB"),
            (6400, "6.25 GiB"),
            (6912, "6.75 GiB"),
            (256, "0.25 GiB"),
            (0, "0 GiB"),
            (1023, "0.99 GiB"),
            (1126, "1.09 GiB"),
            (u64::MAX, "18014398509481983.99 GiB"),
        ] {
            assert_eq!(gib(mb), shown, "{mb}");
        }
    }

    #[test]
    fn the_switch_words_are_the_agent_s() {
        assert_eq!(
            serde_json::to_value(MemoryMode::Available).expect("ser"),
            json!("available")
        );
        assert_eq!(serde_json::to_value(OnBattery::Run).expect("ser"), json!("run"));
        assert_eq!(
            serde_json::from_value::<MemoryMode>(json!("fixed")).expect("de"),
            MemoryMode::Fixed
        );
        assert!(serde_json::from_value::<MemoryMode>(json!("4096")).is_err());
        assert!(serde_json::from_value::<OnBattery>(json!("Pause")).is_err());
    }

    // --- The one-time switch ---

    fn agent(mode: MemoryMode) -> LiveCapacity {
        LiveCapacity {
            memory_mode: mode,
            ..LiveCapacity::parse(Some(&printed())).expect("parse")
        }
    }

    fn facts(live: Option<&LiveCapacity>) -> UpgradeFacts<'_> {
        UpgradeFacts {
            done: false,
            finished: true,
            recorded: None,
            live,
            fresh: true,
        }
    }

    #[test]
    fn a_pc_set_up_before_live_capacity_switches_to_available_memory_once() {
        let fixed = agent(MemoryMode::Fixed);
        let upgrade = MemoryUpgrade::default();
        assert_eq!(upgrade.step(facts(Some(&fixed))), UpgradeStep::Run);
        // Done: the flag is written, and it never runs again, even with the agent in `fixed` (a later "off").
        assert_eq!(
            upgrade.step(UpgradeFacts {
                done: true,
                ..facts(Some(&fixed))
            }),
            UpgradeStep::Nothing
        );
    }

    #[test]
    fn the_switch_is_skipped_on_an_old_agent_and_before_first_run_has_finished() {
        let fixed = agent(MemoryMode::Fixed);
        let upgrade = MemoryUpgrade::default();
        assert_eq!(upgrade.step(facts(None)), UpgradeStep::Nothing);
        assert_eq!(
            upgrade.step(UpgradeFacts {
                finished: false,
                ..facts(Some(&fixed))
            }),
            UpgradeStep::Nothing
        );
    }

    #[test]
    fn a_failed_switch_waits_for_the_next_start() {
        let fixed = agent(MemoryMode::Fixed);
        let mut upgrade = MemoryUpgrade::default();
        assert_eq!(upgrade.step(facts(Some(&fixed))), UpgradeStep::Run);
        assert_eq!(upgrade.settle(Ok(Err(CommandError::Failed))), UpgradeOutcome::Failed);
        assert_eq!(upgrade.step(facts(Some(&fixed))), UpgradeStep::Nothing);
        // The next start of the app.
        let next_start = MemoryUpgrade::default();
        assert_eq!(next_start.step(facts(Some(&fixed))), UpgradeStep::Run);
    }

    #[test]
    fn a_mode_already_chosen_or_in_force_is_only_recorded() {
        let fixed = agent(MemoryMode::Fixed);
        let available = agent(MemoryMode::Available);
        let upgrade = MemoryUpgrade::default();
        // Chosen at first run with this app: "off" stays off.
        assert_eq!(
            upgrade.step(UpgradeFacts {
                recorded: Some(MemoryMode::Fixed),
                ..facts(Some(&fixed))
            }),
            UpgradeStep::Record
        );
        assert_eq!(upgrade.step(facts(Some(&available))), UpgradeStep::Record);
    }

    #[test]
    fn the_switch_runs_only_from_a_status_read_now() {
        let fixed = agent(MemoryMode::Fixed);
        let available = agent(MemoryMode::Available);
        let upgrade = MemoryUpgrade::default();
        // A `live` kept from an earlier look (the distro stopped since, or the look could not read the status):
        // nothing runs and nothing is recorded from it.
        for live in [&fixed, &available] {
            let stale = UpgradeFacts {
                fresh: false,
                ..facts(Some(live))
            };
            assert_eq!(upgrade.step(stale), UpgradeStep::Nothing);
        }
        assert_eq!(upgrade.step(facts(Some(&fixed))), UpgradeStep::Run);
    }

    #[test]
    fn a_busy_slot_or_a_state_that_does_not_permit_it_is_tried_again_at_the_next_look() {
        let fixed = agent(MemoryMode::Fixed);
        let mut upgrade = MemoryUpgrade::default();
        for not_now in [
            Err(CommandError::Busy),
            Err(CommandError::NotAllowed),
            Ok(Err(CommandError::Busy)),
            Ok(Err(CommandError::NotAllowed)),
        ] {
            assert_eq!(upgrade.settle(not_now), UpgradeOutcome::TryLater, "{not_now:?}");
            assert_eq!(upgrade.step(facts(Some(&fixed))), UpgradeStep::Run, "{not_now:?}");
        }
        assert_eq!(upgrade.settle(Ok(Ok(()))), UpgradeOutcome::Done);
    }
}
