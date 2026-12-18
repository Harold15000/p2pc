// SPDX-License-Identifier: Apache-2.0

//! Tests of the first-run flow, with a fake host, hub and device: every step, the resume rules, the §8.8 errors, the
//! disk arithmetic at steps 3 and 4, the hub PC's own pre-approved token and the mirrored-networking warning.

use std::collections::VecDeque;
use std::ops::ControlFlow;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};

use zeroize::Zeroizing;

use p2pc_wsl::checks::{ChecksReport, DiskState, Thresholds, Virtualization, WslState, WslVersion};
use p2pc_wsl::image::Progress;

use super::*;
use crate::keystore::KeyError;
use crate::live::{MemoryMode, OnBattery};
use crate::setup::disk::GIB;
use crate::setup::host::{HubInit, JoinToken, NodeFacts};
use crate::setup::hub::{PairedDevice, TicketUse};
use crate::setup::web_access::WebAccess;

const NODE_ID: &str = "4f1c9d5c3b2a19e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b3a2f1e0d9c8b7a6f5e4";
const TOKEN: &str = "p2pc_join_EXAMPLEONLYNOTAREALTOKEN"; // gitleaks:allow
/// The hub's address once its config names the relays.
const ADDRESS_WITH_RELAYS: &str = "p2pc_srv_WITHRELAYS";
const TICKET_URL: &str = "https://app.example.invalid/pair#p2pc_pair_EXAMPLEONLYNOTAREALTICKET"; // gitleaks:allow

/// A release with a web app, and with the default relay lists.
fn test_release() -> Release {
    Release::from_values(
        None,
        None,
        None,
        None,
        Some("https://app.example.invalid"),
        None,
        None,
        None,
    )
}

fn good_report() -> ChecksReport {
    ChecksReport {
        windows_build: Some(26100),
        wsl: WslState::Installed(WslVersion::new(2, 6, 1)),
        wsl_default_version: None,
        virtualization: Virtualization::HypervisorRunning,
        disk: DiskState::Free(200 * GIB),
        nvidia_drivers: vec!["32.0.15.6094".into()],
        thresholds: Thresholds::default(),
    }
}

/// What the fake host answers. Defaults: the happy path on a PC with 200 GiB free.
struct Script {
    checks: VecDeque<Result<ChecksReport, SetupError>>,
    free: VecDeque<u64>,
    install: WslInstall,
    download: VecDeque<Result<(), SetupError>>,
    install_distro: Result<String, SetupError>,
    facts: NodeFacts,
    networking: NetworkingMode,
    apply_share: Result<(), SetupError>,
    set_memory_mode: Result<(), SetupError>,
    hub_initialised: bool,
    init_hub: Result<HubInit, SetupError>,
    enable_hub: VecDeque<Result<(), SetupError>>,
    join: VecDeque<JoinResult>,
    set_web_access: VecDeque<Result<(), SetupError>>,
    restart: VecDeque<Result<(), SetupError>>,
    /// What `p2pc-server info` prints.
    address: String,
}

impl Default for Script {
    fn default() -> Self {
        Self {
            checks: VecDeque::from([Ok(good_report())]),
            free: VecDeque::from([200 * GIB]),
            install: WslInstall::Installed,
            download: VecDeque::from([Ok(())]),
            install_distro: Ok("image_version=0.2.0".into()),
            facts: NodeFacts {
                cpu_cores: 16,
                memory_mb: 32_000,
                gpu_offerable: true,
                default_cpu: 15,
                default_memory_mb: 24_000,
                live_capacity: false,
            },
            networking: NetworkingMode::Nat,
            apply_share: Ok(()),
            set_memory_mode: Ok(()),
            hub_initialised: false,
            init_hub: Ok(HubInit {
                owner_device_id: "dev_owner".into(),
                server_address: "p2pc_srv_EXAMPLE".into(),
            }),
            enable_hub: VecDeque::from([Ok(())]),
            join: VecDeque::from([JoinResult::Joined]),
            set_web_access: VecDeque::from([Ok(())]),
            restart: VecDeque::from([Ok(())]),
            address: "p2pc_srv_EXISTING".into(),
        }
    }
}

/// Takes the next answer; the last one repeats.
fn next<T: Clone>(q: &mut VecDeque<T>) -> T {
    if q.len() > 1 {
        q.pop_front().expect("non-empty")
    } else {
        q.front().cloned().expect("an answer")
    }
}

#[derive(Default)]
struct FakeHost {
    script: Mutex<Script>,
    calls: Mutex<Vec<String>>,
    shares: Mutex<Vec<ShareRecord>>,
    tokens: Mutex<Vec<String>>,
    /// When set, `checks` reports it started, then waits to be released.
    gate: Mutex<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>>,
}

impl FakeHost {
    fn call(&self, name: impl Into<String>) {
        self.calls.lock().expect("lock").push(name.into());
    }
    fn calls(&self) -> Vec<String> {
        self.calls.lock().expect("lock").clone()
    }
    fn count(&self, name: &str) -> usize {
        self.calls().iter().filter(|c| c.as_str() == name).count()
    }
    fn script(&self) -> std::sync::MutexGuard<'_, Script> {
        self.script.lock().expect("lock")
    }
}

impl SetupHost for FakeHost {
    fn checks(&self) -> Result<ChecksReport, SetupError> {
        self.call("checks");
        if let Some((started, release)) = self.gate.lock().expect("lock").as_ref() {
            started.send(()).expect("send");
            release.recv().expect("release");
        }
        next(&mut self.script().checks)
    }
    fn free_bytes(&self) -> Result<u64, SetupError> {
        self.call("free_bytes");
        Ok(next(&mut self.script().free))
    }
    fn install_wsl(&self) -> WslInstall {
        self.call("install_wsl");
        self.script().install
    }
    fn reopen_after_reboot(&self) -> Result<(), SetupError> {
        self.call("reopen_after_reboot");
        Ok(())
    }
    fn download_image(&self, progress: &mut dyn FnMut(Progress) -> ControlFlow<()>) -> Result<(), SetupError> {
        self.call("download_image");
        let _ = progress(Progress {
            done: 10 << 20,
            total: Some(10 << 20),
        });
        next(&mut self.script().download)
    }
    fn install_distro(&self) -> Result<String, SetupError> {
        self.call("install_distro");
        self.script().install_distro.clone()
    }
    fn node_facts(&self) -> Result<NodeFacts, SetupError> {
        self.call("node_facts");
        Ok(self.script().facts)
    }
    fn networking_mode(&self) -> NetworkingMode {
        self.call("networking_mode");
        self.script().networking
    }
    fn apply_share(&self, share: &ShareRecord) -> Result<(), SetupError> {
        self.call("apply_share");
        self.shares.lock().expect("lock").push(*share);
        self.script().apply_share.clone()
    }
    fn set_memory_mode(&self, mode: MemoryMode) -> Result<(), SetupError> {
        self.call(format!("set_memory_mode {}", mode.as_str()));
        self.script().set_memory_mode.clone()
    }
    fn hub_initialised(&self) -> Result<bool, SetupError> {
        self.call("hub_initialised");
        Ok(self.script().hub_initialised)
    }
    fn init_hub(&self, owner_node_id: &str, label: &str) -> Result<HubInit, SetupError> {
        self.call(format!("init_hub {owner_node_id} {label}"));
        let result = self.script().init_hub.clone();
        if result.is_ok() {
            self.script().hub_initialised = true;
        }
        result
    }
    fn hub_address(&self) -> Result<String, SetupError> {
        self.call("hub_address");
        Ok(self.script().address.clone())
    }
    fn set_web_access(&self, access: &WebAccess) -> Result<(), SetupError> {
        self.call(format!(
            "set_web_access {} {}",
            access.web_app_origin,
            access.relays.len()
        ));
        let result = next(&mut self.script().set_web_access);
        if result.is_ok() {
            // The address names the hub's relays.
            self.script().address = ADDRESS_WITH_RELAYS.into();
        }
        result
    }
    fn set_blobs_quota(&self, quota_mb: u64) -> Result<(), SetupError> {
        self.call(format!("set_blobs_quota {quota_mb}"));
        Ok(())
    }
    fn enable_hub(&self) -> Result<(), SetupError> {
        self.call("enable_hub");
        next(&mut self.script().enable_hub)
    }
    fn join_agent(&self, token: &JoinToken) -> JoinResult {
        self.call("join_agent");
        self.tokens.lock().expect("lock").push(token.expose().to_owned());
        next(&mut self.script().join)
    }
    fn rejoin_agent(&self, token: &JoinToken) -> JoinResult {
        self.call("rejoin_agent");
        self.tokens.lock().expect("lock").push(token.expose().to_owned());
        next(&mut self.script().join)
    }
    fn restart_node(&self) -> Result<(), SetupError> {
        self.call("restart_node");
        next(&mut self.script().restart)
    }
}

#[derive(Default)]
struct FakeHub {
    unwired: bool,
    calls: Mutex<Vec<String>>,
    token_requests: Mutex<Vec<JoinTokenRequest>>,
    /// The live devices, as `GET /v1/devices` lists them.
    devices: Mutex<Vec<PairedDevice>>,
    /// Every pairing ticket made, as `GET /v1/devices/pairing-tickets` lists them.
    tickets: Mutex<Vec<TicketUse>>,
    /// The next mints that fail as unreachable.
    mint_failures: Mutex<u32>,
    /// The next revocation of a device fails with this.
    revoke_failure: Mutex<Option<HubError>>,
    /// The flow whose window closes while the next pairing ticket is being made.
    close_on_create: Mutex<Option<Arc<Setup>>>,
}

impl FakeHub {
    fn call(&self, name: impl Into<String>) -> Result<(), HubError> {
        self.calls.lock().expect("lock").push(name.into());
        if self.unwired {
            Err(HubError::NotAvailable)
        } else {
            Ok(())
        }
    }
    fn calls(&self) -> Vec<String> {
        self.calls.lock().expect("lock").clone()
    }
    /// A device that was paired some other way (another ticket, `p2pc-server devices add`).
    fn add_device(&self, id: &str, platform: &str) {
        self.devices.lock().expect("lock").push(PairedDevice {
            id: id.into(),
            platform: platform.into(),
        });
    }
    /// A phone pairs with the ticket `ticket` (§5.3): in one transaction, the hub adds the device and marks the
    /// ticket as used by it (§5.2).
    fn pair(&self, ticket: &str, device: &str, platform: &str) {
        let mut tickets = self.tickets.lock().expect("lock");
        let used = tickets
            .iter_mut()
            .find(|t| t.id == ticket)
            .expect("a ticket the app made");
        assert!(
            used.device_id.is_none() && !used.revoked,
            "a ticket pairs once, and never once revoked"
        );
        used.device_id = Some(device.into());
        self.add_device(device, platform);
    }
}

impl HubApi for FakeHub {
    fn set_hub_name(&self, name: &str) -> Result<(), HubError> {
        self.call(format!("set_hub_name {name}"))
    }
    fn mint_join_token(&self, request: &JoinTokenRequest) -> Result<JoinToken, HubError> {
        self.call("mint_join_token")?;
        {
            let mut failures = self.mint_failures.lock().expect("lock");
            if *failures > 0 {
                *failures -= 1;
                return Err(HubError::Unreachable);
            }
        }
        self.token_requests.lock().expect("lock").push(*request);
        Ok(JoinToken::new(TOKEN.into()))
    }
    fn create_pairing_ticket(&self, request: &PairingTicketRequest) -> Result<PairingTicket, HubError> {
        self.call(format!("create_pairing_ticket {}", request.expires_in_s))?;
        let closing = self.close_on_create.lock().expect("lock").take();
        if let Some(setup) = closing {
            setup.close_pairing().expect("close");
        }
        let mut tickets = self.tickets.lock().expect("lock");
        let id = format!("pt_{}", tickets.len() + 1);
        tickets.push(TicketUse {
            id: id.clone(),
            device_id: None,
            revoked: false,
        });
        Ok(PairingTicket {
            id,
            url: Zeroizing::new(TICKET_URL.into()),
            expires_at: "2026-11-12T10:10:00Z".into(),
        })
    }
    fn revoke_pairing_ticket(&self, id: &str) -> Result<(), HubError> {
        self.call(format!("revoke_pairing_ticket {id}"))?;
        // A used ticket is left as it is (the hub revokes its device instead).
        for t in self.tickets.lock().expect("lock").iter_mut() {
            if t.id == id && t.device_id.is_none() {
                t.revoked = true;
            }
        }
        Ok(())
    }
    fn pairing_tickets(&self) -> Result<Vec<TicketUse>, HubError> {
        self.call("pairing_tickets")?;
        Ok(self.tickets.lock().expect("lock").clone())
    }
    fn revoke_device(&self, id: &str) -> Result<(), HubError> {
        self.call(format!("revoke_device {id}"))?;
        if let Some(e) = self.revoke_failure.lock().expect("lock").take() {
            return Err(e);
        }
        // `GET /v1/devices` as the app reads it lists only the live devices.
        self.devices.lock().expect("lock").retain(|d| d.id != id);
        Ok(())
    }
    fn devices(&self) -> Result<Vec<PairedDevice>, HubError> {
        self.call("devices")?;
        Ok(self.devices.lock().expect("lock").clone())
    }
}

struct FakeDevice;

impl OwnerDevice for FakeDevice {
    fn node_id(&self) -> Result<String, KeyError> {
        Ok(NODE_ID.into())
    }
}

struct World {
    host: Arc<FakeHost>,
    hub: Arc<FakeHub>,
    dir: tempfile::TempDir,
}

impl World {
    fn new() -> Self {
        Self::with(FakeHost::default(), FakeHub::default())
    }

    fn with(host: FakeHost, hub: FakeHub) -> Self {
        Self {
            host: Arc::new(host),
            hub: Arc::new(hub),
            dir: tempfile::tempdir().expect("tempdir"),
        }
    }

    fn file(&self) -> RecordFile {
        RecordFile::in_dir(self.dir.path())
    }

    /// The app (re)started: a new flow loaded from `setup.json`.
    fn start(&self) -> Setup {
        self.start_with(test_release())
    }

    /// The same, for a build with other release values.
    fn start_with(&self, release: Release) -> Setup {
        Setup::load(
            self.host.clone(),
            self.hub.clone(),
            Arc::new(FakeDevice),
            Some(self.file()),
        )
        .with_release(release)
    }

    fn saved(&self) -> SetupRecord {
        self.file().load().expect("load")
    }
}

fn share(gib: u64) -> ShareRequest {
    ShareRequest {
        cpu: 8,
        memory_mb: 16_384,
        gpu: false,
        share_gib: gib,
        memory_mode: None,
        on_battery: None,
    }
}

/// Runs steps 1-3 with the happy path.
fn to_create(w: &World) -> Setup {
    let s = w.start();
    s.welcome(true).expect("welcome");
    s.run_checks().expect("checks");
    s.prepare_node(false).expect("prepare");
    let v = s.apply_share(share(90)).expect("share");
    assert_eq!(v.step, Step::CreateOrJoin, "{v:?}");
    s
}

fn error_code(v: &SetupView) -> Option<SetupErrorCode> {
    v.error.as_ref().map(|e| e.code)
}

// --- Step 1 ---

#[test]
fn welcome_has_nothing_preselected_and_records_the_choice() {
    for choice in [true, false] {
        let w = World::new();
        let s = w.start();
        let v = s.view().expect("view");
        assert_eq!((v.step, v.update_checks), (Step::Welcome, None));
        let v = s.welcome(choice).expect("welcome");
        assert_eq!((v.step, v.update_checks), (Step::Checks, Some(choice)));
        assert_eq!(w.saved().update_checks, Some(choice));
        // Step 1 is never redone: the choice changes in Settings afterwards.
        assert_eq!(s.welcome(!choice), Err(CommandError::NotAllowed));
        assert_eq!(w.saved().update_checks, Some(choice));
    }
}

#[test]
fn no_command_runs_outside_its_step() {
    let w = World::new();
    let s = w.start();
    assert_eq!(s.run_checks(), Err(CommandError::NotAllowed));
    assert_eq!(s.prepare_node(false), Err(CommandError::NotAllowed));
    assert_eq!(s.apply_share(share(90)), Err(CommandError::NotAllowed));
    assert_eq!(s.create_cloud(), Err(CommandError::NotAllowed));
    assert_eq!(s.pair_phone(), Err(CommandError::NotAllowed));
    assert_eq!(s.revoke_phone("dev_phone"), Err(CommandError::NotAllowed));
    assert_eq!(s.finish_phone().map(|_| ()), Err(CommandError::NotAllowed));
    assert_eq!(s.download_image(false), Err(CommandError::NotAllowed));
    assert!(w.host.calls().is_empty(), "{:?}", w.host.calls());
    assert!(w.hub.calls().is_empty(), "{:?}", w.hub.calls());
}

// --- Step 2 ---

#[test]
fn passing_checks_go_on_to_step_3() {
    let w = World::new();
    let s = w.start();
    s.welcome(false).expect("welcome");
    let v = s.run_checks().expect("checks");
    assert_eq!(v.step, Step::Share);
    assert_eq!(v.error, None);
    let checks = v.checks.expect("checks shown");
    assert!(checks.passed && !checks.install_wsl);
    assert!(w.saved().checks_passed);
}

#[test]
fn virtualization_off_stays_at_step_2_with_the_guide() {
    let w = World::new();
    w.host.script().checks = VecDeque::from([Ok(ChecksReport {
        virtualization: Virtualization::Disabled,
        ..good_report()
    })]);
    let s = w.start();
    s.welcome(true).expect("welcome");
    let v = s.run_checks().expect("checks");
    assert_eq!(v.step, Step::Checks);
    let e = v.error.expect("error");
    assert_eq!(e.code, SetupErrorCode::VirtualizationOff);
    assert_eq!(e.guide_url, Some(crate::setup::errors::VIRTUALIZATION_GUIDE_URL));
    assert!(!w.saved().checks_passed);
}

#[test]
fn under_20_gib_is_disk_low_with_how_much_is_needed() {
    let w = World::new();
    w.host.script().checks = VecDeque::from([Ok(ChecksReport {
        disk: DiskState::Free(12 * GIB),
        ..good_report()
    })]);
    let s = w.start();
    s.welcome(true).expect("welcome");
    let v = s.run_checks().expect("checks");
    let e = v.error.expect("error");
    assert_eq!(e.code, SetupErrorCode::DiskLow);
    assert!(e.detail.expect("detail").contains("at least 20 GiB"));
    assert_eq!(v.step, Step::Checks);
}

#[test]
fn missing_wsl_offers_step_2a_which_installs_and_checks_again() {
    let w = World::new();
    w.host.script().checks = VecDeque::from([
        Ok(ChecksReport {
            wsl: WslState::Missing,
            ..good_report()
        }),
        Ok(good_report()),
    ]);
    let s = w.start();
    s.welcome(true).expect("welcome");
    let v = s.run_checks().expect("checks");
    assert_eq!(v.error, None, "a missing WSL is step 2a, not an error");
    assert!(v.checks.expect("checks").install_wsl);
    let v = s.install_wsl().expect("2a");
    assert_eq!(v.step, Step::Share);
    assert!(!v.reboot_pending);
    let r = w.saved();
    assert!(r.wsl_installed && r.checks_passed);
    assert_eq!(w.host.count("checks"), 2);
}

#[test]
fn step_2a_is_refused_when_the_checks_do_not_offer_it() {
    let w = World::new();
    w.host.script().checks = VecDeque::from([Ok(ChecksReport {
        virtualization: Virtualization::Disabled,
        ..good_report()
    })]);
    let s = w.start();
    s.welcome(true).expect("welcome");
    assert_eq!(s.install_wsl(), Err(CommandError::NotAllowed), "no checks yet");
    s.run_checks().expect("checks");
    assert_eq!(s.install_wsl(), Err(CommandError::NotAllowed), "WSL is fine");
    assert_eq!(w.host.count("install_wsl"), 0);
}

#[test]
fn a_reboot_is_asked_once_with_the_run_once_entry_and_resumes_at_step_2() {
    let w = World::new();
    w.host.script().checks = VecDeque::from([
        Ok(ChecksReport {
            wsl: WslState::Missing,
            ..good_report()
        }),
        Ok(good_report()),
    ]);
    w.host.script().install = WslInstall::RebootRequired;
    let s = w.start();
    s.welcome(true).expect("welcome");
    s.run_checks().expect("checks");
    let v = s.install_wsl().expect("2a");
    assert!(v.reboot_pending);
    assert_eq!(v.step, Step::Checks);
    assert_eq!(w.host.count("reopen_after_reboot"), 1);
    drop(s);

    // The reboot: the app starts again at step 2 and the checks pass.
    let s = w.start();
    let v = s.view().expect("view");
    assert_eq!((v.step, v.reboot_pending), (Step::Checks, true));
    let v = s.run_checks().expect("checks");
    assert_eq!((v.step, v.reboot_pending), (Step::Share, false));
}

#[test]
fn an_install_that_leaves_wsl_missing_asks_for_the_reboot() {
    let w = World::new();
    w.host.script().checks = VecDeque::from([Ok(ChecksReport {
        wsl: WslState::Missing,
        ..good_report()
    })]);
    let s = w.start();
    s.welcome(true).expect("welcome");
    s.run_checks().expect("checks");
    let v = s.install_wsl().expect("2a");
    assert!(v.reboot_pending);
    assert_eq!(w.host.count("reopen_after_reboot"), 1);
}

#[test]
fn a_failed_or_declined_install_is_wsl_install_failed_and_stays() {
    for (exit_code, needle) in [(Some(5), "exit code 5"), (None, "declined")] {
        let w = World::new();
        w.host.script().checks = VecDeque::from([Ok(ChecksReport {
            wsl: WslState::Missing,
            ..good_report()
        })]);
        w.host.script().install = WslInstall::Failed { exit_code };
        let s = w.start();
        s.welcome(true).expect("welcome");
        s.run_checks().expect("checks");
        let v = s.install_wsl().expect("2a");
        let e = v.error.expect("error");
        assert_eq!(e.code, SetupErrorCode::WslInstallFailed);
        assert!(e.try_again);
        assert!(e.detail.expect("detail").contains(needle));
        assert_eq!(v.step, Step::Checks);
        assert!(!w.saved().wsl_installed);
    }
}

#[test]
fn wsl_still_too_old_after_2a_is_wsl_too_old_and_2a_is_not_offered_again() {
    let old = ChecksReport {
        wsl: WslState::Installed(WslVersion::new(1, 2, 5)),
        ..good_report()
    };
    let w = World::new();
    w.host.script().checks = VecDeque::from([Ok(old)]);
    let s = w.start();
    s.welcome(true).expect("welcome");
    let v = s.run_checks().expect("checks");
    assert_eq!(v.error, None);
    assert!(v.checks.expect("checks").install_wsl, "2a updates it");
    let v = s.install_wsl().expect("2a");
    assert_eq!(error_code(&v), Some(SetupErrorCode::WslTooOld));
    assert!(!v.checks.expect("checks").install_wsl);
    assert_eq!(s.install_wsl(), Err(CommandError::NotAllowed));
    assert_eq!(v.step, Step::Checks);
}

#[test]
fn a_check_that_could_not_run_is_an_error_and_stays() {
    let w = World::new();
    w.host.script().checks = VecDeque::from([Err(SetupError::with_detail(
        SetupErrorCode::ChecksFailed,
        "the system checks could not run",
    ))]);
    let s = w.start();
    s.welcome(true).expect("welcome");
    let v = s.run_checks().expect("checks");
    assert_eq!(error_code(&v), Some(SetupErrorCode::ChecksFailed));
    assert_eq!(v.step, Step::Checks);
}

// --- Download and step 3 ---

#[test]
fn the_download_runs_in_the_background_of_step_2_and_reports_progress() {
    let w = World::new();
    let s = w.start();
    s.welcome(true).expect("welcome");
    let v = s.download_image(false).expect("download");
    assert_eq!(v.download.state, "done");
    assert_eq!(v.step, Step::Checks, "the download finishes no step");
}

#[test]
fn a_hash_mismatch_stays_at_step_3_and_is_retried_only_when_asked() {
    let w = World::new();
    w.host.script().download = VecDeque::from([Err(SetupError::new(SetupErrorCode::ImageHashMismatch)), Ok(())]);
    let s = w.start();
    s.welcome(true).expect("welcome");
    s.run_checks().expect("checks");
    let v = s.prepare_node(false).expect("prepare");
    assert_eq!(error_code(&v), Some(SetupErrorCode::ImageHashMismatch));
    assert_eq!(v.download.state, "failed");
    assert_eq!(v.step, Step::Share);
    assert!(w.saved().node.is_none());
    assert_eq!(w.host.count("install_distro"), 0, "nothing imported");
    assert_eq!(w.host.count("download_image"), 1, "not retried silently");
    // "Try again".
    let v = s.prepare_node(true).expect("prepare");
    assert_eq!(v.error, None);
    assert!(w.saved().node.is_some());
}

#[test]
fn an_import_failure_stays_at_step_3() {
    let w = World::new();
    w.host.script().install_distro = Err(SetupError::with_detail(
        SetupErrorCode::ImportFailed,
        "exit code 1: The operation timed out",
    ));
    let s = w.start();
    s.welcome(true).expect("welcome");
    s.run_checks().expect("checks");
    let v = s.prepare_node(false).expect("prepare");
    assert_eq!(error_code(&v), Some(SetupErrorCode::ImportFailed));
    assert_eq!(v.step, Step::Share);
    assert!(w.saved().node.is_none());
}

#[test]
fn the_import_is_never_repeated_after_a_restart() {
    let w = World::new();
    let s = w.start();
    s.welcome(true).expect("welcome");
    s.run_checks().expect("checks");
    s.prepare_node(false).expect("prepare");
    drop(s);
    let s = w.start();
    let v = s.view().expect("view");
    assert_eq!(v.step, Step::Share);
    // The controls are known; the disk range waits for a fresh measurement.
    let share = v.share.expect("share");
    assert_eq!(share.disk_max_gib, None);
    let v = s.prepare_node(false).expect("prepare again");
    assert_eq!(v.share.expect("share").disk_max_gib, Some(200 - 36));
    assert_eq!(w.host.count("install_distro"), 1);
    assert_eq!(w.host.count("download_image"), 1);
    assert_eq!(w.host.count("checks"), 1, "step 2 is not redone");
}

#[test]
fn step_3_offers_the_node_s_hardware_and_the_disk_arithmetic() {
    let w = World::new();
    w.host.script().free = VecDeque::from([126 * GIB]);
    let s = w.start();
    s.welcome(true).expect("welcome");
    s.run_checks().expect("checks");
    let v = s.prepare_node(false).expect("prepare");
    let share = v.share.expect("share");
    assert_eq!((share.cpu_max, share.cpu_default), (16, 15));
    assert_eq!(
        (share.memory_mb_min, share.memory_mb_max, share.memory_mb_default),
        (1024, 32_000, 24_000)
    );
    assert!(share.gpu_offerable && share.gpu_default);
    assert_eq!(
        (share.disk_min_gib, share.disk_max_gib, share.disk_default_gib),
        (Some(1), Some(90), Some(90))
    );
    assert_eq!(share.templates_gib, 50);
}

#[test]
fn too_little_room_for_any_share_is_disk_low_at_step_3() {
    let w = World::new();
    w.host.script().free = VecDeque::from([30 * GIB]);
    let s = w.start();
    s.welcome(true).expect("welcome");
    s.run_checks().expect("checks");
    let v = s.prepare_node(false).expect("prepare");
    let e = v.error.expect("error");
    assert_eq!(e.code, SetupErrorCode::DiskLow);
    assert!(e.detail.expect("detail").contains("37 GiB"));
    assert_eq!(
        s.apply_share(share(1)).map(|v| error_code(&v)),
        Ok(Some(SetupErrorCode::DiskLow))
    );
    assert_eq!(w.host.count("apply_share"), 0);
}

#[test]
fn the_share_is_validated_in_rust_before_anything_runs() {
    let w = World::new();
    w.host.script().facts.gpu_offerable = false;
    let s = w.start();
    s.welcome(true).expect("welcome");
    s.run_checks().expect("checks");
    s.prepare_node(false).expect("prepare");
    let bad = [
        ShareRequest { cpu: 0, ..share(90) },
        ShareRequest { cpu: 17, ..share(90) },
        ShareRequest {
            memory_mb: 1023,
            ..share(90)
        },
        ShareRequest {
            memory_mb: 32_001,
            ..share(90)
        },
        ShareRequest { gpu: true, ..share(90) },
        share(0),
        share(200 - 36 + 1),
    ];
    for request in bad {
        assert_eq!(
            s.apply_share(request),
            Err(CommandError::InvalidArgument),
            "{request:?}"
        );
    }
    assert_eq!(w.host.count("apply_share"), 0);
    assert!(w.saved().share.is_none());
}

#[test]
fn the_share_is_split_and_applied() {
    let w = World::new();
    let s = w.start();
    s.welcome(true).expect("welcome");
    s.run_checks().expect("checks");
    s.prepare_node(false).expect("prepare");
    let v = s
        .apply_share(ShareRequest {
            cpu: 6,
            memory_mb: 8192,
            gpu: true,
            share_gib: 120,
            memory_mode: None,
            on_battery: None,
        })
        .expect("share");
    assert_eq!(v.step, Step::CreateOrJoin);
    let applied = w.host.shares.lock().expect("lock")[0];
    assert_eq!(
        applied,
        ShareRecord {
            cpu: 6,
            memory_mb: 8192,
            gpu: true,
            share_gib: 120,
            disk_mb: 50 * 1024,
            volumes_mb: 70 * 1024,
            memory_mode: None,
            on_battery: None,
        }
    );
    assert_eq!(w.saved().share, Some(applied));
}

#[test]
fn the_switches_go_only_to_an_agent_with_live_capacity() {
    let switches = ShareRequest {
        memory_mode: Some(MemoryMode::Available),
        on_battery: Some(OnBattery::Pause),
        ..share(90)
    };
    // An image whose agent predates §8.10: no switch in the view, and a request with one is refused before anything
    // runs.
    let w = World::new();
    let s = w.start();
    s.welcome(true).expect("welcome");
    s.run_checks().expect("checks");
    let v = s.prepare_node(false).expect("prepare");
    assert!(!v.share.expect("share").live_capacity);
    assert_eq!(s.apply_share(switches), Err(CommandError::InvalidArgument));
    assert_eq!(w.host.count("apply_share"), 0);

    // With live capacity: shown, sent in the same `share set`, and recorded.
    let w = World::new();
    w.host.script().facts.live_capacity = true;
    let s = w.start();
    s.welcome(true).expect("welcome");
    s.run_checks().expect("checks");
    let v = s.prepare_node(false).expect("prepare");
    assert!(v.share.expect("share").live_capacity);
    assert!(w.saved().node.expect("node").live_capacity);
    s.apply_share(switches).expect("share");
    let applied = w.host.shares.lock().expect("lock")[0];
    assert_eq!(
        (applied.memory_mode, applied.on_battery),
        (Some(MemoryMode::Available), Some(OnBattery::Pause))
    );
    assert_eq!(w.saved().share, Some(applied));
}

#[test]
fn a_request_from_an_older_window_has_no_switch() {
    let request: ShareRequest =
        serde_json::from_str(r#"{"cpu": 2, "memory_mb": 4096, "gpu": false, "share_gib": 60}"#).expect("parse");
    assert!(!request.has_live_switches());
    let both: ShareRequest = serde_json::from_str(
        r#"{"cpu": 2, "memory_mb": 4096, "gpu": false, "share_gib": 60, "memory_mode": "fixed", "on_battery": "run"}"#,
    )
    .expect("parse");
    assert_eq!(
        (both.memory_mode, both.on_battery),
        (Some(MemoryMode::Fixed), Some(OnBattery::Run))
    );
    // A word the app does not know is refused, as an unknown field is.
    assert!(
        serde_json::from_str::<ShareRequest>(
            r#"{"cpu": 2, "memory_mb": 4096, "gpu": false, "share_gib": 60, "memory_mode": "4096"}"#
        )
        .is_err()
    );
}

#[test]
fn a_share_the_agent_refuses_stays_at_step_3() {
    let w = World::new();
    w.host.script().apply_share = Err(SetupError::with_detail(
        SetupErrorCode::ShareFailed,
        "p2pc-agent share set ended with exit code 2",
    ));
    let s = w.start();
    s.welcome(true).expect("welcome");
    s.run_checks().expect("checks");
    s.prepare_node(false).expect("prepare");
    let v = s.apply_share(share(90)).expect("share");
    assert_eq!(error_code(&v), Some(SetupErrorCode::ShareFailed));
    assert_eq!(v.step, Step::Share);
    assert!(w.saved().share.is_none());
}

// --- Step 4 ---

#[test]
fn create_my_cloud_runs_every_sub_step_in_order_with_a_pre_approved_300_s_token() {
    let w = World::new();
    let s = to_create(&w);
    let before = w.host.calls().len();
    let v = s.create_cloud().expect("create");
    assert_eq!(v.error, None, "{v:?}");
    assert_eq!(v.step, Step::AddPhone);
    assert_eq!(v.role, Some(Role::Hub));
    assert_eq!(v.hub_notice, Some(HUB_NOTICE));
    assert_eq!(
        w.host.calls()[before..],
        [
            "free_bytes".to_owned(),
            "hub_initialised".into(),
            format!("init_hub {NODE_ID} {OWNER_DEVICE_LABEL}"),
            // 200 − 20 − 16 − 90 = 74, capped at 20 GiB.
            "set_blobs_quota 20480".into(),
            // The release's web app and relay list, before the hub starts for the first time (§10.2); the address
            // is read again, because it names the relays.
            format!(
                "set_web_access https://app.example.invalid {}",
                test_release().hub_relays().len()
            ),
            "hub_address".into(),
            "enable_hub".into(),
            "join_agent".into(),
            "restart_node".into(),
        ]
    );
    assert_eq!(
        w.hub.calls(),
        ["set_hub_name My cloud".to_owned(), "mint_join_token".into()]
    );
    assert_eq!(
        *w.hub.token_requests.lock().expect("lock"),
        vec![JoinTokenRequest {
            ttl_s: 300,
            pre_approved: true
        }]
    );
    // The token went to the agent, and nowhere else.
    assert_eq!(*w.host.tokens.lock().expect("lock"), vec![TOKEN.to_owned()]);
    let file = std::fs::read_to_string(w.file().path()).expect("read");
    assert!(!file.contains("p2pc_join_"), "{file}");
    let json = serde_json::to_string(&v).expect("json");
    assert!(!json.contains("p2pc_join_"), "{json}");
    let r = w.saved();
    assert_eq!(r.role, Some(Role::Hub));
    let hub = r.hub.expect("hub");
    assert_eq!(hub.blobs_quota_mb, Some(20 * 1024));
    assert_eq!(hub.server_address.as_deref(), Some(ADDRESS_WITH_RELAYS));
    assert_eq!(
        hub.web_access,
        Some(WebAccess {
            web_app_origin: "https://app.example.invalid".into(),
            relays: test_release().hub_relays(),
        })
    );
    assert!(hub.initialised && hub.quota_written && hub.hub_enabled && hub.named && hub.joined && hub.node_started);
}

#[test]
fn a_build_without_a_web_app_creates_no_cloud() {
    let w = World::new();
    to_create(&w);
    // The same PC, with a developer build: no web origin was compiled in.
    let s = w.start_with(Release::default());
    let before = w.host.calls().len();
    let v = s.create_cloud().expect("a view");
    assert_eq!(v.step, Step::CreateOrJoin);
    assert_eq!(error_code(&v), Some(SetupErrorCode::NotAvailable));
    // Nothing was created: a hub without a web app's address refuses every pairing ticket
    // (`503 web_app_origin_unset`), so its owner could never add a phone.
    assert!(w.host.calls()[before..].is_empty(), "{:?}", &w.host.calls()[before..]);
    assert!(w.hub.calls().is_empty());
    assert_eq!(w.saved().hub, None);
}

#[test]
fn a_release_whose_relays_its_own_web_app_does_not_allow_creates_no_cloud() {
    let w = World::new();
    to_create(&w);
    // The hub's list names a relay that the web build's allowed origins do not cover.
    let broken = test_release().with_relays(
        Some("https://relay.example.invalid"),
        Some("https://other.example.invalid"),
    );
    let s = w.start_with(broken);
    let before = w.host.calls().len();
    let v = s.create_cloud().expect("a view");
    assert_eq!(v.step, Step::CreateOrJoin);
    assert_eq!(error_code(&v), Some(SetupErrorCode::HubFailed));
    assert!(w.host.calls()[before..].is_empty());
}

#[test]
fn a_web_access_that_cannot_be_written_stops_before_the_hub_starts_and_try_again_resumes_there() {
    let w = World::new();
    let s = to_create(&w);
    w.host.script().set_web_access = VecDeque::from([Err(SetupError::new(SetupErrorCode::HubFailed)), Ok(())]);
    let v = s.create_cloud().expect("a view");
    assert_eq!(error_code(&v), Some(SetupErrorCode::HubFailed));
    assert_eq!(v.step, Step::CreateOrJoin);
    // The hub was not started without its web access.
    assert_eq!(w.host.count("enable_hub"), 0);
    assert_eq!(w.saved().hub.expect("hub").web_access, None);
    // "Try again": the sub-steps before it are not repeated.
    let v = s.create_cloud().expect("create");
    assert_eq!((v.error, v.step), (None, Step::AddPhone));
    assert_eq!(w.host.calls().iter().filter(|c| c.starts_with("init_hub")).count(), 1);
    assert_eq!(
        w.host
            .calls()
            .iter()
            .filter(|c| c.starts_with("set_blobs_quota"))
            .count(),
        1
    );
    assert_eq!(
        w.host
            .calls()
            .iter()
            .filter(|c| c.starts_with("set_web_access"))
            .count(),
        2
    );
    assert_eq!(w.host.count("enable_hub"), 1);
}

#[test]
fn a_hub_that_was_started_before_its_web_access_was_written_is_restarted_to_read_it() {
    let w = World::new();
    let s = to_create(&w);
    // A record of an earlier build of this app, which stopped at the hub's name: the hub runs, without a web access.
    s.commit(|r| {
        r.hub = Some(HubRecord {
            blobs_quota_mb: Some(20 * 1024),
            initialised: true,
            server_address: Some("p2pc_srv_EXAMPLE".into()),
            owner_device_id: Some("dev_owner".into()),
            quota_written: true,
            hub_enabled: true,
            ..HubRecord::default()
        })
    })
    .expect("recorded");
    let before = w.host.calls().len();
    let v = s.create_cloud().expect("create");
    assert_eq!((v.error, v.step), (None, Step::AddPhone));
    let calls = w.host.calls()[before..].to_vec();
    // Written, the address read again, and the node restarted at once: the calls to the hub that follow dial the
    // address that names the new relays.
    assert_eq!(
        calls[..3],
        [
            format!(
                "set_web_access https://app.example.invalid {}",
                test_release().hub_relays().len()
            ),
            "hub_address".to_owned(),
            "restart_node".to_owned()
        ]
    );
    assert_eq!(w.host.count("enable_hub"), 0);
    assert_eq!(
        w.saved().hub.expect("hub").server_address.as_deref(),
        Some(ADDRESS_WITH_RELAYS)
    );
}

#[test]
fn the_hub_quota_comes_from_the_free_space_at_create_time() {
    let w = World::new();
    let s = to_create(&w);
    // 140 GiB free now: 140 − 36 − 90 = 14 GiB.
    w.host.script().free = VecDeque::from([140 * GIB]);
    s.create_cloud().expect("create");
    assert!(w.host.calls().contains(&"set_blobs_quota 14336".to_owned()));
}

#[test]
fn a_share_that_leaves_the_hub_under_4_gib_goes_back_to_step_3_before_anything_is_created() {
    let w = World::new();
    let s = to_create(&w);
    // 129 GiB free: 129 − 36 − 90 = 3 GiB, under 4. The largest share that leaves 4 GiB is 89.
    w.host.script().free = VecDeque::from([129 * GIB]);
    let v = s.create_cloud().expect("create");
    let e = v.error.expect("error");
    assert_eq!(e.code, SetupErrorCode::ShareTooLarge);
    assert!(e.detail.expect("detail").contains("89 GiB"));
    assert_eq!(v.step, Step::Share);
    assert_eq!(v.share.expect("share").disk_max_gib, Some(89));
    assert!(
        !w.host.calls().iter().any(|c| c.starts_with("init_hub")),
        "nothing created"
    );
    assert!(w.hub.calls().is_empty());
    let r = w.saved();
    assert!(r.share.is_none());

    // A share above the cap is refused; one under it goes on, and the quota is computed for it.
    assert_eq!(s.apply_share(share(90)), Err(CommandError::InvalidArgument));
    let v = s.apply_share(share(80)).expect("smaller share");
    assert_eq!(v.step, Step::CreateOrJoin);
    let v = s.create_cloud().expect("create");
    assert_eq!(v.error, None);
    // 129 − 36 − 80 = 13 GiB.
    assert!(w.host.calls().contains(&"set_blobs_quota 13312".to_owned()));
}

#[test]
fn a_failure_in_the_middle_resumes_at_the_sub_step_that_failed_even_after_a_restart() {
    let w = World::new();
    w.host.script().enable_hub = VecDeque::from([
        Err(SetupError::with_detail(
            SetupErrorCode::HubFailed,
            "schtasks /Run failed",
        )),
        Ok(()),
    ]);
    let s = to_create(&w);
    let v = s.create_cloud().expect("create");
    assert_eq!(error_code(&v), Some(SetupErrorCode::HubFailed));
    assert_eq!(v.step, Step::CreateOrJoin);
    drop(s);
    let s = w.start();
    let v = s.create_cloud().expect("create again");
    assert_eq!(v.error, None);
    assert_eq!(v.step, Step::AddPhone);
    let inits = w.host.calls().iter().filter(|c| c.starts_with("init_hub")).count();
    assert_eq!(inits, 1, "init never runs twice");
    let quota_writes = w
        .host
        .calls()
        .iter()
        .filter(|c| c.starts_with("set_blobs_quota"))
        .count();
    assert_eq!(quota_writes, 1);
    assert_eq!(w.host.count("enable_hub"), 2);
}

#[test]
fn a_hub_data_dir_from_an_unrecorded_attempt_is_not_initialised_again() {
    let w = World::new();
    w.host.script().hub_initialised = true;
    w.host.script().join = VecDeque::from([JoinResult::AlreadyEnrolled]);
    let s = to_create(&w);
    let v = s.create_cloud().expect("create");
    assert_eq!(v.error, None, "{v:?}");
    assert!(!w.host.calls().iter().any(|c| c.starts_with("init_hub")));
    let hub = w.saved().hub.expect("hub");
    assert!(hub.found_existing);
    // The address of the existing hub, read again once its config names the relays.
    assert_eq!(w.host.calls().iter().filter(|c| c.as_str() == "hub_address").count(), 2);
    assert_eq!(hub.server_address.as_deref(), Some(ADDRESS_WITH_RELAYS));
}

#[test]
fn an_agent_enrolled_elsewhere_is_not_taken_for_ours() {
    let w = World::new();
    w.host.script().join = VecDeque::from([JoinResult::AlreadyEnrolled]);
    let s = to_create(&w);
    let v = s.create_cloud().expect("create");
    let e = v.error.expect("error");
    assert_eq!(e.code, SetupErrorCode::HubFailed);
    assert!(e.detail.expect("detail").contains("another cloud"));
    assert_eq!(v.step, Step::CreateOrJoin);
    assert!(!w.saved().hub.expect("hub").joined);
}

#[test]
fn an_answer_lost_in_a_crash_is_recognised_on_the_retry() {
    // The first join enrolled the agent but its answer was lost (Failed); the retry gets "already enrolled".
    let w = World::new();
    w.host.script().join = VecDeque::from([JoinResult::Failed { exit_code: None }, JoinResult::AlreadyEnrolled]);
    let s = to_create(&w);
    assert!(s.create_cloud().expect("create").error.is_some());
    let v = s.create_cloud().expect("retry");
    assert_eq!(v.error, None);
    assert_eq!(v.step, Step::AddPhone);
}

#[test]
fn a_refused_token_is_join_rejected_and_the_retry_mints_a_new_one() {
    let w = World::new();
    w.host.script().join = VecDeque::from([JoinResult::Rejected, JoinResult::Joined]);
    let s = to_create(&w);
    let v = s.create_cloud().expect("create");
    assert_eq!(error_code(&v), Some(SetupErrorCode::JoinRejected));
    assert_eq!(v.step, Step::CreateOrJoin);
    let v = s.create_cloud().expect("retry");
    assert_eq!(v.error, None);
    assert_eq!(w.hub.token_requests.lock().expect("lock").len(), 2);
}

#[test]
fn without_the_device_connection_create_stops_with_not_available() {
    let w = World::with(
        FakeHost::default(),
        FakeHub {
            unwired: true,
            ..FakeHub::default()
        },
    );
    let s = to_create(&w);
    let v = s.create_cloud().expect("create");
    assert_eq!(error_code(&v), Some(SetupErrorCode::NotAvailable));
    assert_eq!(v.step, Step::CreateOrJoin);
    assert_eq!(w.host.count("join_agent"), 0);
    let hub = w.saved().hub.expect("hub");
    assert!(hub.initialised && hub.hub_enabled && !hub.named);
}

// --- Mirrored networking (§10.5) ---

#[test]
fn mirrored_networking_is_warned_about_from_step_4_on() {
    let w = World::new();
    w.host.script().networking = NetworkingMode::Mirrored;
    let s = w.start();
    s.welcome(true).expect("welcome");
    s.run_checks().expect("checks");
    let v = s.prepare_node(false).expect("prepare");
    assert!(v.warnings.is_empty(), "the role is not chosen yet");
    let v = s.apply_share(share(90)).expect("share");
    assert_eq!(v.warnings, vec![MIRRORED_WARNING]);
    let v = s.create_cloud().expect("create");
    assert_eq!(v.warnings, vec![MIRRORED_WARNING]);
    assert_eq!(w.saved().node.expect("node").networking, NetworkingMode::Mirrored);
}

#[test]
fn nat_networking_has_no_warning_and_an_unknown_mode_a_note() {
    for (mode, expected) in [
        (NetworkingMode::Nat, vec![]),
        (NetworkingMode::Other, vec![]),
        (NetworkingMode::Unknown, vec![NETWORKING_UNKNOWN_NOTE]),
    ] {
        let w = World::new();
        w.host.script().networking = mode;
        let s = to_create(&w);
        assert_eq!(s.view().expect("view").warnings, expected, "{mode:?}");
    }
}

// --- Step 5 ---

fn to_phone(w: &World) -> Setup {
    let s = to_create(w);
    assert_eq!(s.create_cloud().expect("create").step, Step::AddPhone);
    s
}

#[test]
fn add_my_phone_shows_a_qr_code_and_the_web_app_s_address_never_the_ticket() {
    let w = World::new();
    let s = to_phone(&w);
    let v = s.pair_phone().expect("pair");
    let phone = v.phone.clone().expect("phone");
    let qr = phone.qr.expect("qr");
    assert_eq!(qr.rows.len(), qr.size);
    assert!(
        qr.rows
            .iter()
            .all(|r| r.len() == qr.size && r.chars().all(|c| c == '0' || c == '1'))
    );
    assert_eq!(qr, qr_of(TICKET_URL).expect("qr"));
    assert_eq!(phone.web_app_url.as_deref(), Some("https://app.example.invalid"));
    assert_eq!(phone.expires_at.as_deref(), Some("2026-11-12T10:10:00Z"));
    let json = serde_json::to_string(&v).expect("json");
    assert!(!json.contains("p2pc_pair_"), "{json}");
    assert!(w.hub.calls().contains(&"create_pairing_ticket 600".to_owned()));
    let file = std::fs::read_to_string(w.file().path()).expect("read");
    assert!(!file.contains("p2pc_pair_"));
}

/// A phone of step 5, as the window shows it.
fn phone(id: &str, platform: &str, revoked: bool) -> PairedPhone {
    PairedPhone {
        id: id.into(),
        platform: platform.into(),
        revoked,
    }
}

#[test]
fn the_phone_that_used_the_ticket_is_shown_and_continue_finishes_first_run() {
    let w = World::new();
    w.hub.add_device("dev_owner", "Windows");
    let s = to_phone(&w);
    s.pair_phone().expect("pair");
    let v = s.phone_status().expect("status");
    let shown = v.phone.expect("phone");
    assert_eq!(shown.paired, []);
    assert!(shown.watching, "the code may still pair a phone");
    w.hub.pair("pt_1", "dev_phone", "iOS\u{7} Safari");
    let v = s.phone_status().expect("status");
    let shown = v.phone.expect("phone");
    assert_eq!(shown.paired, [phone("dev_phone", "iOS  Safari", false)]);
    assert_eq!(shown.qr, None, "a used ticket pairs nothing more: its code is gone");
    assert!(!shown.watching, "nothing is left to pair or to find");
    let (v, role) = s.finish_phone().expect("finish");
    assert_eq!(role, Some(Role::Hub));
    assert_eq!(v.step, Step::Ready);
    assert_eq!(v.hub_notice, Some(HUB_NOTICE));
    assert!(
        !w.hub.calls().contains(&"revoke_pairing_ticket pt_1".to_owned()),
        "a used ticket is not revoked: the hub leaves a used ticket as it is"
    );
    assert_eq!(
        w.saved().phone,
        Some(PhoneOutcome::Paired {
            platform: "iOS  Safari".into()
        })
    );
    assert_eq!(w.saved().finished(), Some(Role::Hub));
}

#[test]
fn a_device_that_paired_another_way_is_not_taken_for_the_phone() {
    let w = World::new();
    let s = to_phone(&w);
    s.pair_phone().expect("pair");
    // Another admin paired a device with a ticket of its own while this QR code was shown.
    w.hub.add_device("dev_other", "Firefox");
    let v = s.phone_status().expect("status");
    let shown = v.phone.expect("phone");
    assert_eq!(shown.paired, []);
    assert!(shown.qr.is_some() && shown.watching);
}

#[test]
fn every_phone_that_used_a_code_of_this_step_is_shown() {
    let w = World::new();
    let s = to_phone(&w);
    s.pair_phone().expect("pair");
    // The first code pairs a phone, and "New code" replaces it before the window has noticed.
    w.hub.pair("pt_1", "dev_a", "iOS Safari");
    s.pair_phone().expect("new code");
    let v = s.phone_status().expect("status");
    let shown = v.phone.expect("phone");
    assert_eq!(shown.paired, [phone("dev_a", "iOS Safari", false)]);
    assert!(shown.qr.is_some() && shown.watching, "the new code is still open");
    w.hub.pair("pt_2", "dev_b", "Android Chrome");
    let v = s.phone_status().expect("status");
    assert_eq!(
        v.phone.expect("phone").paired,
        [
            phone("dev_a", "iOS Safari", false),
            phone("dev_b", "Android Chrome", false)
        ]
    );
}

#[test]
fn a_phone_that_paired_as_the_window_closed_is_still_found() {
    let w = World::new();
    let s = to_phone(&w);
    s.pair_phone().expect("pair");
    w.hub.pair("pt_1", "dev_phone", "iOS Safari");
    s.close_pairing().expect("close");
    let v = s.phone_status().expect("status");
    let shown = v.phone.expect("phone");
    assert_eq!(shown.paired, [phone("dev_phone", "iOS Safari", false)]);
    assert!(!shown.watching);
}

#[test]
fn a_code_revoked_unused_is_watched_no_longer() {
    let w = World::new();
    let s = to_phone(&w);
    s.pair_phone().expect("pair");
    s.close_pairing().expect("close");
    let v = s.phone_status().expect("status");
    assert!(!v.phone.expect("phone").watching);
    let asked = w.hub.calls().len();
    s.phone_status().expect("status");
    assert_eq!(w.hub.calls().len(), asked, "nothing is left to ask the hub");
}

#[test]
fn not_you_revokes_the_phone_on_the_hub() {
    let w = World::new();
    let s = to_phone(&w);
    s.pair_phone().expect("pair");
    w.hub.pair("pt_1", "dev_phone", "iOS Safari");
    s.phone_status().expect("status");
    let v = s.revoke_phone("dev_phone").expect("revoke");
    assert!(w.hub.calls().contains(&"revoke_device dev_phone".to_owned()));
    assert_eq!(v.error, None);
    assert_eq!(v.phone.expect("phone").paired, [phone("dev_phone", "iOS Safari", true)]);
    assert_eq!(
        s.revoke_phone("dev_phone"),
        Err(CommandError::InvalidArgument),
        "a revoked phone has nothing left to revoke"
    );
    // A revoked phone is not the phone that was added.
    let (v, role) = s.finish_phone().expect("finish");
    assert_eq!((v.step, role), (Step::Ready, Some(Role::Hub)));
    assert_eq!(w.saved().phone, Some(PhoneOutcome::Skipped));
}

#[test]
fn only_a_phone_shown_at_step_5_can_be_revoked_there() {
    let w = World::new();
    w.hub.add_device("dev_owner", "Windows");
    let s = to_phone(&w);
    s.pair_phone().expect("pair");
    w.hub.add_device("dev_other", "Firefox");
    s.phone_status().expect("status");
    for id in ["dev_owner", "dev_other", "dev_unknown", ""] {
        assert_eq!(s.revoke_phone(id), Err(CommandError::InvalidArgument), "{id:?}");
    }
    assert!(
        !w.hub.calls().iter().any(|c| c.starts_with("revoke_device")),
        "{:?}",
        w.hub.calls()
    );
}

#[test]
fn a_revocation_the_hub_refuses_is_reported_and_the_phone_stays() {
    let w = World::new();
    let s = to_phone(&w);
    s.pair_phone().expect("pair");
    w.hub.pair("pt_1", "dev_phone", "iOS Safari");
    s.phone_status().expect("status");
    *w.hub.revoke_failure.lock().expect("lock") = Some(HubError::Refused(403));
    let v = s.revoke_phone("dev_phone").expect("the view");
    let error = v.error.expect("an error");
    assert_eq!(error.code, SetupErrorCode::PhoneNotRevoked);
    assert_eq!(error.detail.as_deref(), Some("the hub refused (HTTP 403)"));
    assert!(!error.try_again, "the phone's own Revoke button asks again");
    assert_eq!(
        v.phone.expect("phone").paired,
        [phone("dev_phone", "iOS Safari", false)]
    );
    // Asked again, it is revoked.
    let v = s.revoke_phone("dev_phone").expect("revoke");
    assert_eq!(v.phone.expect("phone").paired, [phone("dev_phone", "iOS Safari", true)]);
}

#[test]
fn a_phone_revoked_elsewhere_is_shown_as_revoked() {
    let w = World::new();
    let s = to_phone(&w);
    s.pair_phone().expect("pair");
    w.hub.pair("pt_1", "dev_phone", "iOS Safari");
    // "Forget this cloud" on the phone revoked it before the window looked.
    w.hub.devices.lock().expect("lock").retain(|d| d.id != "dev_phone");
    let v = s.phone_status().expect("status");
    assert_eq!(v.phone.expect("phone").paired, [phone("dev_phone", "a device", true)]);
    assert_eq!(s.revoke_phone("dev_phone"), Err(CommandError::InvalidArgument));
}

#[test]
fn skip_for_now_revokes_the_ticket_and_finishes() {
    let w = World::new();
    let s = to_phone(&w);
    s.pair_phone().expect("pair");
    s.pair_phone().expect("a new QR revokes the first");
    assert!(w.hub.calls().contains(&"revoke_pairing_ticket pt_1".to_owned()));
    let (v, role) = s.finish_phone().expect("skip");
    assert_eq!((v.step, role), (Step::Ready, Some(Role::Hub)));
    assert!(w.hub.calls().contains(&"revoke_pairing_ticket pt_2".to_owned()));
    assert_eq!(w.saved().phone, Some(PhoneOutcome::Skipped));
    // Finished: nothing of first run runs again.
    assert_eq!(s.pair_phone(), Err(CommandError::NotAllowed));
}

#[test]
fn skipping_without_a_qr_code_works_without_the_device_connection() {
    let w = World::new();
    let s = to_phone(&w);
    let (v, role) = s.finish_phone().expect("skip");
    assert_eq!((v.step, role), (Step::Ready, Some(Role::Hub)));
}

#[test]
fn a_blank_platform_is_shown_as_a_device_and_a_long_one_is_cut() {
    assert_eq!(clean_platform(" \n "), "a device");
    assert_eq!(clean_platform(&"x".repeat(200)).chars().count(), MAX_PLATFORM_CHARS);
}

#[test]
fn only_an_https_ticket_url_gives_an_address() {
    assert_eq!(
        https_origin("https://app.example.invalid:8443/pair#x").as_deref(),
        Some("https://app.example.invalid:8443")
    );
    assert_eq!(https_origin("http://app.example.invalid/pair#x"), None);
    assert_eq!(https_origin("not a url"), None);
}

// --- One action at a time ---

#[test]
fn a_second_action_while_one_runs_is_busy_and_status_still_answers() {
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let host = FakeHost::default();
    *host.gate.lock().expect("lock") = Some((started_tx, release_rx));
    let w = World::with(host, FakeHub::default());
    let s = Arc::new(w.start());
    s.welcome(true).expect("welcome");
    let running = {
        let s = Arc::clone(&s);
        std::thread::spawn(move || s.run_checks())
    };
    started_rx.recv().expect("checks started");
    assert_eq!(s.run_checks(), Err(CommandError::Busy));
    assert_eq!(s.install_wsl(), Err(CommandError::Busy));
    let v = s.view().expect("status answers while an action runs");
    assert!(v.busy);
    release_tx.send(()).expect("release");
    let v = running.join().expect("thread").expect("checks");
    assert_eq!(v.step, Step::Share);
    assert!(!s.view().expect("view").busy);
}

#[test]
fn the_view_s_json_has_the_window_s_fields() {
    let w = World::new();
    let v = serde_json::to_value(w.start().view().expect("view")).expect("json");
    let keys: std::collections::BTreeSet<&str> = v.as_object().expect("object").keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        std::collections::BTreeSet::from([
            "step",
            "busy",
            "update_checks",
            "checks",
            "reboot_pending",
            "download",
            "share",
            "warnings",
            "phone",
            "role",
            "hub_notice",
            "error"
        ])
    );
    assert_eq!(v["step"], "welcome");
    assert_eq!(v["update_checks"], serde_json::Value::Null);
}

// --- Review fixes ---

fn mismatch() -> SetupError {
    SetupError::new(SetupErrorCode::ImageHashMismatch)
}

#[test]
fn a_mismatch_in_the_background_download_is_never_retried_silently() {
    let w = World::new();
    w.host.script().download = VecDeque::from([Err(mismatch()), Ok(())]);
    let s = w.start();
    s.welcome(true).expect("welcome");
    // The background download of step 2: its failure is the view's error, so the window stops its automatic actions.
    let v = s.download_image(false).expect("download");
    assert_eq!(error_code(&v), Some(SetupErrorCode::ImageHashMismatch));
    assert_eq!(v.download.state, "failed");
    s.run_checks().expect("checks");
    // Step 3 opens and the window prepares the node by itself: no second download.
    let v = s.prepare_node(false).expect("prepare");
    assert_eq!(error_code(&v), Some(SetupErrorCode::ImageHashMismatch));
    assert_eq!(
        s.download_image(false).map(|v| error_code(&v)),
        Ok(Some(SetupErrorCode::ImageHashMismatch))
    );
    assert_eq!(
        w.host.count("download_image"),
        1,
        "never downloaded again without the user"
    );
    assert_eq!(w.host.count("install_distro"), 0);
    assert!(w.saved().node.is_none());
    // "Try again" is the user asking.
    let v = s.prepare_node(true).expect("retry");
    assert_eq!(v.error, None);
    assert_eq!(w.host.count("download_image"), 2);
    assert!(w.saved().node.is_some());
    assert!(!w.saved().image_hash_mismatch);
}

#[test]
fn a_mismatch_stays_sticky_across_a_restart() {
    let w = World::new();
    w.host.script().download = VecDeque::from([Err(mismatch()), Ok(())]);
    let s = w.start();
    s.welcome(true).expect("welcome");
    s.download_image(false).expect("download");
    assert!(w.saved().image_hash_mismatch);
    drop(s);
    let s = w.start();
    assert_eq!(s.view().expect("view").download.state, "failed");
    let v = s.download_image(false).expect("download after restart");
    assert_eq!(error_code(&v), Some(SetupErrorCode::ImageHashMismatch));
    s.run_checks().expect("checks");
    assert_eq!(
        s.prepare_node(false).map(|v| error_code(&v)),
        Ok(Some(SetupErrorCode::ImageHashMismatch))
    );
    assert_eq!(w.host.count("download_image"), 1);
    s.download_image(true).expect("explicit retry");
    assert_eq!(w.host.count("download_image"), 2);
    assert!(!w.saved().image_hash_mismatch);
}

#[test]
fn a_background_download_failure_is_shown_and_may_be_resumed() {
    let w = World::new();
    w.host.script().download = VecDeque::from([Err(SetupError::new(SetupErrorCode::ImageDownloadFailed)), Ok(())]);
    let s = w.start();
    s.welcome(true).expect("welcome");
    let v = s.download_image(false).expect("download");
    assert_eq!(error_code(&v), Some(SetupErrorCode::ImageDownloadFailed));
    assert!(!w.saved().image_hash_mismatch);
    s.run_checks().expect("checks");
    // Not a mismatch: the import's own download resumes it.
    let v = s.prepare_node(false).expect("prepare");
    assert_eq!(v.error, None);
    assert_eq!(w.host.count("download_image"), 2);
}

#[test]
fn a_failed_mint_does_not_make_a_foreign_enrollment_ours() {
    let w = World::new();
    w.host.script().join = VecDeque::from([JoinResult::AlreadyEnrolled]);
    *w.hub.mint_failures.lock().expect("lock") = 1;
    let s = to_create(&w);
    let v = s.create_cloud().expect("create");
    assert_eq!(error_code(&v), Some(SetupErrorCode::HubFailed));
    assert!(!w.saved().hub.expect("hub").join_started, "no token was minted");
    let v = s.create_cloud().expect("retry");
    let e = v.error.expect("error");
    assert_eq!(e.code, SetupErrorCode::HubFailed);
    assert!(e.detail.expect("detail").contains("another cloud"));
    assert_eq!(v.step, Step::CreateOrJoin);
    assert_eq!(v.role, None);
}

#[test]
fn an_unreadable_setup_json_fails_closed_and_is_not_overwritten() {
    let w = World::new();
    // A directory where the file should be: opening it works, reading it fails (an I/O error, not "not found").
    std::fs::create_dir(w.file().path()).expect("mkdir");
    let s = w.start();
    assert_eq!(s.view(), Err(CommandError::Internal));
    assert_eq!(s.record(), Err(CommandError::Internal));
    assert_eq!(s.welcome(true), Err(CommandError::Internal));
    assert_eq!(s.run_checks(), Err(CommandError::Internal));
    assert_eq!(s.download_image(false), Err(CommandError::Internal));
    assert!(w.file().path().is_dir(), "left as it was");
    assert!(w.host.calls().is_empty());
}

#[test]
fn a_missing_or_invalid_setup_json_starts_over() {
    let w = World::new();
    assert_eq!(w.start().view().expect("view").step, Step::Welcome);
    std::fs::write(w.file().path(), b"not json").expect("write");
    let s = w.start();
    assert_eq!(s.view().expect("view").step, Step::Welcome);
    s.welcome(true).expect("welcome");
    assert_eq!(w.saved().update_checks, Some(true));
}

#[test]
fn closing_the_window_revokes_the_open_pairing_ticket() {
    let w = World::new();
    let s = to_phone(&w);
    s.pair_phone().expect("pair");
    s.close_pairing().expect("close");
    assert!(w.hub.calls().contains(&"revoke_pairing_ticket pt_1".to_owned()));
    let v = s.view().expect("view");
    assert_eq!(v.step, Step::AddPhone, "first run goes on");
    assert_eq!(v.phone.expect("phone").qr, None, "the QR code is gone with its ticket");
    // Nothing open: nothing to revoke, and no hub call.
    let before = w.hub.calls().len();
    s.close_pairing().expect("close again");
    assert_eq!(w.hub.calls().len(), before);
}

// --- Review round 2 ---

#[test]
fn try_again_never_takes_an_agent_enrolled_elsewhere_for_ours() {
    let w = World::new();
    w.host.script().join = VecDeque::from([JoinResult::AlreadyEnrolled, JoinResult::AlreadyEnrolled]);
    let s = to_create(&w);
    for attempt in ["first", "try again"] {
        let v = s.create_cloud().expect("create");
        let e = v.error.expect("error");
        assert_eq!(e.code, SetupErrorCode::HubFailed, "{attempt}");
        assert!(e.detail.expect("detail").contains("another cloud"), "{attempt}");
        assert_eq!(v.role, None, "{attempt}");
        let hub = w.saved().hub.expect("hub");
        assert!(!hub.joined && !hub.join_started, "{attempt}");
    }
    // And after a restart.
    drop(s);
    let s = w.start();
    let v = s.create_cloud().expect("create after restart");
    assert!(
        v.error
            .expect("error")
            .detail
            .expect("detail")
            .contains("another cloud")
    );
    assert_eq!(v.role, None);
    assert!(!w.saved().hub.expect("hub").joined);
    assert_eq!(w.saved().role, None);
}

#[test]
fn the_share_limit_after_share_too_large_follows_the_free_space_measured_now() {
    let w = World::new();
    let s = to_create(&w);
    w.host.script().free = VecDeque::from([129 * GIB]);
    let v = s.create_cloud().expect("create: share too large");
    assert_eq!(error_code(&v), Some(SetupErrorCode::ShareTooLarge));
    // Nothing about the limit is stored: it is derived from the free space, leaving the hub its 4 GiB.
    assert_eq!(v.share.expect("share").disk_max_gib, Some(129 - 36 - 4));
    assert_eq!(s.apply_share(share(90)), Err(CommandError::InvalidArgument));
    // The user frees disk space: the same share now fits, with no restart and nothing to clear.
    w.host.script().free = VecDeque::from([200 * GIB]);
    let v = s.apply_share(share(90)).expect("share");
    assert_eq!((v.step, v.error), (Step::CreateOrJoin, None));
    assert_eq!(s.create_cloud().expect("create").step, Step::AddPhone);
}

// --- Review round 3 ---

#[test]
fn no_share_that_leaves_the_hub_4_gib_is_disk_low_and_never_a_dead_end() {
    let w = World::new();
    let s = w.start();
    s.welcome(true).expect("welcome");
    s.run_checks().expect("checks");
    s.prepare_node(false).expect("prepare");
    assert_eq!(s.apply_share(share(1)).expect("share").step, Step::CreateOrJoin);
    // 40 GiB free at "Create my cloud": 40 − 36 − 1 = 3 GiB for the hub, and no share at all leaves it 4.
    w.host.script().free = VecDeque::from([40 * GIB]);
    let v = s.create_cloud().expect("create");
    let e = v.error.expect("error");
    assert_eq!(e.code, SetupErrorCode::DiskLow);
    assert!(e.detail.expect("detail").contains("41 GiB"), "how much is needed");
    assert!(e.try_again);
    assert_eq!(v.step, Step::Share);
    assert_eq!(v.share.expect("share").disk_max_gib, None, "no range to choose from");
    assert!(
        !w.host.calls().iter().any(|c| c.starts_with("init_hub")),
        "nothing created"
    );
    // No share is possible while the disk is this full, and the app says why.
    assert_eq!(
        s.apply_share(share(1)).map(|v| error_code(&v)),
        Ok(Some(SetupErrorCode::DiskLow))
    );
    // A restart shows the same, not an empty range without an error.
    drop(s);
    let s = w.start();
    assert_eq!(
        s.prepare_node(false).map(|v| error_code(&v)),
        Ok(Some(SetupErrorCode::DiskLow))
    );
    assert_eq!(w.host.count("install_distro"), 1);
    // The user frees disk space: 60 GiB free. The share fits again and "Create my cloud" goes on.
    w.host.script().free = VecDeque::from([60 * GIB]);
    let v = s.prepare_node(true).expect("try again");
    assert_eq!(v.error, None);
    assert_eq!(v.share.expect("share").disk_max_gib, Some(60 - 36 - 4));
    let v = s.apply_share(share(1)).expect("share");
    assert_eq!((v.step, v.error), (Step::CreateOrJoin, None));
    let v = s.create_cloud().expect("create");
    assert_eq!((v.step, v.error), (Step::AddPhone, None));
    assert!(w.host.calls().contains(&"set_blobs_quota 20480".to_owned()));
}

#[test]
fn reading_the_view_never_takes_the_action_slot() {
    let w = World::new();
    let s = w.start();
    // Held as an action holds it, but with no action running: a view that probed the slot would say "busy" here,
    // and, the other way round, would make an action that starts while it probes answer `busy`.
    let slot = s.op.lock().expect("slot");
    assert!(!s.view().expect("view").busy);
    drop(slot);
    assert_eq!(s.welcome(true).expect("welcome").step, Step::Checks);
    assert!(!s.view().expect("view").busy);
}

#[test]
fn a_window_closed_while_a_ticket_is_being_made_leaves_no_ticket_open() {
    let w = World::new();
    let s = Arc::new(to_phone(&w));
    // The window closes after `pair_phone` asked the hub for the ticket and before it has stored it.
    *w.hub.close_on_create.lock().expect("lock") = Some(Arc::clone(&s));
    let v = s.pair_phone().expect("pair");
    assert_eq!(v.error, None);
    assert_eq!(v.phone.expect("phone").qr, None, "no QR code behind a closed window");
    assert!(
        w.hub.calls().contains(&"revoke_pairing_ticket pt_1".to_owned()),
        "{:?}",
        w.hub.calls()
    );
    // Nothing is left open: another close has nothing to revoke.
    let before = w.hub.calls().len();
    s.close_pairing().expect("close");
    assert_eq!(w.hub.calls().len(), before);
    // The window is opened again: a new code works as before.
    let v = s.pair_phone().expect("pair again");
    assert!(v.phone.expect("phone").qr.is_some());
}

#[path = "after_tests.rs"]
mod after;

#[path = "join_tests.rs"]
mod join;
