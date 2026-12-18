// SPDX-License-Identifier: Apache-2.0

//! The Tauri glue (feature `app`): the builder, the single-instance plugin, the main window and its navigation guard,
//! the tray, and the window's commands. Every decision is made by the plain modules of this crate; this module only
//! connects them to Tauri.
//!
//! - **Single instance** (§8.1): the plugin is registered first; a second start hands its arguments to this process,
//!   which shows its window ([`crate::launch::second_instance`]), and exits.
//! - **Tray** (§8.1, §8.4): built in Rust from [`crate::tray`]; its icon, tooltip and menu are redrawn after every
//!   state change. Closing the window hides it; the app keeps running in the tray until "Quit". Quitting does not stop
//!   the node (the scheduled task runs it, §8.5).
//! - **Window** (§8.9): created in Rust from `tauri.conf.json` (`create: false`) so that the navigation guard
//!   ([`crate::navigation`]) is installed before it loads anything; `window.open` never opens a window.
//! - **Autostart** (§8.1): the `Run` entry is reconciled with the setting at every start and on every change.
//! - **Commands** (§8.9): [`crate::commands::COMMANDS`], each validating its arguments in Rust. The `device_*` ones
//!   are the web app's transport over the app's device connection ([`crate::bridge`], T2-48).
//! - **First run** (§8.2, T2-43): [`crate::setup`]'s flow over the real WSL host (`%LOCALAPPDATA%\P2PC`), the
//!   DPAPI device key and the app's device connection to its hub ([`crate::wiring`]). Its commands run on a blocking
//!   thread; the app starts in `setup` until `setup.json` says first run has finished.
//! - **The node** (§8.4, §8.8): the controls run on [`crate::node::control::WslNode`]; a thread polls the node's
//!   status every ten seconds ([`crate::node::monitor`]) and redraws the tray when the state changed. A share
//!   change, the web app's address in Settings and "Join again" hold the same slot as a control while they run.
//! - **"Join my cloud"** (§5.4, T2-44): [`crate::invite`]'s screen, with one invite at a time served by a relay-only
//!   listener on Tauri's runtime. The invite closes with the window, on "Cancel" and when the app quits. The join runs
//!   through the first-run flow: at step 4, or forced on a joined PC whose cloud is gone or that was removed, with the
//!   app's slot held.
//! - **Updates** (§14, §9.6, T2-45): the updater plugin (used from Rust only), [`crate::update::glue`]'s checks and its
//!   background thread (automatic checks only with the user's yes), the web app's verification and the distro's
//!   upgrade, with the app in `updating` while it runs.
//! - **Uninstall** (§8.7, T2-45): `--uninstall-cleanup` starts [`crate::uninstall::glue`]'s own minimal app instead of
//!   this one. "Remove" on a joined PC whose cloud is gone (§8.8, T2-44) starts the app's uninstaller
//!   ([`crate::invite::remove`]), which asks first and then runs that cleanup, and this app quits.

use std::error::Error;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, Mutex, MutexGuard};

use tauri::image::Image;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::webview::NewWindowResponse;
use tauri::{AppHandle, Manager, RunEvent, State, Url, WebviewWindow, WebviewWindowBuilder, WindowEvent, Wry};

use p2pc_wsl::Layout;
use p2pc_wsl::runner::{Pause, ThreadPause};
use time::OffsetDateTime;

use crate::autostart::{self, AutostartError};
use crate::bridge::Bridge;
use crate::bridge::glue as bridge;
use crate::capabilities::MAIN_WINDOW;
use crate::core::{CommandError, ControlError, Core, NodeControl, StatusView, change_then_read, run_reserved};
use crate::host_report::{HaltBeforeStop, HostReporter, Reporter, SystemReading, WslSpawn};
use crate::invite::failure::JoinFailure;
use crate::invite::listener::Listener;
use crate::invite::place::{self as join_rules, Place, Start};
use crate::invite::remove::{self as removal, RemoveFailure};
use crate::invite::session::{self as join_screen, Invitation, JoinView, Joining, Offer, Settled};
use crate::keep_awake::{KeepAwake, Wish};
use crate::launch::{self, Launch, SecondInstance};
use crate::live::{MemoryUpgrade, UpgradeFacts, UpgradeOutcome, UpgradeStep};
use crate::navigation::{self, Navigation};
use crate::node::agent;
use crate::node::monitor::{Monitor, POLL_INTERVAL, TIMER_FILE};
use crate::settings::{Settings, SettingsFile, Startup, startup};
use crate::setup::flow::{Setup, SetupView, ShareRequest, WebAccessView};
use crate::setup::host::{JoinToken, SetupHost, UnavailableHost};
use crate::setup::hub::{NoDevice, OwnerDevice};
use crate::setup::record::{RecordFile, ShareRecord};
use crate::setup::starting_machine;
use crate::setup::wsl_host::{WslHost, WslHostParts, compiled_image_pin};
use crate::state::{Control, Event, Machine, Role, State as AppState, TrayColor};
use crate::tray::{self as tray_model, Effect, ICON_SIZE, MenuEntry};
use crate::update::distro::Choice;
use crate::update::glue::{self as updates, AppFacts, UpdateView, Updates, WebShown};
use crate::update::policy::InstallMoment;
use crate::update::release::Release;
use crate::wiring::{self, AppHub, AppNode};

/// The tray icon's id.
const TRAY_ID: &str = "main";

/// The `HKCU\…\Run` key of this OS.
#[cfg(windows)]
static RUN_KEY: autostart::WindowsRunKey = autostart::WindowsRunKey;
#[cfg(not(windows))]
static RUN_KEY: autostart::NoRunKey = autostart::NoRunKey;

/// The app's state, managed by Tauri.
struct Shared {
    core: Mutex<Core>,
    settings: Mutex<Settings>,
    /// `None` when the OS gives no config folder: settings then live in memory only.
    settings_file: Option<SettingsFile>,
    /// This PC's node: the controls of §8.4 run on it, and the status poll reads it.
    node: Arc<AppNode>,
    /// First run (§8.2).
    setup: Arc<Setup>,
    /// "Keep this PC awake while sharing" (§8.6): the thread that holds `SetThreadExecutionState`.
    keep_awake: KeepAwake,
    /// "Join my cloud" (§5.4): the screen, and the one invite it serves.
    joining: Arc<Joining>,
    /// The host reporter (§8.10 "WSL2"): Windows' free memory and power for the agent. Halted before every action
    /// that stops, upgrades, terminates, unregisters or uninstalls the distro, and on quit.
    reporter: Arc<HostReporter>,
}

impl Shared {
    fn core(&self) -> Result<MutexGuard<'_, Core>, CommandError> {
        self.core.lock().map_err(|_| CommandError::Internal)
    }

    fn settings(&self) -> Result<MutexGuard<'_, Settings>, CommandError> {
        self.settings.lock().map_err(|_| CommandError::Internal)
    }
}

/// Starts the app. Exit code 2 for unknown arguments, 1 if Tauri cannot start.
pub fn run() -> ExitCode {
    let args = std::env::args_os().skip(1).map(|a| a.to_string_lossy().into_owned());
    let Ok(launch) = launch::parse(args) else {
        return ExitCode::from(2);
    };
    let context = tauri::generate_context!();
    // The uninstaller's start: the cleanup's own app, outside the single-instance rule (§8.7).
    if launch == Launch::UninstallCleanup {
        return crate::uninstall::glue::run(context);
    }
    let builder = tauri::Builder::default()
        // First, so that a second start hands over and exits before anything else runs.
        .plugin(tauri_plugin_single_instance::init(|app, argv, _cwd| {
            if launch::second_instance(argv.as_slice()) == SecondInstance::ShowWindow {
                show_main(app);
            }
        }))
        // Used from Rust only (`update::glue`): the window gets none of its permissions. Its key and endpoint are
        // compiled in (`update::release`), not taken from `tauri.conf.json`.
        .plugin(tauri_plugin_updater::Builder::new().build())
        .invoke_handler(tauri::generate_handler![
            status,
            control,
            settings,
            set_autostart,
            setup_status,
            setup_welcome,
            setup_checks,
            setup_install_wsl,
            setup_download,
            setup_prepare_node,
            setup_share,
            setup_create_cloud,
            setup_pair_phone,
            setup_phone_status,
            setup_revoke_phone,
            setup_finish_phone,
            share_change,
            web_access,
            set_web_access,
            join_again,
            join_status,
            join_start,
            join_cancel,
            join_confirm,
            join_paste,
            join_start_sharing,
            start_uninstaller,
            update_status,
            update_check,
            update_install,
            web_verify,
            set_update_checks,
            distro_upgrade,
            bridge::device_open,
            bridge::device_close,
            bridge::device_connect,
            bridge::device_status_changed,
            bridge::device_request,
            bridge::device_body_chunk,
            bridge::device_body_bytes,
            bridge::device_port_open,
            bridge::device_port_read,
            bridge::device_port_write,
            bridge::device_port_shutdown,
            bridge::device_port_close,
            bridge::device_upload_start,
            bridge::device_upload_write,
            bridge::device_upload_answer,
            bridge::device_upload_abort,
            bridge::device_join,
            bridge::device_join_step,
            bridge::device_join_close
        ])
        .setup(move |app| setup(app, launch));
    let Ok(app) = builder.build(context) else {
        return ExitCode::FAILURE;
    };
    app.run(|app, event| match event {
        // Closing the window is not quitting: the app stays in the tray. Only "Quit" (an explicit exit, which has an
        // exit code) ends the process.
        RunEvent::ExitRequested { code: None, api, .. } => api.prevent_exit(),
        // Quitting closes step 5's QR screen too: its pairing ticket is revoked (§5.2), best effort, before the
        // process ends. An invite shown closes, with its listener (§5.4).
        RunEvent::Exit => {
            if let Some(shared) = app.try_state::<Shared>() {
                shared.joining.cancel();
                let _ = shared.setup.close_pairing();
                // The host reporter's child is killed and reaped, and its thread ends: no child is left behind in
                // the distro, and none starts while the process exits.
                shared.reporter.shutdown();
            }
        }
        _ => {}
    });
    ExitCode::SUCCESS
}

fn setup(app: &mut tauri::App, launch: Launch) -> Result<(), Box<dyn Error>> {
    let settings_file = app.path().app_config_dir().ok().map(|dir| SettingsFile::in_dir(&dir));
    let Startup { settings, trusted } = startup(settings_file.as_ref());
    // Only the user's own settings may change the Run entry: a damaged or unreadable file (defaults as a fallback)
    // must not undo an opt-out. Best effort: a refused registry write must not keep the app from starting; Settings
    // shows the stored choice and the next start tries again.
    if trusted {
        let _ = reconcile_autostart(settings.autostart);
    }
    let layout = Layout::from_env();
    // The app's own device connection, and the one client of this PC's hub over it: first run, the controls and the
    // template delivery share the client, and the window's transport (`device_*`) the connection. Nothing is bound or
    // dialled before the first call.
    let link = wiring::device_link(layout.as_ref());
    let hub = wiring::hub_client_over(link.clone());
    let first_run = Arc::new(build_setup(layout.clone(), &hub));
    let node = wiring::node(layout.clone(), &hub);
    // `setup` until `setup.json` says first run has finished, then `sharing` with the recorded role. The status poll
    // corrects that within its first look (a node that was stopped, removed, or lost its hub).
    let machine = first_run
        .record()
        .map(|r| starting_machine(&r))
        .unwrap_or_else(|_| Machine::new());
    app.manage(Shared {
        core: Mutex::new(Core::new(machine)),
        settings: Mutex::new(settings),
        settings_file,
        node: Arc::clone(&node),
        setup: Arc::clone(&first_run),
        keep_awake: KeepAwake::start_for_this_os(),
        joining: Arc::new(Joining::default()),
        reporter: Arc::new(start_host_reporter(app.handle(), Arc::clone(&node))),
    });
    app.manage(Updates::new(app.handle(), hub, first_run));
    app.manage(Bridge::new(link));
    updates::spawn_background(app.handle().clone(), app_facts, |app| {
        let app = app.clone();
        tauri::async_runtime::block_on(async move {
            let _ = upgrade_distro(&app).await;
        });
    });
    let window = build_main_window(app.handle())?;
    build_tray(app.handle())?;
    sync_keep_awake(app.handle());
    let timer_file = layout.map(|l| l.root().join(TIMER_FILE));
    spawn_status_poll(app.handle().clone(), node, timer_file);
    if launch == Launch::Window {
        window.show()?;
        window.set_focus()?;
    }
    Ok(())
}

// --- First run ---

/// First run over this PC: the real WSL host under `%LOCALAPPDATA%\P2PC`, or, without it (not Windows) or without an
/// HTTP client, a host that refuses every action. The hub API is the app's device connection to its hub, and the
/// release values are the ones compiled into this build (the web app's origin and the relay lists, §10.2).
fn build_setup(layout: Option<Layout>, hub: &Arc<AppHub>) -> Setup {
    let file = layout.as_ref().map(|l| RecordFile::in_dir(l.root()));
    let device = owner_device(layout.as_ref());
    let host: Arc<dyn SetupHost> = match (layout, p2pc_wsl::image::HttpFetcher::new()) {
        (Some(layout), Ok(fetch)) => Arc::new(WslHost::new(WslHostParts {
            runner: p2pc_wsl::runner::SystemRunner,
            pause: p2pc_wsl::runner::ThreadPause,
            fetch: Box::new(fetch),
            run_once: Box::new(RUN_ONCE_KEY),
            layout,
            pin: compiled_image_pin(),
            exe: std::env::current_exe().ok(),
            system_root: std::env::var_os("SystemRoot")
                .filter(|v| !v.is_empty())
                .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from),
        })),
        _ => Arc::new(UnavailableHost),
    };
    Setup::load(host, wiring::first_run_hub(hub), device, file).with_release(Release::compiled())
}

// --- The node's status (§8.4, §8.8) ---

/// The host reporter's thread (§8.10 "WSL2"). It asks the app's state at every step whether it may run
/// ([`Core::reporter_allowed`]): before `Shared` is managed, and with a poisoned lock, it may not.
fn start_host_reporter(app: &AppHandle, node: Arc<AppNode>) -> HostReporter {
    let reporter = Reporter::new(
        WslSpawn,
        SystemReading,
        move || node.distro_running(),
        |line: &str| eprintln!("p2pc: {line}"),
    );
    let app = app.clone();
    let gate = move || {
        app.try_state::<Shared>()
            .and_then(|shared| shared.core.lock().ok().map(|core| core.reporter_allowed()))
            .unwrap_or(false)
    };
    HostReporter::start(reporter, gate, || ThreadPause.now())
}

/// The status poll: every ten seconds, what the node reports enters the state machine ([`crate::node::monitor`]).
/// The tray (and with it keep-awake) follows when something changed; the window sees it in its next `status`.
fn spawn_status_poll(app: AppHandle, node: Arc<AppNode>, timer_file: Option<PathBuf>) {
    std::thread::spawn(move || {
        let mut monitor = Monitor::new(timer_file);
        let mut upgrade = MemoryUpgrade::default();
        loop {
            if let Some(shared) = app.try_state::<Shared>() {
                // The monitor stops the node itself when the cloud is gone: the host reporter's child goes first.
                let probe = HaltBeforeStop {
                    probe: node.as_ref(),
                    reporter: shared.reporter.as_ref(),
                };
                if monitor.tick(&shared.core, &probe, ThreadPause.now()) {
                    refresh_tray(&app);
                }
                upgrade_memory_mode(&app, &shared, &mut upgrade);
            }
            std::thread::sleep(POLL_INTERVAL);
        }
    });
}

/// The one-time switch of §8.10 "Desktop app": a PC set up before live capacity gets "Only use memory this PC is not
/// using" once, after a look that read the status of an agent with it now ([`MemoryUpgrade`] decides). It holds the
/// app's slot while `share set` runs. A refused command is tried again at the next start of the app; a busy slot, a
/// state that does not permit it, or a status that is no longer fresh waits for a later look.
fn upgrade_memory_mode(app: &AppHandle, shared: &Shared, upgrade: &mut MemoryUpgrade) {
    let done = shared.settings.lock().map_or(true, |s| s.memory_available_set);
    let record = shared.setup.record().ok();
    // What the last look read, under one lock: `live` counts only when that look read the status now.
    let (live, fresh) = shared
        .core
        .lock()
        .map_or((None, false), |core| (core.live().cloned(), core.status_read()));
    let facts = UpgradeFacts {
        done,
        finished: record.as_ref().is_some_and(|r| r.finished().is_some()),
        recorded: record
            .as_ref()
            .and_then(|r| r.share)
            .and_then(|share| share.memory_mode),
        live: live.as_ref(),
        fresh,
    };
    match upgrade.step(facts) {
        UpgradeStep::Nothing => {}
        UpgradeStep::Record => {
            let _ = save_setting(app, |s| s.memory_available_set = true);
        }
        UpgradeStep::Run => {
            let setup = Arc::clone(&shared.setup);
            let ran = run_reserved(&shared.core, node_runs, || {
                // Asked again with the slot held: a look between the two reads may have found the distro stopped.
                if !shared.core.lock().is_ok_and(|core| core.status_read()) {
                    return (Err(CommandError::NotAllowed), None);
                }
                (setup.switch_to_available_memory(), None)
            });
            match upgrade.settle(ran) {
                UpgradeOutcome::Done => {
                    eprintln!("p2pc: memory: now only the memory this PC is not using is offered");
                    let _ = save_setting(app, |s| s.memory_available_set = true);
                }
                UpgradeOutcome::Failed => {
                    eprintln!("p2pc: memory: the switch to available memory failed; trying again at the next start");
                }
                UpgradeOutcome::TryLater => {}
            }
        }
    }
}

/// The `HKCU\…\RunOnce` key of this OS (first-run step 2a).
#[cfg(windows)]
const RUN_ONCE_KEY: autostart::WindowsRunOnceKey = autostart::WindowsRunOnceKey;
#[cfg(not(windows))]
const RUN_ONCE_KEY: autostart::NoRunKey = autostart::NoRunKey;

/// The app's device key, DPAPI-protected in `%LOCALAPPDATA%\P2PC\device.key` (§8.9).
#[cfg(windows)]
fn owner_device(layout: Option<&Layout>) -> Arc<dyn OwnerDevice> {
    use crate::keystore::{DEVICE_KEY_FILE, Dpapi, FileKeyStore};
    use crate::setup::hub::StoredDevice;
    match layout {
        Some(l) => Arc::new(StoredDevice::new(FileKeyStore::new(
            l.root().join(DEVICE_KEY_FILE),
            Dpapi,
        ))),
        None => Arc::new(NoDevice),
    }
}

#[cfg(not(windows))]
fn owner_device(_: Option<&Layout>) -> Arc<dyn OwnerDevice> {
    Arc::new(NoDevice)
}

fn reconcile_autostart(enabled: bool) -> Result<(), AutostartError> {
    let exe = std::env::current_exe().map_err(|_| AutostartError::UnusablePath)?;
    autostart::reconcile(&RUN_KEY, enabled, &exe).map(|_| ())
}

// --- Window ---

fn build_main_window(app: &AppHandle) -> Result<WebviewWindow, Box<dyn Error>> {
    let config = app
        .config()
        .app
        .windows
        .iter()
        .find(|w| w.label == MAIN_WINDOW)
        .cloned()
        .ok_or("tauri.conf.json has no main window")?;
    let window = WebviewWindowBuilder::from_config(app, &config)?
        .on_navigation(|url| match navigation::decide(url) {
            Navigation::Allow => true,
            Navigation::OpenInBrowser => {
                open_in_browser(url);
                false
            }
            Navigation::Deny => false,
        })
        .on_new_window(|url, _features| {
            if navigation::decide(&url) == Navigation::OpenInBrowser {
                open_in_browser(&url);
            }
            NewWindowResponse::Deny
        })
        .build()?;
    let to_hide = window.clone();
    window.on_window_event(move |event| {
        if let WindowEvent::CloseRequested { api, .. } = event {
            api.prevent_close();
            let _ = to_hide.hide();
            // The QR screen of first-run step 5 closes with the window: its pairing ticket is revoked (§5.2), off the
            // UI thread, best effort. So does an invite of "Join my cloud", with its listener (§5.4); a join that
            // runs goes on.
            if let Some(shared) = to_hide.app_handle().try_state::<Shared>() {
                shared.joining.cancel();
                let setup = Arc::clone(&shared.setup);
                tauri::async_runtime::spawn_blocking(move || {
                    let _ = setup.close_pairing();
                });
            }
        }
    });
    Ok(window)
}

/// Opens a web link in the system browser. Only URLs [`navigation::decide`] classified as web links reach here. The
/// opener plugin is used from Rust only: it is not registered with the webview, which gets none of its commands.
fn open_in_browser(url: &Url) {
    let _ = tauri_plugin_opener::open_url(url.as_str(), None::<&str>);
}

fn show_main(app: &AppHandle) {
    if let Some(window) = app.get_webview_window(MAIN_WINDOW) {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

// --- Tray ---

fn current_machine(app: &AppHandle) -> Machine {
    let Some(shared) = app.try_state::<Shared>() else {
        return Machine::new();
    };
    match shared.core.lock() {
        Ok(core) => core.machine().clone(),
        Err(_) => Machine::new(),
    }
}

/// What the tray shows: the machine, and the words and colour of the shown state (`paused` with "On battery" while
/// only the agent's battery pause holds, §8.10).
struct TrayView {
    machine: Machine,
    label: &'static str,
    color: TrayColor,
}

fn current_tray(app: &AppHandle) -> TrayView {
    let core = app
        .try_state::<Shared>()
        .and_then(|shared| shared.core.lock().ok().map(|c| c.clone()));
    let core = core.unwrap_or_default();
    TrayView {
        machine: core.machine().clone(),
        label: core.shown_label(),
        color: core.shown_state().tray_color(),
    }
}

fn tray_icon(view: &TrayView) -> Image<'static> {
    Image::new_owned(tray_model::icon_rgba(view.color), ICON_SIZE, ICON_SIZE)
}

fn build_menu(app: &AppHandle, view: &TrayView) -> tauri::Result<Menu<Wry>> {
    let menu = Menu::new(app)?;
    for entry in tray_model::menu(&view.machine, view.label) {
        match entry {
            MenuEntry::Text(text) => menu.append(&MenuItem::new(app, text, false, None::<&str>)?)?,
            MenuEntry::Separator => menu.append(&PredefinedMenuItem::separator(app)?)?,
            MenuEntry::Item { action, label } => {
                menu.append(&MenuItem::with_id(app, action.id(), label, true, None::<&str>)?)?
            }
        }
    }
    Ok(menu)
}

fn build_tray(app: &AppHandle) -> tauri::Result<()> {
    let view = current_tray(app);
    let menu = build_menu(app, &view)?;
    TrayIconBuilder::with_id(TRAY_ID)
        .icon(tray_icon(&view))
        .tooltip(tray_model::tooltip(view.label))
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| on_menu(app, event.id().as_ref()))
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main(tray.app_handle());
            }
        })
        .build(app)?;
    Ok(())
}

/// Tells the keep-awake thread what is wanted now: the setting and the state. Called after anything that changes either
/// (the tray is redrawn at the same times). A poisoned lock holds nothing.
fn sync_keep_awake(app: &AppHandle) {
    let Some(shared) = app.try_state::<Shared>() else {
        return;
    };
    let enabled = shared.settings.lock().is_ok_and(|s| s.keep_awake);
    let state = shared
        .core
        .lock()
        .map_or(Machine::new().state(), |c| c.machine().state());
    shared.keep_awake.update(Wish { enabled, state });
}

fn refresh_tray(app: &AppHandle) {
    sync_keep_awake(app);
    // The host reporter looks at the state again now, rather than at its next sample.
    if let Some(shared) = app.try_state::<Shared>() {
        shared.reporter.wake();
    }
    let view = current_tray(app);
    let Some(tray) = app.tray_by_id(TRAY_ID) else {
        return;
    };
    let _ = tray.set_icon(Some(tray_icon(&view)));
    let _ = tray.set_tooltip(Some(tray_model::tooltip(view.label)));
    if let Ok(menu) = build_menu(app, &view) {
        let _ = tray.set_menu(Some(menu));
    }
}

fn on_menu(app: &AppHandle, id: &str) {
    match tray_model::on_menu(&current_machine(app), id) {
        Effect::ShowWindow => show_main(app),
        Effect::Confirm(control) => {
            // The window asks on its next `status` (it refreshes when it gets the focus).
            if let Some(shared) = app.try_state::<Shared>()
                && let Ok(mut core) = shared.core.lock()
            {
                core.ask_confirmation(control);
            }
            show_main(app);
        }
        Effect::Quit => app.exit(0),
        Effect::RunControl(control) => {
            let app = app.clone();
            tauri::async_runtime::spawn(async move {
                // The outcome shows in the tray (redrawn either way) and in the window's next `status`.
                let _ = run_control(&app, control.as_str()).await;
            });
        }
        Effect::Nothing => {}
    }
}

// --- Commands (crate::commands::COMMANDS) ---

/// Runs a control: validate and reserve under the lock, run the node action on a blocking thread without it, then
/// apply the transition under the lock (see [`Core`]).
async fn run_control(app: &AppHandle, name: &str) -> Result<StatusView, CommandError> {
    let shared = app.state::<Shared>();
    let ticket = shared.core()?.begin(name)?;
    let (control, role) = (ticket.control(), ticket.role());
    let node = Arc::clone(&shared.node);
    let reporter = Arc::clone(&shared.reporter);
    // The slot is held now (the reporter's gate is closed): its child is killed and reaped before the node is
    // stopped, paused or started, and none starts again before the control has finished.
    let outcome = tauri::async_runtime::spawn_blocking(move || {
        reporter.halt();
        node.run(control, role)
    })
    .await
    .unwrap_or(Err(ControlError::Failed));
    let view = shared.core()?.finish(ticket, outcome);
    refresh_tray(app);
    view
}

#[tauri::command]
fn status(shared: State<'_, Shared>) -> Result<StatusView, CommandError> {
    Ok(shared.core()?.take_status())
}

#[tauri::command]
async fn control(app: AppHandle, name: String) -> Result<StatusView, CommandError> {
    run_control(&app, &name).await
}

#[tauri::command]
fn settings(shared: State<'_, Shared>) -> Result<Settings, CommandError> {
    Ok(shared.settings()?.clone())
}

/// Async, with the registry write and the file's `fsync` on a blocking thread: a sync command would run them on the
/// main (UI) thread.
#[tauri::command]
async fn set_autostart(app: AppHandle, enabled: bool) -> Result<Settings, CommandError> {
    tauri::async_runtime::spawn_blocking(move || apply_autostart(&app, enabled))
        .await
        .unwrap_or(Err(CommandError::Failed))
}

/// Writes the `Run` entry, then the settings file. The settings lock is held throughout, so two toggles never
/// interleave.
fn apply_autostart(app: &AppHandle, enabled: bool) -> Result<Settings, CommandError> {
    let shared = app.state::<Shared>();
    let mut current = shared.settings()?;
    reconcile_autostart(enabled).map_err(|e| match e {
        AutostartError::Unsupported => CommandError::NotAvailable,
        AutostartError::UnusablePath | AutostartError::Registry(_) => CommandError::Failed,
    })?;
    let mut next = current.clone();
    next.autostart = enabled;
    if let Some(file) = &shared.settings_file {
        file.save(&next).map_err(|_| CommandError::Failed)?;
    }
    *current = next.clone();
    Ok(next)
}

/// Changes one setting and writes the file, under the settings lock (as [`apply_autostart`]).
fn save_setting(app: &AppHandle, change: impl FnOnce(&mut Settings)) -> Result<Settings, CommandError> {
    let shared = app.state::<Shared>();
    let mut current = shared.settings()?;
    let mut next = current.clone();
    change(&mut next);
    if let Some(file) = &shared.settings_file {
        file.save(&next).map_err(|_| CommandError::Failed)?;
    }
    *current = next.clone();
    Ok(next)
}

// --- First-run commands (§8.2). Every one but `setup_status` waits for `wsl.exe` or the hub: a blocking thread. ---

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, CommandError> + Send + 'static,
) -> Result<T, CommandError> {
    tauri::async_runtime::spawn_blocking(work)
        .await
        .unwrap_or(Err(CommandError::Failed))
}

fn first_run(app: &AppHandle) -> Arc<Setup> {
    Arc::clone(&app.state::<Shared>().setup)
}

#[tauri::command]
fn setup_status(shared: State<'_, Shared>) -> Result<SetupView, CommandError> {
    shared.setup.view()
}

#[tauri::command(rename_all = "snake_case")]
async fn setup_welcome(app: AppHandle, update_checks: bool) -> Result<SetupView, CommandError> {
    let s = first_run(&app);
    let view = blocking(move || s.welcome(update_checks)).await?;
    // Settings shows the same toggle (§8.2 step 1). `setup.json` already holds the choice; a settings file that
    // cannot be written keeps it in memory until the next change.
    let app2 = app.clone();
    let _ = blocking(move || save_setting(&app2, |s| s.update_checks = Some(update_checks))).await;
    Ok(view)
}

#[tauri::command]
async fn setup_checks(app: AppHandle) -> Result<SetupView, CommandError> {
    let s = first_run(&app);
    blocking(move || s.run_checks()).await
}

#[tauri::command]
async fn setup_install_wsl(app: AppHandle) -> Result<SetupView, CommandError> {
    let s = first_run(&app);
    blocking(move || s.install_wsl()).await
}

/// `retry` is the user's "Try again": only then is an image that failed its hash check downloaded again (§8.8).
#[tauri::command]
async fn setup_download(app: AppHandle, retry: bool) -> Result<SetupView, CommandError> {
    let s = first_run(&app);
    blocking(move || s.download_image(retry)).await
}

/// `retry` as for `setup_download`.
#[tauri::command]
async fn setup_prepare_node(app: AppHandle, retry: bool) -> Result<SetupView, CommandError> {
    let s = first_run(&app);
    blocking(move || s.prepare_node(retry)).await
}

#[tauri::command(rename_all = "snake_case")]
async fn setup_share(app: AppHandle, request: ShareRequest, keep_awake: bool) -> Result<SetupView, CommandError> {
    let s = first_run(&app);
    let view = blocking(move || s.apply_share(request)).await?;
    if view.error.is_none() {
        let app2 = app.clone();
        let _ = blocking(move || save_setting(&app2, |s| s.keep_awake = keep_awake)).await;
        sync_keep_awake(&app);
    }
    Ok(view)
}

#[tauri::command]
async fn setup_create_cloud(app: AppHandle) -> Result<SetupView, CommandError> {
    let s = first_run(&app);
    blocking(move || s.create_cloud()).await
}

#[tauri::command]
async fn setup_pair_phone(app: AppHandle) -> Result<SetupView, CommandError> {
    let s = first_run(&app);
    blocking(move || s.pair_phone()).await
}

#[tauri::command]
async fn setup_phone_status(app: AppHandle) -> Result<SetupView, CommandError> {
    let s = first_run(&app);
    blocking(move || s.phone_status()).await
}

/// Step 5's "Not you? Revoke" (§5.3 step 5), for a phone that step 5 shows.
#[tauri::command(rename_all = "snake_case")]
async fn setup_revoke_phone(app: AppHandle, device_id: String) -> Result<SetupView, CommandError> {
    let s = first_run(&app);
    blocking(move || s.revoke_phone(&device_id)).await
}

/// Ends step 5; when first run has finished, the app leaves `setup` for `sharing` (§8.4 "setup done").
#[tauri::command]
async fn setup_finish_phone(app: AppHandle) -> Result<SetupView, CommandError> {
    let s = first_run(&app);
    let (view, role) = blocking(move || s.finish_phone()).await?;
    if let Some(role) = role {
        {
            let shared = app.state::<Shared>();
            let mut core = shared.core()?;
            let _ = core.apply(Event::SetupDone(role));
        }
        refresh_tray(&app);
    }
    Ok(view)
}

// --- After first run: the share, the web app's address and "Join again" (§8.4, §8.8, §9.6) ---

/// The node is meant to run: `sharing` or `paused` (§8.4).
fn node_runs(machine: &Machine) -> bool {
    matches!(machine.state(), AppState::Sharing | AppState::Paused)
}

/// The hub PC, with its cloud on.
fn hub_runs(machine: &Machine) -> bool {
    machine.role() == Some(Role::Hub) && node_runs(machine)
}

/// The hub PC whose own node was removed from the cloud (§8.8 `node_removed`).
fn hub_node_removed(machine: &Machine) -> bool {
    hub_runs(machine) && machine.node_removed()
}

/// Runs an action of the first-run flow that changes the node after first run. The app's slot is held while it runs,
/// so no control and no look of the status poll runs beside it; `done` is applied to the state when it succeeded.
/// On a blocking thread: it waits for `wsl.exe` or the hub.
async fn reserved<T: Send + 'static>(
    app: &AppHandle,
    permitted: fn(&Machine) -> bool,
    done: Option<Event>,
    work: impl FnOnce(&Setup) -> Result<T, CommandError> + Send + 'static,
) -> Result<T, CommandError> {
    let app2 = app.clone();
    let outcome = blocking(move || {
        let shared = app2.state::<Shared>();
        let setup = Arc::clone(&shared.setup);
        run_reserved(&shared.core, permitted, || {
            // A share change, the web app's address (it restarts the node) and "Join again" (it restarts it too):
            // no host reporter while they run.
            shared.reporter.halt();
            let result = work(&setup);
            let event = result.is_ok().then_some(done).flatten();
            (result, event)
        })?
    })
    .await;
    refresh_tray(app);
    outcome
}

/// A share change (§8.4): `p2pc-agent share set` with the new values. The window reads the limits and the share in
/// force from `setup_status`.
#[tauri::command]
async fn share_change(app: AppHandle, request: ShareRequest) -> Result<ShareRecord, CommandError> {
    // The switches of §8.10 go only to an agent whose status has live capacity now (its image may be older or newer
    // than first run's).
    let live_capacity = app.state::<Shared>().core()?.live().is_some();
    let app2 = app.clone();
    let changed = blocking(move || {
        let shared = app2.state::<Shared>();
        // The window shows the switches as the agent has them: its status is read again at once, not at the next
        // poll, and with the slot still held, so that no stop comes between `share set` and the read.
        change_then_read(
            &shared.core,
            node_runs,
            || {
                shared.reporter.halt();
                shared.setup.change_share(request, live_capacity)
            },
            || agent::read_status(shared.node.host()).map(|status| status.live),
        )?
    })
    .await;
    refresh_tray(&app);
    changed
}

/// Settings on the hub PC: the web app's address that pairing QR codes point to, and the hub's relays (§9.6 item 3).
#[tauri::command]
fn web_access(shared: State<'_, Shared>) -> Result<WebAccessView, CommandError> {
    shared.setup.web_access()
}

/// Settings on the hub PC: a new address and relay list. The node restarts, so that the hub reads them.
#[tauri::command]
async fn set_web_access(app: AppHandle, origin: String, relays: Vec<String>) -> Result<WebAccessView, CommandError> {
    reserved(&app, hub_runs, None, move |s| s.change_web_access(&origin, &relays)).await
}

/// "Join again" on the hub PC (§8.8 `node_removed`): this PC's node joins its own hub again.
#[tauri::command]
async fn join_again(app: AppHandle) -> Result<StatusView, CommandError> {
    reserved(&app, hub_node_removed, Some(Event::NodeRejoined), |s| s.rejoin()).await?;
    let shared = app.state::<Shared>();
    let status = shared.core()?.take_status();
    Ok(status)
}

// --- "Join my cloud" (§5.4, T2-44): the invite, the join and the node's start ---

fn joining(app: &AppHandle) -> Arc<Joining> {
    Arc::clone(&app.state::<Shared>().joining)
}

/// Where a join may run now ([`crate::invite::place`]).
fn join_place(app: &AppHandle) -> Option<Place> {
    let record = app.state::<Shared>().setup.record().ok()?;
    join_rules::place(&current_machine(app), &record)
}

/// How the node of a PC that has just joined starts now ([`crate::invite::place`]).
fn joined_start(app: &AppHandle) -> Option<Start> {
    let record = app.state::<Shared>().setup.record().ok()?;
    join_rules::start(&current_machine(app), &record)
}

/// A new invite: the agent's NodeId, read in the distro on a blocking thread, and a relay-only listener on Tauri's
/// runtime.
async fn make_invite(node: Arc<AppNode>) -> Result<(Invitation, Listener), JoinFailure> {
    let offer = Offer::of_release(&Release::compiled())?;
    let agent = tauri::async_runtime::spawn_blocking(move || join_screen::agent_node_id(node.host()))
        .await
        .unwrap_or(Err(JoinFailure::AgentUnreadable))?;
    let runtime = tauri::async_runtime::handle();
    join_screen::open(agent, &offer, runtime.inner()).await
}

/// The join itself: first run's at step 4, or a forced one on a joined PC whose cloud is gone or that was removed,
/// with the app's slot held and the error cleared once it succeeded (the PC is then `stopped`, §8.4).
async fn join_with(app: &AppHandle, place: Place, token: JoinToken) -> Result<(), JoinFailure> {
    let setup = first_run(app);
    match place {
        Place::FirstRun => tauri::async_runtime::spawn_blocking(move || setup.join_cloud(&token))
            .await
            .unwrap_or(Err(JoinFailure::JoinFailed)),
        Place::Again => {
            let app2 = app.clone();
            let outcome = tauri::async_runtime::spawn_blocking(move || {
                let shared = app2.state::<Shared>();
                run_reserved(&shared.core, join_rules::joins_again, || {
                    shared.reporter.halt();
                    let joined = setup.rejoin_cloud(&token);
                    let event = joined.is_ok().then_some(Event::FaultCleared);
                    (joined, event)
                })
            })
            .await;
            refresh_tray(app);
            match outcome {
                Ok(Ok(joined)) => joined,
                Ok(Err(_)) => Err(JoinFailure::NotAllowed),
                Err(_) => Err(JoinFailure::JoinFailed),
            }
        }
    }
}

/// Starts the node of a PC that has just joined: first run's last step, after which the app leaves `setup` for
/// `sharing` (§8.4 "setup done"), or "Start sharing" from `stopped`.
async fn start_joined(app: &AppHandle, start: Start) -> Result<(), JoinFailure> {
    match start {
        Start::FirstRun => {
            let setup = first_run(app);
            tauri::async_runtime::spawn_blocking(move || setup.start_joined_node())
                .await
                .unwrap_or(Err(JoinFailure::NotStarted))?;
            {
                let shared = app.state::<Shared>();
                if let Ok(mut core) = shared.core() {
                    let _ = core.apply(Event::SetupDone(Role::Joined));
                }
            }
            refresh_tray(app);
            Ok(())
        }
        Start::Control => run_control(app, Control::Start.as_str())
            .await
            .map(|_| ())
            .map_err(|_| JoinFailure::NotStarted),
    }
}

/// The "Join my cloud" screen.
#[tauri::command]
fn join_status(shared: State<'_, Shared>) -> JoinView {
    shared.joining.view()
}

/// "Join my cloud" (first-run step 4), or "Join another cloud" (§8.8): a new invite, shown as a QR code and served by a
/// relay-only listener until it is used, expires or is cancelled (§5.4 steps 1-2).
#[tauri::command]
async fn join_start(app: AppHandle) -> Result<JoinView, CommandError> {
    if join_place(&app).is_none() {
        return Err(CommandError::NotAllowed);
    }
    let joining = joining(&app);
    let ticket = joining.begin().map_err(|_| CommandError::Busy)?;
    let node = Arc::clone(&app.state::<Shared>().node);
    match make_invite(node).await {
        Ok((invitation, listener)) => {
            joining.show(ticket, invitation, Box::new(listener));
        }
        Err(failure) => joining.not_made(ticket, failure),
    }
    Ok(joining.view())
}

/// "Cancel": the invite closes, with its listener.
#[tauri::command]
fn join_cancel(shared: State<'_, Shared>) -> JoinView {
    shared.joining.cancel();
    shared.joining.view()
}

/// "Join", once the hub phrase is shown (§5.4 step 8): the agent joins with the phone's join token through stdin, the
/// listener closes, and the node starts. The owner approved this PC on the hub PC before the phone got the token.
#[tauri::command]
async fn join_confirm(app: AppHandle) -> Result<JoinView, CommandError> {
    let place = join_place(&app).ok_or(CommandError::NotAllowed)?;
    let joining = joining(&app);
    let token = joining.take_token().map_err(|_| CommandError::NotAllowed)?;
    let settled = match join_with(&app, place, token).await {
        Err(failure) => Settled::Failed(failure),
        Ok(()) => match joined_start(&app) {
            Some(start) => match start_joined(&app, start).await {
                Ok(()) => Settled::Done,
                Err(_) => Settled::NotStarted,
            },
            None => Settled::NotStarted,
        },
    };
    joining.settle(settled);
    Ok(joining.view())
}

/// "Paste invite" (§5.4 "Fallback: invite text"): the agent joins with the pasted join token through stdin, never on
/// a command line. The node waits for "Start sharing", and its node phrase is shown (§5.5).
#[tauri::command]
async fn join_paste(app: AppHandle, invite: String) -> Result<JoinView, CommandError> {
    let place = join_place(&app).ok_or(CommandError::NotAllowed)?;
    let joining = joining(&app);
    let Ok(token) = joining.paste(&invite, OffsetDateTime::now_utc()) else {
        return Ok(joining.view());
    };
    let settled = match join_with(&app, place, token).await {
        Err(failure) => Settled::Failed(failure),
        Ok(()) => {
            let node = Arc::clone(&app.state::<Shared>().node);
            let read = tauri::async_runtime::spawn_blocking(move || join_screen::agent_node_id(node.host()).ok())
                .await
                .ok()
                .flatten();
            Settled::Joined { node: read }
        }
    };
    joining.settle(settled);
    Ok(joining.view())
}

/// "Start sharing" after a pasted invite joined this PC: the owner confirms that its node may take leases (§5.4
/// "Fallback"), or tries again after the node did not start.
#[tauri::command]
async fn join_start_sharing(app: AppHandle) -> Result<JoinView, CommandError> {
    let start = joined_start(&app).ok_or(CommandError::NotAllowed)?;
    let joining = joining(&app);
    joining.start_sharing().map_err(|_| CommandError::NotAllowed)?;
    let settled = match start_joined(&app, start).await {
        Ok(()) => Settled::Done,
        Err(failure) => Settled::Failed(failure),
    };
    joining.settle(settled);
    Ok(joining.view())
}

/// "Remove" on a joined PC whose cloud is gone (§8.8 `hub_gone`): the app starts its uninstaller, which asks first and
/// then runs the cleanup (§8.7), and quits, so that the uninstaller does not have to close it. The slot is held while
/// it starts, so that it never starts during a join or a control.
#[tauri::command]
fn start_uninstaller(app: AppHandle, shared: State<'_, Shared>) -> Result<(), CommandError> {
    let started = run_reserved(&shared.core, join_rules::removes, || {
        // The uninstaller stops and unregisters the distro: the host reporter's child is gone before it starts.
        shared.reporter.halt();
        let started = std::env::current_exe()
            .map_err(|_| RemoveFailure::NotStarted)
            .and_then(|exe| removal::start_uninstaller(&exe))
            .map(|_process| ());
        // Started: the app quits, and the reporter ends for good while the slot still keeps its gate closed. Not
        // started: the app goes on, with its reporter.
        if started.is_ok() {
            shared.reporter.shutdown();
        }
        (started, None)
    })?;
    match started {
        Ok(()) => {
            app.exit(0);
            Ok(())
        }
        Err(RemoveFailure::NoUninstaller) => Err(CommandError::NotAvailable),
        Err(RemoveFailure::NotStarted) => Err(CommandError::Failed),
    }
}

// --- Updates (§14, §9.6) ---

/// What the update glue asks of the app's state.
fn app_facts(app: &AppHandle) -> AppFacts {
    let Some(shared) = app.try_state::<Shared>() else {
        return AppFacts {
            update_checks: None,
            in_first_run: true,
            role: None,
            state: AppState::Setup,
        };
    };
    let machine = current_machine(app);
    AppFacts {
        update_checks: shared.settings.lock().ok().and_then(|s| s.update_checks),
        in_first_run: machine.state() == AppState::Setup,
        role: machine.role(),
        state: machine.state(),
    }
}

/// The distro's upgrade with the app in `updating` (§8.4, §14.2), then back where it was.
async fn upgrade_distro(app: &AppHandle) -> Result<(), CommandError> {
    {
        let shared = app.state::<Shared>();
        shared
            .core()?
            .apply(Event::UpdateStarted)
            .map_err(|_| CommandError::NotAllowed)?;
    }
    refresh_tray(app);
    // `updating` closes the host reporter's gate; its child is killed and reaped before the distro is touched.
    let reporter = Arc::clone(&app.state::<Shared>().reporter);
    let _ = tauri::async_runtime::spawn_blocking(move || reporter.halt()).await;
    let outcome = updates::run_distro_upgrade(app).await;
    {
        let shared = app.state::<Shared>();
        let _ = shared.core()?.apply(Event::UpdateFinished);
    }
    refresh_tray(app);
    outcome
}

#[tauri::command]
fn update_status(app: AppHandle) -> Result<UpdateView, CommandError> {
    app.state::<Updates>().view(app_facts(&app).update_checks)
}

/// "Check for updates" (Settings and tray): the only way the app contacts the endpoint without the user's yes.
#[tauri::command]
async fn update_check(app: AppHandle) -> Result<UpdateView, CommandError> {
    let facts = app_facts(&app);
    updates::check_now(&app, facts, false).await?;
    app.state::<Updates>().view(facts.update_checks)
}

/// "Install now": the user agreed (never in first run).
#[tauri::command]
async fn update_install(app: AppHandle) -> Result<bool, CommandError> {
    updates::install(&app, InstallMoment::UserAgreed, app_facts(&app).in_first_run).await
}

/// "Verify web app" (Settings).
#[tauri::command]
async fn web_verify(app: AppHandle) -> Result<WebShown, CommandError> {
    updates::verify_web(&app).await
}

/// Settings' "Check for updates and verify the web app automatically" (§8.2 step 1, hard rule 6).
#[tauri::command]
async fn set_update_checks(app: AppHandle, enabled: bool) -> Result<Settings, CommandError> {
    blocking(move || save_setting(&app, |s| s.update_checks = Some(enabled))).await
}

/// The answer to "Update now", "Tonight at 03:00" or "Later" (§14.2).
#[tauri::command]
async fn distro_upgrade(app: AppHandle, choice: String) -> Result<UpdateView, CommandError> {
    let choice = match choice.as_str() {
        "now" => Choice::Now,
        "tonight" => Choice::Tonight,
        "later" => Choice::Later,
        _ => return Err(CommandError::InvalidArgument),
    };
    if updates::choose_distro_upgrade(&app, choice).await? {
        upgrade_distro(&app).await?;
    }
    app.state::<Updates>().view(app_facts(&app).update_checks)
}
