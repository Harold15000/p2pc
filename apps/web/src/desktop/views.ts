// SPDX-License-Identifier: Apache-2.0
//
// What the desktop app's own commands answer, as the app serializes it (apps/desktop/src-tauri/src: core.rs,
// setup/flow.rs, setup/errors.rs, settings.rs, update/glue.rs, uninstall/mod.rs). The window and the app are one build:
// this bundle is the app's `frontendDist`. Every decision is made in Rust; the pages show these views and send the
// user's choices back.

/** The states of §8.4. */
export type AppState = "setup" | "sharing" | "paused" | "stopped" | "updating" | "attention";

export type TrayColor = "grey" | "green" | "yellow" | "blue" | "red";

export type Role = "hub" | "joined";

/** The §8.8 errors that put the app in `attention`. */
export type AttentionCode = "distro_unhealthy" | "hub_unreachable" | "hub_gone" | "node_removed";

/** The controls of §8.4, by the name the `control` command takes. */
export type ControlId = "pause" | "resume" | "stop_sharing" | "stop_sharing_this_pc" | "turn_off_cloud" | "start";

export interface ControlView {
  id: ControlId;
  /** The spec's words for it on this PC. */
  label: string;
  /** Whether the window confirms it first (§8.4). */
  confirm: boolean;
}

/** `join_pending` (§8.8): the node waits to be approved on the hub PC. */
export interface JoinPending {
  message: string;
  /** The node phrase to compare on the hub PC (§5.5), when the node says it. */
  node_phrase: string | null;
}

/** "Only use memory this PC is not using" (§8.10): `available` follows the free memory, `fixed` offers the figure. */
export type MemoryMode = "available" | "fixed";

/** "Share on battery" (§8.10): `pause` (off, the default) or `run` (on). */
export type OnBattery = "pause" | "run";

/** Live capacity as the node's agent says it (live.rs `LiveView`). `null` on an agent from before §8.10. */
export interface LiveView {
  /** The switches' values in force. */
  memory_mode: MemoryMode;
  on_battery: OnBattery;
  /** "Offering 6.5 GiB of memory now (of at most 12 GiB): …", in `available` mode with the figures only. */
  offer: string | null;
  /** The host report is stale: the app must keep running for P2PC to follow this PC's free memory. */
  follow_note: string | null;
}

/** The `status` command's answer (core.rs `StatusView`). */
export interface StatusView {
  state: AppState;
  label: string;
  tray: TrayColor;
  role: Role | null;
  attention: AttentionCode | null;
  controls: ControlView[];
  /** The §8.6 sentence, on the hub PC. */
  hub_notice: string | null;
  /** Hub PC only: its own node was removed from the cloud while the hub keeps running (§8.5, §8.8). */
  node_removed: boolean;
  node_notice: string | null;
  join_pending: JoinPending | null;
  /** A control is running. */
  busy: boolean;
  /** A control picked in the tray that the window now asks to confirm (§8.4). */
  ask_confirm: ControlId | null;
  /** While only the battery pause holds (§8.10): when sharing starts again, and how to share on battery. */
  battery_notice: string | null;
  live: LiveView | null;
}

/** The app's settings (settings.rs). */
export interface Settings {
  autostart: boolean;
  update_checks: boolean | null;
  keep_awake: boolean;
}

// --- First run (§8.2) ---

export type SetupStep = "welcome" | "checks" | "share" | "create_or_join" | "add_phone" | "ready";

/** A failure of first run (setup/errors.rs `SetupErrorView`). */
export interface SetupError {
  code: string;
  message: string;
  detail: string | null;
  try_again: boolean;
  /** The virtualization guide, opened in the system browser. */
  guide_url: string | null;
}

export interface ChecksView {
  passed: boolean;
  failures: Array<{ message: string }>;
  warnings: string[];
  install_wsl: boolean;
}

export interface DownloadView {
  state: "idle" | "running" | "done" | "failed";
  done: number;
  total: number | null;
  error: SetupError | null;
}

/** The share in force (setup/record.rs `ShareRecord`). */
export interface ShareRecord {
  cpu: number;
  /** In `available` memory mode, the cap ("At most"). */
  memory_mb: number;
  gpu: boolean;
  share_gib: number;
  /** The switches as this app last sent them; absent when it sent none (an agent from before §8.10). */
  memory_mode?: MemoryMode;
  on_battery?: OnBattery;
}

/** What the share form offers (§8.2 step 3, §8.4). */
export interface ShareView {
  cpu_max: number;
  cpu_default: number;
  memory_mb_min: number;
  memory_mb_max: number;
  memory_mb_default: number;
  gpu_offerable: boolean;
  gpu_default: boolean;
  /** `null` until the node is imported and its disk measured. */
  disk_min_gib: number | null;
  disk_max_gib: number | null;
  disk_default_gib: number | null;
  /** The disk the AI chat and transcription need. */
  templates_gib: number;
  chosen: ShareRecord | null;
  /** The node's agent has live capacity (§8.10): only then are the two switches shown. */
  live_capacity: boolean;
}

/** The pairing QR code as a module matrix: rows of `0` and `1`. */
export interface QrView {
  size: number;
  rows: string[];
}

/** A phone that used a pairing code of step 5 (§5.3 step 5). */
export interface PairedPhone {
  /** Its device id on the hub, for "Not you? Revoke". */
  id: string;
  platform: string;
  revoked: boolean;
}

export interface PhoneView {
  qr: QrView | null;
  web_app_url: string | null;
  expires_at: string | null;
  paired: PairedPhone[];
  /** A code of this step may still pair a phone: the window asks again. */
  watching: boolean;
}

/** First run as the window shows it (setup/flow.rs `SetupView`). */
export interface SetupView {
  step: SetupStep;
  busy: boolean;
  update_checks: boolean | null;
  checks: ChecksView | null;
  reboot_pending: boolean;
  download: DownloadView;
  share: ShareView | null;
  warnings: string[];
  phone: PhoneView | null;
  role: Role | null;
  hub_notice: string | null;
  error: SetupError | null;
}

// --- "Join my cloud" (§5.4, T2-44) ---

/** Where the join screen is (invite/session.rs `Phase`). */
export type JoinPhase =
  | "idle"
  | "starting"
  | "waiting"
  | "opened"
  | "handed"
  | "hub_mismatch"
  | "expired"
  | "stopped"
  | "joining"
  | "confirm"
  | "done"
  | "failed";

/** Why a join did not go on (invite/failure.rs `JoinFailure`). */
export type JoinFailureCode =
  | "rejected"
  | "already_enrolled"
  | "join_failed"
  | "not_started"
  | "invalid_invite"
  | "agent_unreadable"
  | "listener_failed"
  | "not_available"
  | "not_allowed";

/** The "Join my cloud" screen (invite/session.rs `JoinView`). The invite, its nonce and the join token stay in Rust. */
export interface JoinView {
  phase: JoinPhase;
  /** The invite's QR code: `waiting` only. */
  qr: QrView | null;
  /** `opened` only (§5.4 step 4). */
  approval_phrase: string | null;
  /** `handed` only (§5.4 step 7). */
  hub_phrase: string | null;
  /** `handed` only: the hub's name as the phone sent it, when it has one. */
  hub_name: string | null;
  /** `confirm` only, when the app could read this PC's node phrase (§5.5). */
  node_phrase: string | null;
  /** `failed`, or `confirm` after the node did not start: in the app's words. */
  error: { code: JoinFailureCode; message: string } | null;
}

/** The web app's address and the hub's relays, on the hub PC (§9.6 item 3). */
export interface WebAccessView {
  web_app_origin: string | null;
  relays: string[];
  /** The official web app of this release. */
  official: boolean;
  error: string | null;
}

// --- Updates (§14, §9.6) ---

/**
 * The web app's last verdict (update/glue.rs `WebShown`). The window shows its messages; the app also sends `verdict`
 * and `offers`, which the window does not show (a residual of docs/security/residual-risks.md).
 */
export interface WebShown {
  origin: string;
  messages: string[];
  warning: boolean;
}

export type DistroPlanName = "up_to_date" | "unknown" | "update_app_first" | "wait_for_hub" | "upgrade_now" | "ask";

export interface UpdateView {
  configured: boolean;
  update_checks: boolean | null;
  last_check: string | null;
  notice: string | null;
  /** The version downloaded and ready to install. */
  ready_to_install: string | null;
  web: WebShown | null;
  distro: { plan: DistroPlanName } | null;
  distro_deferred: boolean;
  distro_error: string | null;
}

// --- The uninstaller's cleanup (§8.7) ---

export interface UninstallView {
  role: Role | null;
  /** The hub PC's sentence, with its checkbox. */
  hub_consequence: string | null;
  kept_backups: string[];
  kept_backup_reason: string | null;
  delete_backups_label: string | null;
}

export type CleanupOutcome =
  | { outcome: "cancelled" }
  | { outcome: "stopped"; message: string; log: string }
  | { outcome: "done"; lines: string[]; kept_backups: string[]; log: string };
