// SPDX-License-Identifier: Apache-2.0
//
// The desktop app's own commands (apps/desktop/src-tauri/src/app.rs, uninstall/glue.rs; H2 §8.9), as the window calls
// them: the only thing the window may call besides the device transport (transport/tauri.ts). A command that fails
// rejects with one of the fixed codes of the app's `CommandError` (core.rs); anything else, such as Tauri's own refusal
// of a call, reads as `failed`.

import type { Invoke } from "../transport/tauri";
import type {
  CleanupOutcome,
  ControlId,
  JoinView,
  Settings,
  SetupView,
  ShareRecord,
  StatusView,
  UninstallView,
  UpdateView,
  WebAccessView,
  WebShown,
} from "./views";

/** The codes of the app's `CommandError`. */
export type CommandCode = "invalid_argument" | "not_allowed" | "busy" | "not_available" | "failed" | "internal";

const CODES: ReadonlySet<string> = new Set<CommandCode>([
  "invalid_argument",
  "not_allowed",
  "busy",
  "not_available",
  "failed",
  "internal",
]);

export class CommandError extends Error {
  override name = "CommandError";
  constructor(readonly code: CommandCode) {
    super(`the app refused: ${code}`);
  }
}

/** The CommandError of what a command rejected with. */
export function commandErrorOf(reason: unknown): CommandError {
  if (reason instanceof CommandError) return reason;
  return new CommandError(typeof reason === "string" && CODES.has(reason) ? (reason as CommandCode) : "failed");
}

/**
 * The share a form asks for (setup/flow.rs `ShareRequest`). The two switches of §8.10 are sent only when the node's
 * agent has live capacity; a switch left out is not changed.
 */
export type ShareRequest = Pick<ShareRecord, "cpu" | "memory_mb" | "gpu" | "share_gib" | "memory_mode" | "on_battery">;

export type DistroChoice = "now" | "tonight" | "later";

export class NativeApp {
  readonly #invoke: Invoke;

  constructor(invoke: Invoke) {
    this.#invoke = invoke;
  }

  async #call<T>(command: string, args?: Record<string, unknown>): Promise<T> {
    try {
      return (await this.#invoke(command, args)) as T;
    } catch (reason) {
      throw commandErrorOf(reason);
    }
  }

  // --- The state and the controls (§8.4) ---

  status(): Promise<StatusView> {
    return this.#call("status");
  }

  control(name: ControlId): Promise<StatusView> {
    return this.#call("control", { name });
  }

  /** "Join again" on the hub PC (§8.8 `node_removed`). */
  joinAgain(): Promise<StatusView> {
    return this.#call("join_again");
  }

  /** "Remove" on a joined PC whose cloud is gone (§8.8 `hub_gone`): the app starts its uninstaller, then quits. */
  startUninstaller(): Promise<void> {
    return this.#call("start_uninstaller");
  }

  settings(): Promise<Settings> {
    return this.#call("settings");
  }

  setAutostart(enabled: boolean): Promise<Settings> {
    return this.#call("set_autostart", { enabled });
  }

  // --- First run (§8.2) ---

  setupStatus(): Promise<SetupView> {
    return this.#call("setup_status");
  }

  setupWelcome(updateChecks: boolean): Promise<SetupView> {
    return this.#call("setup_welcome", { update_checks: updateChecks });
  }

  setupChecks(): Promise<SetupView> {
    return this.#call("setup_checks");
  }

  setupInstallWsl(): Promise<SetupView> {
    return this.#call("setup_install_wsl");
  }

  /** The node image's download; `retry` only when the user asks ("Try again", §8.8). */
  setupDownload(retry: boolean): Promise<SetupView> {
    return this.#call("setup_download", { retry });
  }

  setupPrepareNode(retry: boolean): Promise<SetupView> {
    return this.#call("setup_prepare_node", { retry });
  }

  setupShare(request: ShareRequest, keepAwake: boolean): Promise<SetupView> {
    return this.#call("setup_share", { request, keep_awake: keepAwake });
  }

  setupCreateCloud(): Promise<SetupView> {
    return this.#call("setup_create_cloud");
  }

  setupPairPhone(): Promise<SetupView> {
    return this.#call("setup_pair_phone");
  }

  setupPhoneStatus(): Promise<SetupView> {
    return this.#call("setup_phone_status");
  }

  /** "Not you? Revoke" for a phone that used a pairing code of step 5 (§5.3 step 5). */
  setupRevokePhone(deviceId: string): Promise<SetupView> {
    return this.#call("setup_revoke_phone", { device_id: deviceId });
  }

  setupFinishPhone(): Promise<SetupView> {
    return this.#call("setup_finish_phone");
  }

  // --- "Join my cloud" (§5.4): first run's step 4, and "Join another cloud" or "Join again" (§8.8) ---

  joinStatus(): Promise<JoinView> {
    return this.#call("join_status");
  }

  /** A new invite: its QR code, served until it is used, expires or is cancelled. */
  joinStart(): Promise<JoinView> {
    return this.#call("join_start");
  }

  /** "Cancel": the invite closes. A join that runs goes on. */
  joinCancel(): Promise<JoinView> {
    return this.#call("join_cancel");
  }

  /** "Join", once the hub phrase is shown (§5.4 step 8). */
  joinConfirm(): Promise<JoinView> {
    return this.#call("join_confirm");
  }

  /** "Paste invite": the app hands the text to the agent through stdin, never on a command line. */
  joinPaste(invite: string): Promise<JoinView> {
    return this.#call("join_paste", { invite });
  }

  /** "Start sharing" once a pasted invite joined this PC. */
  joinStartSharing(): Promise<JoinView> {
    return this.#call("join_start_sharing");
  }

  // --- After first run ---

  shareChange(request: ShareRequest): Promise<ShareRecord> {
    return this.#call("share_change", { request });
  }

  webAccess(): Promise<WebAccessView> {
    return this.#call("web_access");
  }

  setWebAccess(origin: string, relays: string[]): Promise<WebAccessView> {
    return this.#call("set_web_access", { origin, relays });
  }

  // --- Updates (§14, §9.6) ---

  updateStatus(): Promise<UpdateView> {
    return this.#call("update_status");
  }

  updateCheck(): Promise<UpdateView> {
    return this.#call("update_check");
  }

  updateInstall(): Promise<boolean> {
    return this.#call("update_install");
  }

  webVerify(): Promise<WebShown> {
    return this.#call("web_verify");
  }

  setUpdateChecks(enabled: boolean): Promise<Settings> {
    return this.#call("set_update_checks", { enabled });
  }

  distroUpgrade(choice: DistroChoice): Promise<UpdateView> {
    return this.#call("distro_upgrade", { choice });
  }

  // --- The uninstaller's cleanup (§8.7): its own window, which has only these ---

  uninstallView(): Promise<UninstallView> {
    return this.#call("uninstall_view");
  }

  uninstallRun(confirm: { hub_confirmed: boolean; delete_failed_backups: boolean }): Promise<CleanupOutcome> {
    return this.#call("uninstall_run", { confirm });
  }

  uninstallFinish(): Promise<void> {
    return this.#call("uninstall_finish");
  }
}
