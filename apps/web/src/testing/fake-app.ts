// SPDX-License-Identifier: Apache-2.0
//
// The desktop app's own commands in memory, for the tests of the pages under src/desktop/: it answers each command
// with the views its fields hold, records every call, and refuses a command with one of the app's `CommandError`
// codes when a test asks it to. What a command changes in the app is the test's to set (`answers`): the pages only
// show what the app answers.

import type { Invoke } from "../transport/tauri";
import type {
  ControlView,
  JoinView,
  LiveView,
  Settings,
  SetupView,
  ShareView,
  StatusView,
  UninstallView,
  UpdateView,
  WebAccessView,
} from "../desktop/views";

/** Text that would run if a page wrote it as HTML. */
export const HOSTILE = `<img src=x onerror="globalThis.pwned=1"><script>globalThis.pwned=1</script>`;

export function control(id: ControlView["id"], label: string, confirm = false): ControlView {
  return { id, label, confirm };
}

export function statusView(overrides: Partial<StatusView> = {}): StatusView {
  return {
    state: "sharing",
    label: "Sharing",
    tray: "green",
    role: "joined",
    attention: null,
    controls: [control("pause", "Pause"), control("stop_sharing", "Stop sharing", true)],
    hub_notice: null,
    node_removed: false,
    node_notice: null,
    join_pending: null,
    busy: false,
    ask_confirm: null,
    battery_notice: null,
    live: null,
    ...overrides,
  };
}

/** Live capacity as an agent with it says it: `available` memory, paused on battery, no offer line yet. */
export function liveView(overrides: Partial<LiveView> = {}): LiveView {
  return {
    memory_mode: "available",
    on_battery: "pause",
    offer: null,
    follow_note: null,
    ...overrides,
  };
}

export function shareView(overrides: Partial<ShareView> = {}): ShareView {
  return {
    cpu_max: 8,
    cpu_default: 4,
    memory_mb_min: 1024,
    memory_mb_max: 16 * 1024,
    memory_mb_default: 8 * 1024,
    gpu_offerable: true,
    gpu_default: true,
    disk_min_gib: 20,
    disk_max_gib: 200,
    disk_default_gib: 80,
    templates_gib: 50,
    chosen: null,
    live_capacity: false,
    ...overrides,
  };
}

export function setupView(overrides: Partial<SetupView> = {}): SetupView {
  return {
    step: "welcome",
    busy: false,
    update_checks: null,
    checks: null,
    reboot_pending: false,
    download: { state: "idle", done: 0, total: null, error: null },
    share: null,
    warnings: [],
    phone: null,
    role: null,
    hub_notice: null,
    error: null,
    ...overrides,
  };
}

export function joinView(overrides: Partial<JoinView> = {}): JoinView {
  return {
    phase: "idle",
    qr: null,
    approval_phrase: null,
    hub_phrase: null,
    hub_name: null,
    node_phrase: null,
    error: null,
    ...overrides,
  };
}

export function updateView(overrides: Partial<UpdateView> = {}): UpdateView {
  return {
    configured: true,
    update_checks: true,
    last_check: null,
    notice: null,
    ready_to_install: null,
    web: null,
    distro: null,
    distro_deferred: false,
    distro_error: null,
    ...overrides,
  };
}

export class FakeApp {
  /** Every call, as `[command, args]`. */
  readonly calls: Array<[string, unknown]> = [];
  status: StatusView = statusView();
  setup: SetupView = setupView();
  settings: Settings = { autostart: true, update_checks: true, keep_awake: false };
  /** `null`: not the hub PC, which the app refuses with `not_allowed`. */
  webAccess: WebAccessView | null = null;
  updates: UpdateView = updateView();
  /** The "Join my cloud" screen: every `join_*` command answers it, unless `answers` says otherwise. */
  join: JoinView = joinView();
  uninstall: UninstallView = {
    role: "joined",
    hub_consequence: null,
    kept_backups: [],
    kept_backup_reason: null,
    delete_backups_label: null,
  };
  /** What a command answers instead of the views above, by its name. */
  readonly answers = new Map<string, (args: Record<string, unknown>) => unknown>();
  /** The code a command is refused with, by its name: once. */
  readonly refuse = new Map<string, string>();
  /** Commands whose answer waits until the test releases it, by their name. */
  readonly held = new Map<string, Array<() => void>>();

  readonly invoke: Invoke = async (command, args) => {
    const fields = (args ?? {}) as Record<string, unknown>;
    this.calls.push([command, args]);
    const waits = this.held.get(command);
    if (waits !== undefined) await new Promise<void>((resolve) => waits.push(resolve));
    const code = this.refuse.get(command);
    if (code !== undefined) {
      this.refuse.delete(command);
      throw code;
    }
    const answer = this.answers.get(command);
    if (answer !== undefined) return structuredClone(answer(fields));
    return structuredClone(this.#answer(command, fields));
  };

  #answer(command: string, args: Record<string, unknown>): unknown {
    switch (command) {
      case "status":
      case "control":
      case "join_again":
        return this.status;
      case "settings":
        return this.settings;
      case "set_autostart":
        this.settings = { ...this.settings, autostart: args.enabled === true };
        return this.settings;
      case "set_update_checks":
        this.settings = { ...this.settings, update_checks: args.enabled === true };
        return this.settings;
      case "web_access":
        if (this.webAccess === null) throw "not_allowed";
        return this.webAccess;
      case "update_status":
      case "update_check":
      case "distro_upgrade":
        // The choice of the automatic checks is a setting (`set_update_checks`).
        return { ...this.updates, update_checks: this.settings.update_checks };
      case "update_install":
        return true;
      case "web_verify":
        return this.updates.web ?? { origin: "https://app.example.invalid", messages: [], warning: false };
      case "uninstall_view":
        return this.uninstall;
      case "uninstall_run":
        return { outcome: "done", lines: ["Removed."], kept_backups: [], log: "C:\\P2PC\\uninstall.log" };
      case "uninstall_finish":
        return null;
      case "start_uninstaller":
        // The app quits once its uninstaller started.
        return null;
      default:
        if (command.startsWith("setup_")) return this.setup;
        if (command.startsWith("join_")) return this.join;
        throw `command ${command} not found`;
    }
  }

  /** The calls of `command`, by their arguments. */
  argsOf(command: string): unknown[] {
    return this.calls.filter(([name]) => name === command).map(([, args]) => args);
  }

  /** Holds the answers of `command` until `release` is called. */
  hold(command: string): () => void {
    const waits: Array<() => void> = [];
    this.held.set(command, waits);
    return () => {
      this.held.delete(command);
      for (const resolve of waits.splice(0)) resolve();
    };
  }
}

/** A clock for the pages' polls: `fire(ms)` runs every tick set for `ms`. */
export class ManualTicks {
  readonly #ticks = new Map<number, Set<() => void>>();

  readonly every = (ms: number, tick: () => void): (() => void) => {
    const set = this.#ticks.get(ms) ?? new Set();
    this.#ticks.set(ms, set);
    set.add(tick);
    return () => set.delete(tick);
  };

  fire(ms: number): void {
    for (const tick of [...(this.#ticks.get(ms) ?? [])]) tick();
  }

  /** How many ticks are set for `ms`. */
  count(ms: number): number {
    return this.#ticks.get(ms)?.size ?? 0;
  }
}
