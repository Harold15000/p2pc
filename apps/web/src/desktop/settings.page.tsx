// SPDX-License-Identifier: Apache-2.0
//
// The desktop app's settings: starting at sign-in, "Share on battery" (H2 §8.10), the web app's address and the relays
// on the hub PC (§9.6 item 3), and updates (§14, §9.6). Nothing here contacts the network by itself: "Check for updates" and "Verify web app" ask
// the app, which does it in Rust.

import type { JSX } from "preact";
import { useEffect, useState } from "preact/hooks";

import type { DesktopContext, DesktopPageDef, DesktopPageProps } from "./context";
import { BatterySwitch } from "./live";
import {
  DISTRO_PLANS,
  ON_BATTERY_SAVING,
  WEB_ACCESS_OFFICIAL,
  WEB_ACCESS_ORIGIN_LABEL,
  WEB_ACCESS_RELAYS_LABEL,
  WEB_ACCESS_RESTART,
  WEB_ACCESS_SAVING,
  WEB_ACCESS_SELF_BUILT,
  WEB_ACCESS_UNSET,
  commandMessage,
  lastCheck,
} from "./messages";
import { type DistroChoice, commandErrorOf } from "./native";
import type { ShareRecord, UpdateView, WebAccessView } from "./views";

export const page: DesktopPageDef = { path: "/settings", title: "Settings", nav: 2, component: SettingsPage };

function messageOf(reason: unknown): string {
  return commandMessage(commandErrorOf(reason).code);
}

function SettingsPage({ desktop }: DesktopPageProps): JSX.Element {
  return (
    <section class="settings">
      <h1>Settings</h1>
      <Autostart desktop={desktop} />
      {desktop.status.live !== null && <ShareOnBattery desktop={desktop} />}
      {desktop.status.role === "hub" && <WebAccess desktop={desktop} />}
      <Updates desktop={desktop} />
    </section>
  );
}

function Autostart({ desktop }: { desktop: DesktopContext }): JSX.Element {
  const [enabled, setEnabled] = useState<boolean | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let current = true;
    desktop.native.settings().then(
      (settings) => {
        if (current) setEnabled(settings.autostart);
      },
      (reason: unknown) => {
        if (current) setError(messageOf(reason));
      },
    );
    return () => {
      current = false;
    };
  }, [desktop.native]);

  async function change(box: HTMLInputElement): Promise<void> {
    const wanted = box.checked;
    setError(null);
    try {
      setEnabled((await desktop.native.setAutostart(wanted)).autostart);
    } catch (reason) {
      // The box shows what is in force.
      box.checked = !wanted;
      setError(messageOf(reason));
    }
  }

  return (
    <section>
      <p>
        <label class="pc-check">
          <input
            type="checkbox"
            checked={enabled === true}
            disabled={enabled === null}
            onChange={(event) => void change(event.currentTarget)}
          />{" "}
          Start P2PC when I sign in
        </label>
      </p>
      {error !== null && (
        <p class="error" role="alert">
          {error}
        </p>
      )}
    </section>
  );
}

/**
 * "Share on battery" (§8.10), on every PC whose agent has live capacity: a share change with the share in force and
 * only `--on-battery` changed. The box shows what the agent's status says is in force.
 */
function ShareOnBattery({ desktop }: { desktop: DesktopContext }): JSX.Element | null {
  const [chosen, setChosen] = useState<ShareRecord | null>(null);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let current = true;
    desktop.native.setupStatus().then(
      (view) => {
        if (current) setChosen(view.share?.chosen ?? null);
      },
      () => {
        if (current) setChosen(null);
      },
    );
    return () => {
      current = false;
    };
  }, [desktop.native]);

  async function change(on: boolean): Promise<void> {
    if (chosen === null) return;
    setSaving(true);
    setError(null);
    try {
      const { cpu, memory_mb, gpu, share_gib } = chosen;
      setChosen(await desktop.native.shareChange({ cpu, memory_mb, gpu, share_gib, on_battery: on ? "run" : "pause" }));
    } catch (reason) {
      setError(messageOf(reason));
    } finally {
      // The box follows the status the app read again after the change.
      await desktop.refresh();
      setSaving(false);
    }
  }

  const live = desktop.status.live;
  if (live === null || chosen === null) return null;
  return (
    <section>
      <BatterySwitch checked={live.on_battery === "run"} disabled={saving} onChange={(on) => void change(on)} />
      {saving && (
        <p class="muted" role="status">
          {ON_BATTERY_SAVING}
        </p>
      )}
      {error !== null && (
        <p class="error" role="alert">
          {error}
        </p>
      )}
    </section>
  );
}

/** The splitting of the relays field: one relay per line, without blank lines. */
function relaysOf(text: string): string[] {
  return text
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line !== "");
}

function WebAccess({ desktop }: { desktop: DesktopContext }): JSX.Element | null {
  const [view, setView] = useState<WebAccessView | null>(null);
  const [origin, setOrigin] = useState("");
  const [relays, setRelays] = useState("");
  const [note, setNote] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  function show(next: WebAccessView): void {
    setView(next);
    setOrigin(next.web_app_origin ?? "");
    setRelays(next.relays.join("\n"));
    setNote(noteOf(next));
    setError(next.error);
  }

  useEffect(() => {
    let current = true;
    desktop.native.webAccess().then(
      (next) => {
        if (current) show(next);
      },
      // Not the hub PC, or first run is not finished: there is nothing to set.
      () => {
        if (current) setView(null);
      },
    );
    return () => {
      current = false;
    };
  }, [desktop.native]);

  async function save(): Promise<void> {
    setSaving(true);
    setError(null);
    setNote(WEB_ACCESS_SAVING);
    try {
      const next = await desktop.native.setWebAccess(origin, relaysOf(relays));
      if (next.error !== null) {
        // Refused: the fields keep what was typed, and the reason is shown.
        setNote(null);
        setError(next.error);
      } else {
        show(next);
      }
    } catch (reason) {
      setNote(null);
      setError(messageOf(reason));
    } finally {
      setSaving(false);
    }
  }

  if (view === null) return null;
  return (
    <section>
      <h2>Web app</h2>
      <p class="field">
        <label>
          {WEB_ACCESS_ORIGIN_LABEL}
          <input
            type="url"
            autocomplete="off"
            spellcheck={false}
            value={origin}
            onInput={(event) => setOrigin(event.currentTarget.value)}
          />
        </label>
      </p>
      <p class="field">
        <label>
          {WEB_ACCESS_RELAYS_LABEL}
          <textarea
            class="pc-relays"
            rows={4}
            autocomplete="off"
            spellcheck={false}
            value={relays}
            onInput={(event) => setRelays(event.currentTarget.value)}
          />
        </label>
      </p>
      <p class="muted">{WEB_ACCESS_RESTART}</p>
      {note !== null && (
        <p class="muted" role="status">
          {note}
        </p>
      )}
      {error !== null && (
        <p class="error" role="alert">
          {error}
        </p>
      )}
      <p class="row">
        <button type="button" disabled={saving} onClick={() => void save()}>
          Save and restart my cloud
        </button>
      </p>
    </section>
  );
}

function noteOf(view: WebAccessView): string {
  if (view.web_app_origin === null || view.web_app_origin === "") return WEB_ACCESS_UNSET;
  return view.official ? WEB_ACCESS_OFFICIAL : WEB_ACCESS_SELF_BUILT;
}

/** What the window says of the distro's update (§14.2): the app's error, or its plan; `null`: nothing to say. */
function distroTextOf(view: UpdateView): string | null {
  if (view.distro_error !== null) return view.distro_error;
  return view.distro === null ? null : (DISTRO_PLANS[view.distro.plan] ?? null);
}

/** The answers of the update commands that are an UpdateView; the others are followed by `update_status`. */
function isUpdateView(answer: unknown): answer is UpdateView {
  return typeof answer === "object" && answer !== null && "configured" in answer;
}

function Updates({ desktop }: { desktop: DesktopContext }): JSX.Element {
  const [view, setView] = useState<UpdateView | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [running, setRunning] = useState(false);

  /** Runs an update command and shows the view it leads to; false when the app refused it. */
  async function run(call: () => Promise<unknown>): Promise<boolean> {
    setRunning(true);
    setError(null);
    try {
      const answer = await call();
      setView(isUpdateView(answer) ? answer : await desktop.native.updateStatus());
      return true;
    } catch (reason) {
      setError(messageOf(reason));
      return false;
    } finally {
      setRunning(false);
    }
  }

  useEffect(() => {
    void run(() => desktop.native.updateStatus());
    // Once, when the page opens.
  }, []);

  async function changeChecks(box: HTMLInputElement): Promise<void> {
    const wanted = box.checked;
    // Refused: the box shows what is in force.
    if (!(await run(() => desktop.native.setUpdateChecks(wanted)))) box.checked = !wanted;
  }

  const distroText = view === null ? null : distroTextOf(view);
  const choices: Array<[DistroChoice, string]> = [
    ["now", "Update now"],
    ["tonight", "Tonight at 03:00"],
    ["later", "Later"],
  ];
  return (
    <section>
      <h2>Updates</h2>
      <p>
        <label class="pc-check">
          <input
            type="checkbox"
            checked={view?.update_checks === true}
            disabled={view === null || running}
            onChange={(event) => void changeChecks(event.currentTarget)}
          />{" "}
          Check for updates and verify the web app automatically
        </label>
      </p>
      {view !== null && <p>{lastCheck(view.last_check)}</p>}
      {view !== null && view.notice !== null && <p>{view.notice}</p>}
      <p class="row">
        <button
          type="button"
          disabled={view === null || !view.configured || running}
          onClick={() => void run(() => desktop.native.updateCheck())}
        >
          Check for updates
        </button>
        {view !== null && view.ready_to_install !== null && (
          <button
            type="button"
            class="primary"
            disabled={running}
            onClick={() => void run(() => desktop.native.updateInstall())}
          >
            {`Install P2PC ${view.ready_to_install}`}
          </button>
        )}
        <button type="button" disabled={running} onClick={() => void run(() => desktop.native.webVerify())}>
          Verify web app
        </button>
      </p>
      {view !== null && view.web !== null && view.web.messages.length > 0 && (
        <ul class={view.web.warning ? "warning" : undefined}>
          {view.web.messages.map((message, index) => (
            <li key={index}>{message}</li>
          ))}
        </ul>
      )}
      {distroText !== null && (
        <div>
          <p>{distroText}</p>
          {view !== null && view.distro?.plan === "ask" && !view.distro_deferred && (
            <p class="row">
              {choices.map(([choice, label]) => (
                <button
                  key={choice}
                  type="button"
                  disabled={running}
                  onClick={() => void run(() => desktop.native.distroUpgrade(choice))}
                >
                  {label}
                </button>
              ))}
            </p>
          )}
        </div>
      )}
      {error !== null && (
        <p class="error" role="alert">
          {error}
        </p>
      )}
    </section>
  );
}
