// SPDX-License-Identifier: Apache-2.0
//
// "This PC" (H2 §8.4, §8.8): the app's notices, what needs the user, the controls of the state (those that lose work or
// take the cloud offline are confirmed first), "Join again", "Remove" when the cloud is gone, and the share of this PC,
// which can be changed after first run. Every decision is the app's: the page shows what it answers and sends the
// user's choices.

import type { JSX } from "preact";
import { useEffect, useState } from "preact/hooks";

import { hashOf } from "../shell/router";
import type { DesktopContext, DesktopPageDef, DesktopPageProps } from "./context";
import {
  ATTENTION,
  CLOUD_READY,
  CONFIRMATIONS,
  REMOVE_FAILED,
  SHARE_APPLIED,
  SHARE_APPLYING,
  commandMessage,
  joinPending,
} from "./messages";
import { MemorySwitch, memoryLabel } from "./live";
import { type ShareRequest, commandErrorOf } from "./native";
import type { ControlView, LiveView, MemoryMode, ShareRecord, ShareView, StatusView } from "./views";

const MIB_PER_GIB = 1024;

export const page: DesktopPageDef = { path: "/", title: "This PC", nav: 1, component: ThisPc };

function ThisPc({ desktop }: DesktopPageProps): JSX.Element {
  const { status } = desktop;
  const [error, setError] = useState<string | null>(null);
  const [asking, setAsking] = useState<ControlView | null>(null);
  const [running, setRunning] = useState(false);

  // A control picked in the tray that needs confirmation: its confirmation opens at once (§8.4).
  const askConfirm = status.ask_confirm;
  useEffect(() => {
    const control = desktop.status.controls.find((c) => c.id === askConfirm);
    if (control !== undefined) setAsking(control);
    // Only a new request of the tray opens it: a poll that repeats it does not reopen a cancelled one.
  }, [askConfirm]);

  async function act(call: () => Promise<StatusView>): Promise<void> {
    setError(null);
    setAsking(null);
    setRunning(true);
    try {
      desktop.showStatus(await call());
    } catch (reason) {
      setError(commandMessage(commandErrorOf(reason).code));
      await desktop.refresh();
    } finally {
      setRunning(false);
    }
  }

  // "Remove" (§8.8 `hub_gone`): the app starts its uninstaller, which asks first, and quits. When the uninstaller did
  // not start, the page says how to remove P2PC without it.
  async function remove(): Promise<void> {
    setError(null);
    setAsking(null);
    setRunning(true);
    try {
      await desktop.native.startUninstaller();
    } catch (reason) {
      const { code } = commandErrorOf(reason);
      setError(code === "busy" || code === "not_allowed" ? commandMessage(code) : REMOVE_FAILED);
      await desktop.refresh();
    } finally {
      setRunning(false);
    }
  }

  const attention = status.attention;
  return (
    <section>
      <h1>This PC</h1>
      {desktop.justReady && (
        <p class="banner" role="status">
          {CLOUD_READY}
        </p>
      )}
      {status.hub_notice !== null && <p>{status.hub_notice}</p>}
      {status.node_notice !== null && <p>{status.node_notice}</p>}
      {status.battery_notice !== null && (
        <p class="warning" role="status">
          {status.battery_notice}
        </p>
      )}
      {attention !== null && (
        <div class="warning" role="alert">
          <p>{ATTENTION[attention]}</p>
          {attention === "hub_gone" && (
            <p class="row">
              <button type="button" disabled={status.busy || running} onClick={() => void remove()}>
                Remove
              </button>
              <a href={hashOf("/join")}>Join another cloud</a>
            </p>
          )}
          {attention === "node_removed" && <a href={hashOf("/join")}>Join again</a>}
        </div>
      )}
      {status.join_pending !== null && (
        <p class="warning" role="status">
          {joinPending(status.join_pending.message, status.join_pending.node_phrase)}
        </p>
      )}
      {status.node_removed && (
        <p class="row">
          <button
            type="button"
            disabled={status.busy || running}
            onClick={() => void act(() => desktop.native.joinAgain())}
          >
            Join again
          </button>
        </p>
      )}
      {status.controls.length > 0 && (
        <div class="row">
          {status.controls.map((control) => (
            <button
              key={control.id}
              type="button"
              disabled={running}
              onClick={() =>
                control.confirm ? setAsking(control) : void act(() => desktop.native.control(control.id))
              }
            >
              {control.confirm ? `${control.label}…` : control.label}
            </button>
          ))}
        </div>
      )}
      {asking !== null && (
        <div class="warning" role="alertdialog" aria-label={asking.label}>
          <p>{CONFIRMATIONS[asking.id] ?? `${asking.label}?`}</p>
          <div class="confirm">
            <button
              type="button"
              class="danger"
              disabled={running}
              onClick={() => void act(() => desktop.native.control(asking.id))}
            >
              {asking.label}
            </button>
            <button type="button" onClick={() => setAsking(null)}>
              Cancel
            </button>
          </div>
        </div>
      )}
      {error !== null && (
        <p class="error" role="alert">
          {error}
        </p>
      )}
      {status.live !== null && status.live.offer !== null && <p>{status.live.offer}</p>}
      {status.live !== null && status.live.follow_note !== null && <p class="muted">{status.live.follow_note}</p>}
      <ShareSection desktop={desktop} />
    </section>
  );
}

/**
 * The share of this PC (§8.4). The limits and the share in force come from `setup_status` (`SetupView.share`); the
 * form is filled when the page opens and again after a change, so that a poll never overwrites what is being typed.
 * After first run the disk share can be kept or lowered: a larger one needs first run's disk check.
 */
function ShareSection({ desktop }: { desktop: DesktopContext }): JSX.Element | null {
  // `version` counts the loads: every load starts a new form from the share it brought.
  const [loaded, setLoaded] = useState<{ share: ShareView | null; version: number }>({ share: null, version: 0 });
  const [loads, setLoads] = useState(0);
  const [note, setNote] = useState<{ text: string; error: boolean } | null>(null);

  useEffect(() => {
    let current = true;
    const take = (share: ShareView | null): void => {
      if (current) setLoaded((last) => ({ share, version: last.version + 1 }));
    };
    desktop.native.setupStatus().then(
      (view) => take(view.share),
      () => take(null),
    );
    return () => {
      current = false;
    };
  }, [desktop.native, loads]);

  async function apply(request: ShareRequest): Promise<void> {
    setNote({ text: SHARE_APPLYING, error: false });
    try {
      await desktop.native.shareChange(request);
      // The app read the agent's status again: the new form starts from the switches in force.
      await desktop.refresh();
      setLoads((n) => n + 1);
      setNote({ text: SHARE_APPLIED, error: false });
    } catch (reason) {
      setNote({ text: commandMessage(commandErrorOf(reason).code), error: true });
    }
  }

  const { share, version } = loaded;
  const chosen = share?.chosen ?? null;
  if (share === null || chosen === null) return null;
  return (
    <section>
      <h2>What this PC shares</h2>
      <ShareForm
        key={version}
        share={share}
        chosen={chosen}
        live={desktop.status.live}
        onApply={(request) => void apply(request)}
      />
      {note !== null && (
        <p class={note.error ? "error" : "muted"} role={note.error ? "alert" : "status"}>
          {note.text}
        </p>
      )}
    </section>
  );
}

function ShareForm(props: {
  share: ShareView;
  chosen: ShareRecord;
  /** What the node's agent says is in force; `null` on an agent without live capacity (no switch, no flag). */
  live: LiveView | null;
  onApply(request: ShareRequest): void;
}): JSX.Element {
  const { share, chosen, live } = props;
  // The user's own choice; `null` until they turn the switch. Until then the switch shows the mode in force as the
  // agent's status says it, also when that arrives after the form opened (the first look after a start), and Apply
  // sends no memory mode: a figure changed alone never turns "Only use memory this PC is not using" off.
  const [memoryChoice, setMemoryChoice] = useState<MemoryMode | null>(null);
  const memoryAvailable = (memoryChoice ?? live?.memory_mode) === "available";
  const capped = live !== null && memoryAvailable;
  const memoryMax = Math.floor(share.memory_mb_max / MIB_PER_GIB);
  const [cpu, setCpu] = useState(String(chosen.cpu));
  const [memory, setMemory] = useState(String(Math.min(memoryMax, Math.floor(chosen.memory_mb / MIB_PER_GIB))));
  const [gpu, setGpu] = useState(chosen.gpu);
  const [disk, setDisk] = useState(String(chosen.share_gib));
  return (
    <div>
      <NumberField label="CPU cores" min={1} max={share.cpu_max} value={cpu} onValue={setCpu} />
      {live !== null && (
        <MemorySwitch checked={memoryAvailable} onChange={(on) => setMemoryChoice(on ? "available" : "fixed")} />
      )}
      <NumberField label={`${memoryLabel(capped)} in GiB`} min={1} max={memoryMax} value={memory} onValue={setMemory} />
      {share.gpu_offerable && (
        <p>
          <label class="pc-check">
            <input type="checkbox" checked={gpu} onChange={(event) => setGpu(event.currentTarget.checked)} /> Share
            the GPU
          </label>
        </p>
      )}
      <NumberField label="Disk space for P2PC in GiB" min={1} max={chosen.share_gib} value={disk} onValue={setDisk} />
      <p class="row">
        <button
          type="button"
          onClick={() =>
            props.onApply({
              cpu: Number(cpu),
              memory_mb: Number(memory) * MIB_PER_GIB,
              gpu: share.gpu_offerable && gpu,
              share_gib: Number(disk),
              // Only a mode the user chose, to an agent with live capacity. "Share on battery" is Settings'.
              ...(live !== null && memoryChoice !== null ? { memory_mode: memoryChoice } : {}),
            })
          }
        >
          Apply
        </button>
      </p>
    </div>
  );
}

function NumberField(props: {
  label: string;
  min: number;
  max: number;
  value: string;
  onValue(value: string): void;
}): JSX.Element {
  return (
    <p class="field">
      <label>
        {`${props.label} (${props.min} to ${props.max}): `}
        <input
          type="number"
          min={props.min}
          max={props.max}
          step={1}
          value={props.value}
          onInput={(event) => props.onValue(event.currentTarget.value)}
        />
      </label>
    </p>
  );
}
