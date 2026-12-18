// SPDX-License-Identifier: Apache-2.0
//
// First run (H2 §8.2) in the desktop app's window. Every decision is the app's (apps/desktop/src-tauri/src/setup/
// flow.rs): the window shows its `SetupView`, runs what runs without a click, and sends the user's choices.
//
// What runs without a click: the checks when step 2 opens, the image's download in the background (steps 2 and 3, once
// per window), and the node's import when step 3 opens. After a failure nothing runs again until the user asks ("Try
// again"): only that sends `retry`, which downloads an image that failed its hash check again (§8.8: a mismatch is
// never retried silently). The window asks the app again every five seconds, and every three seconds while a code of
// step 5 may still pair a phone; a form being filled keeps what was typed.

import type { JSX } from "preact";
import { useEffect, useRef, useState } from "preact/hooks";

import { type DesktopContext, STATUS_POLL_MS } from "../context";
import {
  CHANGE_LATER,
  CHECKS_PASSED,
  CREATE_HINT,
  INSTALL_WSL,
  JOINED_FINISH,
  MEMORY_CAP_LABEL,
  NOT_YOU,
  PAIR_PHONE_HINT,
  QR_LABEL,
  READY_NOTE,
  RESTART_FOR_WSL,
  REVOKE,
  REVOKED,
  SCAN_CODE,
  SETUP_ACTIONS,
  SHARE_APPLYING,
  STARTING,
  STEP_TITLES,
  UPDATE_CHECKS_QUESTION,
  VIRTUALIZATION_GUIDE,
  WAITING_FOR_PHONE,
  WELCOME_LINES,
  commandMessage,
  downloadLine,
  openOnPhone,
  pairedPhone,
  templatesNote,
  templatesWarning,
} from "../messages";
import { BatterySwitch, MemorySwitch } from "../live";
import { type ShareRequest, commandErrorOf } from "../native";
import type { DownloadView, PhoneView, SetupError, SetupView, ShareView } from "../views";
import { Qr } from "./Qr";

/** How often step 5 asks whether a phone paired. */
export const PHONE_POLL_MS = 3000;

const MIB_PER_GIB = 1024;

/** The failures of the image's download, which "Try again" downloads again. */
const DOWNLOAD_FAILURES: ReadonlySet<string> = new Set(["image_hash_mismatch", "image_download_failed"]);

export function FirstRun({ desktop }: { desktop: DesktopContext }): JSX.Element {
  const { native } = desktop;
  const [view, setView] = useState<SetupView | null>(null);
  // The action running from this window, by its words ("Checking this PC…"), or null.
  const [action, setAction] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  // Answers are shown in the order the window asked for them.
  const asked = useRef(0);
  const shown = useRef(0);
  const acting = useRef(false);
  const downloadAsked = useRef(false);

  function take(ticket: number, next: SetupView): void {
    if (ticket < shown.current) return;
    shown.current = ticket;
    setView(next);
  }

  async function refresh(): Promise<void> {
    // An action's answer brings the view: a poll meanwhile would only race it.
    if (acting.current) return;
    const ticket = ++asked.current;
    try {
      take(ticket, await native.setupStatus());
    } catch (reason) {
      setError(commandMessage(commandErrorOf(reason).code));
    }
  }

  async function act(call: () => Promise<SetupView>, words: string): Promise<void> {
    acting.current = true;
    setAction(words);
    setError(null);
    try {
      take(++asked.current, await call());
    } catch (reason) {
      setError(commandMessage(commandErrorOf(reason).code));
      try {
        take(++asked.current, await native.setupStatus());
      } catch {
        // The view itself failed: the error above is shown.
      }
    } finally {
      acting.current = false;
      setAction(null);
    }
  }

  useEffect(() => {
    void refresh();
    return desktop.every(STATUS_POLL_MS, () => void refresh());
  }, []);

  // What runs without a click.
  useEffect(() => {
    if (view === null || action !== null || view.busy || view.error !== null) return;
    if ((view.step === "checks" || (view.step === "share" && view.share === null)) && !downloadAsked.current) {
      downloadAsked.current = true;
      const ticket = ++asked.current;
      native.setupDownload(false).then(
        (next) => take(ticket, next),
        // The download's failure is in the view: the next answer shows it.
        () => {},
      );
    }
    if (view.step === "checks" && view.checks === null && !view.reboot_pending) {
      void act(() => native.setupChecks(), SETUP_ACTIONS.checking);
    } else if (view.step === "share" && (view.share === null || view.share.disk_max_gib === null)) {
      void act(() => native.setupPrepareNode(false), SETUP_ACTIONS.preparingFirst);
    }
  }, [view, action]);

  // Step 5: while a code of this step may still pair a phone, the window asks every three seconds.
  const watching = view?.step === "add_phone" && view.phone?.watching === true;
  useEffect(() => {
    if (!watching) return;
    return desktop.every(PHONE_POLL_MS, () => {
      if (acting.current) return;
      const ticket = ++asked.current;
      native.setupPhoneStatus().then(
        (next) => take(ticket, next),
        // Busy: the next tick asks again.
        () => {},
      );
    });
  }, [watching]);

  // First run finished: the app leaves `setup`, and the shell shows this PC.
  const ready = view?.step === "ready";
  useEffect(() => {
    if (ready) void desktop.refresh();
  }, [ready]);

  if (view === null) {
    return (
      <section>
        {error === null ? (
          <p class="muted" role="status">
            {STARTING}
          </p>
        ) : (
          <p class="error" role="alert">
            {error}
          </p>
        )}
      </section>
    );
  }

  const busy = action !== null || view.busy;

  /** "Try again": the user asking. */
  function retry(current: SetupView): void {
    switch (current.step) {
      case "checks":
        if (current.error !== null && DOWNLOAD_FAILURES.has(current.error.code)) {
          void act(() => native.setupDownload(true), SETUP_ACTIONS.downloadingAgain);
        } else {
          void act(() => native.setupChecks(), SETUP_ACTIONS.checking);
        }
        return;
      case "share":
        if (current.share === null || current.share.disk_max_gib === null) {
          void act(() => native.setupPrepareNode(true), SETUP_ACTIONS.preparing);
        } else {
          setError(null);
          setView({ ...current, error: null });
        }
        return;
      case "create_or_join":
        void act(() => native.setupCreateCloud(), SETUP_ACTIONS.creating);
        return;
      case "add_phone":
        void act(() => native.setupPairPhone(), SETUP_ACTIONS.makingCode);
        return;
      default:
        void refresh();
    }
  }

  let step: JSX.Element;
  switch (view.step) {
    case "welcome":
      step = (
        <Welcome busy={busy} onStart={(checks) => void act(() => native.setupWelcome(checks), SETUP_ACTIONS.saving)} />
      );
      break;
    case "checks":
      step = (
        <Checks
          view={view}
          busy={busy}
          onCheck={() => void act(() => native.setupChecks(), SETUP_ACTIONS.checking)}
          onInstallWsl={() => void act(() => native.setupInstallWsl(), SETUP_ACTIONS.installingWsl)}
        />
      );
      break;
    case "share":
      step = (
        <>
          <Download download={view.download} />
          {view.share !== null && view.share.disk_max_gib !== null && (
            <ShareStep
              share={view.share}
              busy={busy}
              onContinue={(request, keepAwake) =>
                void act(() => native.setupShare(request, keepAwake), SHARE_APPLYING)
              }
            />
          )}
        </>
      );
      break;
    case "create_or_join":
      step = (
        <>
          <p>{CREATE_HINT}</p>
          <p class="row">
            <button
              type="button"
              class="primary"
              disabled={busy}
              onClick={() => void act(() => native.setupCreateCloud(), SETUP_ACTIONS.creating)}
            >
              Create my cloud
            </button>
            <button type="button" disabled={busy} onClick={() => desktop.router.navigate("/join")}>
              Join my cloud
            </button>
          </p>
        </>
      );
      break;
    case "add_phone":
      step = (
        <Phone
          phone={view.phone}
          busy={busy}
          onCode={() => void act(() => native.setupPairPhone(), SETUP_ACTIONS.makingCode)}
          onRevoke={(id) => void act(() => native.setupRevokePhone(id), SETUP_ACTIONS.revoking)}
          onFinish={() => void act(() => native.setupFinishPhone(), SETUP_ACTIONS.finishing)}
        />
      );
      break;
    case "ready":
      // A PC that joined at step 4 is in `setup` until its node starts: "Start sharing" is on the join screen (§5.4).
      step =
        view.role === "joined" ? (
          <>
            <p>{JOINED_FINISH}</p>
            <p class="row">
              <button type="button" class="primary" onClick={() => desktop.router.navigate("/join")}>
                Continue
              </button>
            </p>
          </>
        ) : (
          <>
            {view.hub_notice !== null && <p>{view.hub_notice}</p>}
            <p>{READY_NOTE}</p>
          </>
        );
      break;
  }

  return (
    <section aria-live="polite">
      <h1>{STEP_TITLES[view.step]}</h1>
      {step}
      {view.warnings.map((warning) => (
        <p key={warning} class="warning">
          {warning}
        </p>
      ))}
      {action !== null && (
        <p class="muted" role="status">
          {action}
        </p>
      )}
      {view.error !== null && <ErrorBox error={view.error} busy={busy} onRetry={() => retry(view)} />}
      {error !== null && (
        <p class="error" role="alert">
          {error}
        </p>
      )}
    </section>
  );
}

function ErrorBox(props: { error: SetupError; busy: boolean; onRetry(): void }): JSX.Element {
  const { error } = props;
  // Opened in the system browser by the app's navigation guard (apps/desktop/src-tauri/src/navigation.rs).
  const guide = error.guide_url !== null && error.guide_url.startsWith("https://") ? error.guide_url : null;
  return (
    <div class="warning" role="alert">
      <p>{error.message}</p>
      {error.detail !== null && <p>{error.detail}</p>}
      {error.guide_url !== null && <p>{VIRTUALIZATION_GUIDE}</p>}
      {guide !== null && (
        <p>
          <a href={guide} target="_blank" rel="noopener noreferrer">
            How to turn on virtualization
          </a>
        </p>
      )}
      {error.try_again && (
        <p class="row">
          <button type="button" disabled={props.busy} onClick={props.onRetry}>
            Try again
          </button>
        </p>
      )}
    </div>
  );
}

/** Step 1: what P2PC does and does not do, and the choice of the automatic checks, with nothing chosen. */
function Welcome(props: { busy: boolean; onStart(checks: boolean): void }): JSX.Element {
  const [checks, setChecks] = useState<boolean | null>(null);
  return (
    <>
      <ul>
        {WELCOME_LINES.map((line) => (
          <li key={line}>{line}</li>
        ))}
      </ul>
      <fieldset class="pc-choices">
        <legend>{UPDATE_CHECKS_QUESTION}</legend>
        <label class="pc-check">
          <input type="radio" name="update-checks" checked={checks === true} onChange={() => setChecks(true)} /> Yes
        </label>
        <label class="pc-check">
          <input type="radio" name="update-checks" checked={checks === false} onChange={() => setChecks(false)} /> No
        </label>
      </fieldset>
      <p class="muted">{CHANGE_LATER}</p>
      <p class="row">
        <button
          type="button"
          class="primary"
          disabled={checks === null || props.busy}
          onClick={() => {
            if (checks !== null) props.onStart(checks);
          }}
        >
          Start
        </button>
      </p>
    </>
  );
}

/** Steps 2 and 2a. */
function Checks(props: { view: SetupView; busy: boolean; onCheck(): void; onInstallWsl(): void }): JSX.Element {
  const { view, busy } = props;
  const checks = view.checks;
  return (
    <>
      {view.reboot_pending && checks === null && (
        <>
          <p>{RESTART_FOR_WSL}</p>
          <p class="row">
            <button type="button" disabled={busy} onClick={props.onCheck}>
              I restarted: check again
            </button>
          </p>
        </>
      )}
      {checks !== null && (
        <>
          {checks.passed && <p>{CHECKS_PASSED}</p>}
          {checks.failures.map((failure) => (
            <p key={failure.message} class="error">
              {failure.message}
            </p>
          ))}
          {checks.warnings.map((warning) => (
            <p key={warning} class="warning">
              {warning}
            </p>
          ))}
          {checks.install_wsl && !view.reboot_pending && (
            <>
              <p>{INSTALL_WSL}</p>
              <p class="row">
                <button type="button" class="primary" disabled={busy} onClick={props.onInstallWsl}>
                  Install WSL
                </button>
              </p>
            </>
          )}
          {view.reboot_pending && <p>{RESTART_FOR_WSL}</p>}
          {!checks.passed && view.error === null && !checks.install_wsl && (
            <p class="row">
              <button type="button" disabled={busy} onClick={props.onCheck}>
                Check again
              </button>
            </p>
          )}
        </>
      )}
      <Download download={view.download} />
    </>
  );
}

function Download({ download }: { download: DownloadView }): JSX.Element | null {
  const line = downloadLine(download.state, download.done, download.total, download.error?.message ?? null);
  return line === null ? null : <p class="muted">{line}</p>;
}

/** Step 3: the share, filled once from the app's limits and defaults (a poll does not reset it). */
function ShareStep(props: {
  share: ShareView;
  busy: boolean;
  onContinue(request: ShareRequest, keepAwake: boolean): void;
}): JSX.Element {
  const { share } = props;
  const memoryMax = Math.floor(share.memory_mb_max / MIB_PER_GIB);
  const [cpu, setCpu] = useState(String(share.chosen?.cpu ?? share.cpu_default));
  const [memory, setMemory] = useState(
    String(Math.min(memoryMax, Math.floor((share.chosen?.memory_mb ?? share.memory_mb_default) / MIB_PER_GIB))),
  );
  const [gpu, setGpu] = useState(share.chosen?.gpu ?? share.gpu_default);
  const [disk, setDisk] = useState(String(share.chosen?.share_gib ?? share.disk_default_gib ?? share.disk_min_gib));
  const [keepAwake, setKeepAwake] = useState(false);
  // §8.10: the memory switch is on at first run, "Share on battery" off. Shown, and sent, only when the node's agent
  // has live capacity.
  const live = share.live_capacity;
  const [memoryAvailable, setMemoryAvailable] = useState((share.chosen?.memory_mode ?? "available") === "available");
  const [onBattery, setOnBattery] = useState(share.chosen?.on_battery === "run");
  const capped = live && memoryAvailable;
  const diskGib = Number(disk);
  return (
    <>
      <p class="field">
        <label>
          CPU cores
          <input
            type="number"
            min={1}
            max={share.cpu_max}
            step={1}
            value={cpu}
            onInput={(event) => setCpu(event.currentTarget.value)}
          />
        </label>
      </p>
      <p class="field">
        <label>
          {/* docs/beta-guide.md quotes "RAM (GiB)": it stays written out. */}
          {capped ? `${MEMORY_CAP_LABEL} (GiB)` : "RAM (GiB)"}
          <input
            type="number"
            min={1}
            max={memoryMax}
            step={1}
            value={memory}
            onInput={(event) => setMemory(event.currentTarget.value)}
          />
        </label>
      </p>
      {live && <MemorySwitch checked={memoryAvailable} onChange={setMemoryAvailable} />}
      {share.gpu_offerable && (
        <p>
          <label class="pc-check">
            <input type="checkbox" checked={gpu} onChange={(event) => setGpu(event.currentTarget.checked)} /> Share
            the GPU
          </label>
        </p>
      )}
      <p class="field">
        <label>
          Disk space for P2PC: <strong>{`${disk} GiB`}</strong>
          <input
            type="range"
            class="pc-range"
            min={share.disk_min_gib ?? 1}
            max={share.disk_max_gib ?? 1}
            step={1}
            value={disk}
            onInput={(event) => setDisk(event.currentTarget.value)}
          />
        </label>
      </p>
      <p class="muted">{templatesNote(share.templates_gib)}</p>
      {diskGib < share.templates_gib && <p class="warning">{templatesWarning(share.templates_gib)}</p>}
      <p>
        <label class="pc-check">
          <input
            type="checkbox"
            checked={keepAwake}
            onChange={(event) => setKeepAwake(event.currentTarget.checked)}
          />{" "}
          Keep this PC awake while sharing
        </label>
      </p>
      {live && <BatterySwitch checked={onBattery} onChange={setOnBattery} />}
      <p class="row">
        <button
          type="button"
          class="primary"
          disabled={props.busy}
          onClick={() =>
            props.onContinue(
              {
                cpu: Number(cpu),
                memory_mb: Number(memory) * MIB_PER_GIB,
                gpu: share.gpu_offerable && gpu,
                share_gib: diskGib,
                ...(live
                  ? { memory_mode: memoryAvailable ? "available" : "fixed", on_battery: onBattery ? "run" : "pause" }
                  : {}),
              },
              keepAwake,
            )
          }
        >
          Continue
        </button>
      </p>
    </>
  );
}

/** Step 5: the pairing code, and every phone that used a code of this step, each with "not you? Revoke" (§5.3). */
function Phone(props: {
  phone: PhoneView | null;
  busy: boolean;
  onCode(): void;
  onRevoke(id: string): void;
  onFinish(): void;
}): JSX.Element {
  const { phone, busy } = props;
  const paired = phone?.paired ?? [];
  const kept = paired.filter((device) => !device.revoked);
  return (
    <>
      {phone?.qr ? (
        <>
          <p>{SCAN_CODE}</p>
          <Qr qr={phone.qr} label={QR_LABEL} />
          {phone.web_app_url !== null && <p class="muted">{openOnPhone(phone.web_app_url)}</p>}
          {kept.length === 0 && (
            <>
              {phone.watching && <p class="muted">{WAITING_FOR_PHONE}</p>}
              <p class="row">
                <button type="button" disabled={busy} onClick={props.onCode}>
                  New code
                </button>
              </p>
            </>
          )}
        </>
      ) : (
        <>
          <p>{PAIR_PHONE_HINT}</p>
          <p class="row">
            <button type="button" class="primary" disabled={busy} onClick={props.onCode}>
              Show the pairing code
            </button>
          </p>
        </>
      )}
      {paired.length > 0 && (
        <ul class="cards">
          {paired.map((device) => (
            <li key={device.id}>
              {/* One line, as §5.3 step 5 words it: "Paired: <platform> — not you? Revoke". */}
              <span>
                {`${pairedPhone(device.platform)} ${device.revoked ? REVOKED : NOT_YOU}`}
                {!device.revoked && (
                  <>
                    {" "}
                    <button type="button" class="plain" disabled={busy} onClick={() => props.onRevoke(device.id)}>
                      {REVOKE}
                    </button>
                  </>
                )}
              </span>
            </li>
          ))}
        </ul>
      )}
      <p class="row">
        {kept.length > 0 ? (
          <button type="button" class="primary" disabled={busy} onClick={props.onFinish}>
            Continue
          </button>
        ) : (
          <button type="button" disabled={busy} onClick={props.onFinish}>
            Skip for now
          </button>
        )}
      </p>
    </>
  );
}
