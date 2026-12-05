// SPDX-License-Identifier: Apache-2.0
//
// The uninstaller's cleanup (H2 §8.7, T2-45): `P2PC.exe --uninstall-cleanup` opens `uninstall.html`, the same page as
// the window's, and its app has only `uninstall_view`, `uninstall_run` and `uninstall_finish`
// (apps/desktop/src-tauri/src/uninstall/glue.rs). Closing the window before "Uninstall" is a cancel: the uninstaller
// then stops and changes nothing.

import type { JSX } from "preact";
import { useEffect, useState } from "preact/hooks";

import {
  UNINSTALL_HUB_OK,
  UNINSTALL_WHAT,
  UNINSTALL_WORKING,
  commandMessage,
  uninstallLog,
  uninstallStopped,
} from "../messages";
import { type NativeApp, commandErrorOf } from "../native";
import type { CleanupOutcome, UninstallView } from "../views";

/** The page's file: the uninstaller's window opens it by this name. */
const PAGE = "uninstall.html";

/** Whether the window's address is the uninstaller's page. */
export function isUninstallWindow(pathname: string): boolean {
  return pathname === `/${PAGE}`;
}

type Phase =
  | { at: "loading" }
  | { at: "confirm"; view: UninstallView }
  | { at: "working"; view: UninstallView }
  | { at: "finished"; lines: string[]; log: string }
  | { at: "failed"; message: string };

export function Uninstall({ native }: { native: NativeApp }): JSX.Element {
  const [phase, setPhase] = useState<Phase>({ at: "loading" });
  const [hubConfirmed, setHubConfirmed] = useState(false);
  const [deleteBackups, setDeleteBackups] = useState(false);

  useEffect(() => {
    native.uninstallView().then(
      (view) => setPhase({ at: "confirm", view }),
      (reason: unknown) => setPhase({ at: "failed", message: commandMessage(commandErrorOf(reason).code) }),
    );
  }, [native]);

  function finish(): void {
    native.uninstallFinish().catch((reason: unknown) => {
      setPhase({ at: "failed", message: commandMessage(commandErrorOf(reason).code) });
    });
  }

  async function run(view: UninstallView): Promise<void> {
    setPhase({ at: "working", view });
    let outcome: CleanupOutcome;
    try {
      outcome = await native.uninstallRun({ hub_confirmed: hubConfirmed, delete_failed_backups: deleteBackups });
    } catch (reason) {
      setPhase({ at: "failed", message: commandMessage(commandErrorOf(reason).code) });
      return;
    }
    if (outcome.outcome === "cancelled") {
      setPhase({ at: "confirm", view });
    } else if (outcome.outcome === "done") {
      setPhase({ at: "finished", lines: outcome.lines, log: outcome.log });
    } else {
      setPhase({ at: "finished", lines: [uninstallStopped(outcome.message)], log: outcome.log });
    }
  }

  let body: JSX.Element | null = null;
  if (phase.at === "confirm") {
    const { view } = phase;
    const hub = view.hub_consequence;
    body = (
      <section>
        <p>{UNINSTALL_WHAT}</p>
        {hub !== null && (
          <div>
            <p class="warning">{hub}</p>
            <p>
              <label class="pc-check">
                <input
                  type="checkbox"
                  checked={hubConfirmed}
                  onChange={(event) => setHubConfirmed(event.currentTarget.checked)}
                />{" "}
                {UNINSTALL_HUB_OK}
              </label>
            </p>
          </div>
        )}
        {view.kept_backups.length > 0 && (
          <div>
            {view.kept_backup_reason !== null && <p>{view.kept_backup_reason}</p>}
            <ul>
              {view.kept_backups.map((backup) => (
                <li key={backup}>{backup}</li>
              ))}
            </ul>
            <p>
              <label class="pc-check">
                <input
                  type="checkbox"
                  checked={deleteBackups}
                  onChange={(event) => setDeleteBackups(event.currentTarget.checked)}
                />{" "}
                {view.delete_backups_label}
              </label>
            </p>
          </div>
        )}
        <p class="row">
          <button
            type="button"
            class="danger"
            disabled={hub !== null && !hubConfirmed}
            onClick={() => void run(view)}
          >
            Uninstall
          </button>
          <button type="button" onClick={finish}>
            Cancel
          </button>
        </p>
      </section>
    );
  } else if (phase.at === "working") {
    body = (
      <p class="muted" role="status">
        {UNINSTALL_WORKING}
      </p>
    );
  } else if (phase.at === "finished") {
    body = (
      <section role="status">
        <ul>
          {phase.lines.map((line, index) => (
            <li key={index}>{line}</li>
          ))}
        </ul>
        <p>{uninstallLog(phase.log)}</p>
        <p class="row">
          <button type="button" onClick={finish}>
            Close
          </button>
        </p>
      </section>
    );
  } else if (phase.at === "failed") {
    body = (
      <section>
        <p class="error" role="alert">
          {phase.message}
        </p>
        <p class="row">
          <button type="button" onClick={finish}>
            Close
          </button>
        </p>
      </section>
    );
  }

  return (
    <main class="content">
      <h1>Uninstall P2PC</h1>
      {body}
    </main>
  );
}
