// SPDX-License-Identifier: Apache-2.0
//
// "Join my cloud" (H2 §5.4 PC side): first run's step 4 (§8.2), and "Join another cloud" or "Join again" (§8.8). The
// app makes the invite, serves it with a relay-only listener, keeps the listener nonce and the join token, and joins
// (apps/desktop/src-tauri/src/invite). The window shows its `JoinView` and sends the owner's choices:
//
// - a new invite, at once when the screen opens on none, and "Start again" after one ended;
// - "Cancel", which closes the invite; leaving the screen closes it too. A join that runs goes on;
// - "Join", offered only with the hub phrase (§5.4 step 7), never after `hub_mismatch`;
// - "Paste invite" (§5.4 "Fallback"): the text goes to the app, which gives it to the agent through stdin; the field
//   is emptied at once;
// - "Start sharing", before the node of a pasted invite takes work.
//
// The window asks the app again while an invite is shown or a join runs.

import type { JSX } from "preact";
import { useEffect, useRef, useState } from "preact/hooks";

import type { DesktopPageDef, DesktopPageProps } from "../context";
import {
  JOINED,
  JOIN_ACTIONS,
  JOIN_APPROVAL_WORDS,
  JOIN_APPROVE_ON_HUB,
  JOIN_COMPARE,
  JOIN_DONE,
  JOIN_EXPIRED,
  JOIN_HUB_MISMATCH,
  JOIN_ONLY_IF_APPROVED,
  JOIN_QR_LABEL,
  JOIN_SCAN,
  JOIN_STOPPED,
  NODE_PHRASE_WORDS,
  PASTE_INVITE_HINT,
  PASTE_INVITE_LABEL,
  STARTING,
  START_SHARING_ASKS,
  commandMessage,
  joinCloudName,
} from "../messages";
import { commandErrorOf } from "../native";
import { Qr } from "../setup/Qr";
import type { JoinPhase, JoinView } from "../views";

/** How often the screen asks the app again while an invite is shown or a join runs. */
export const JOIN_POLL_MS = 2000;

/** What changes without a click: the screen asks the app again while in one of these. */
const MOVING: ReadonlySet<JoinPhase> = new Set(["starting", "waiting", "opened", "joining"]);
/** Where a new invite, or a pasted one, may start. */
const OPEN_TO_JOIN: ReadonlySet<JoinPhase> = new Set([
  "idle",
  "waiting",
  "hub_mismatch",
  "expired",
  "stopped",
  "failed",
]);
/** Where an invite is held: "Cancel" closes it. */
const HOLDS_INVITE: ReadonlySet<JoinPhase> = new Set(["starting", "waiting", "opened", "handed"]);
/** Where nothing is held or runs: "Back" leaves. */
const ENDED: ReadonlySet<JoinPhase> = new Set(["idle", "hub_mismatch", "expired", "stopped", "failed"]);

export const page: DesktopPageDef = { path: "/join", title: "Join my cloud", duringSetup: true, component: Join };

function Join({ desktop }: DesktopPageProps): JSX.Element {
  const { native } = desktop;
  const [view, setView] = useState<JoinView | null>(null);
  // The action running from this window, by its words, or null.
  const [action, setAction] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [pasted, setPasted] = useState("");
  // Answers are shown in the order the window asked for them.
  const asked = useRef(0);
  const shown = useRef(0);
  const acting = useRef(false);
  // The screen asked for its invite: one per opening.
  const started = useRef(false);

  function take(ticket: number, next: JoinView): void {
    if (ticket < shown.current) return;
    shown.current = ticket;
    setView(next);
  }

  async function refresh(): Promise<void> {
    // An action's answer brings the view: a look meanwhile would only race it.
    if (acting.current) return;
    const ticket = ++asked.current;
    try {
      take(ticket, await native.joinStatus());
    } catch (reason) {
      setError(commandMessage(commandErrorOf(reason).code));
    }
  }

  async function act(call: () => Promise<JoinView>, words: string): Promise<void> {
    acting.current = true;
    setAction(words);
    setError(null);
    try {
      take(++asked.current, await call());
    } catch (reason) {
      setError(commandMessage(commandErrorOf(reason).code));
      try {
        take(++asked.current, await native.joinStatus());
      } catch {
        // The view itself failed: the error above is shown.
      }
    } finally {
      acting.current = false;
      setAction(null);
    }
  }

  // The screen as the app has it; leaving it closes the invite it shows (the app keeps a join that runs).
  useEffect(() => {
    void refresh();
    return () => {
      native.joinCancel().catch(() => {});
    };
  }, []);

  // No invite yet: one is made at once (§5.4 step 1), once per opening of the screen.
  useEffect(() => {
    if (view?.phase !== "idle" || started.current) return;
    started.current = true;
    void act(() => native.joinStart(), JOIN_ACTIONS.making);
  }, [view]);

  const moving = view !== null && MOVING.has(view.phase);
  useEffect(() => {
    if (!moving) return;
    return desktop.every(JOIN_POLL_MS, () => void refresh());
  }, [moving]);

  // The PC joined: first run is over, and the shell shows the app's new state.
  const done = view?.phase === "done";
  useEffect(() => {
    if (done) void desktop.refresh();
  }, [done]);

  if (view === null) {
    return (
      <section>
        <h1>Join my cloud</h1>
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

  const busy = action !== null;
  const leave = (): void => desktop.router.navigate("/");

  async function cancel(): Promise<void> {
    try {
      await native.joinCancel();
    } catch {
      // Leaving the screen closes the invite too.
    }
    leave();
  }

  function pasteInvite(): void {
    // The text is single use: it leaves the field at once, for the app.
    const invite = pasted;
    setPasted("");
    void act(() => native.joinPaste(invite), JOIN_ACTIONS.joining);
  }

  const startAgain = (
    <button
      type="button"
      class="primary"
      disabled={busy}
      onClick={() => void act(() => native.joinStart(), JOIN_ACTIONS.making)}
    >
      Start again
    </button>
  );

  let shownPhase: JSX.Element | null;
  switch (view.phase) {
    case "idle":
      // Before the first invite, its making is said below; after one, the invite was closed.
      shownPhase = started.current && !busy ? <Ended words={null}>{startAgain}</Ended> : null;
      break;
    case "starting":
      shownPhase = (
        <p class="muted" role="status">
          {JOIN_ACTIONS.making}
        </p>
      );
      break;
    case "waiting":
      shownPhase = (
        <>
          {view.qr !== null && <Qr qr={view.qr} label={JOIN_QR_LABEL} />}
          <p>{JOIN_SCAN}</p>
        </>
      );
      break;
    case "opened":
      shownPhase = (
        <>
          <p>{JOIN_APPROVAL_WORDS}</p>
          <Phrase words={view.approval_phrase} label="The approval phrase" />
          <p>{JOIN_APPROVE_ON_HUB}</p>
        </>
      );
      break;
    case "handed":
      shownPhase = (
        <>
          {view.hub_name !== null && <p>{joinCloudName(view.hub_name)}</p>}
          <Phrase words={view.hub_phrase} label="The hub phrase" />
          <p>{JOIN_COMPARE}</p>
          <p class="warning">{JOIN_ONLY_IF_APPROVED}</p>
          <p class="row">
            <button
              type="button"
              class="primary"
              disabled={busy}
              onClick={() => void act(() => native.joinConfirm(), JOIN_ACTIONS.joining)}
            >
              Join
            </button>
          </p>
        </>
      );
      break;
    case "hub_mismatch":
      shownPhase = (
        <Ended words={JOIN_HUB_MISMATCH} alert>
          {startAgain}
        </Ended>
      );
      break;
    case "expired":
      shownPhase = <Ended words={JOIN_EXPIRED}>{startAgain}</Ended>;
      break;
    case "stopped":
      shownPhase = <Ended words={JOIN_STOPPED}>{startAgain}</Ended>;
      break;
    case "joining":
      shownPhase = (
        <p class="muted" role="status">
          {JOIN_ACTIONS.joining}
        </p>
      );
      break;
    case "confirm":
      shownPhase = (
        <>
          <p>{JOINED}</p>
          {view.node_phrase !== null && (
            <>
              <p>{NODE_PHRASE_WORDS}</p>
              <Phrase words={view.node_phrase} label="This PC's node phrase" />
            </>
          )}
          {view.error !== null && (
            <p class="error" role="alert">
              {view.error.message}
            </p>
          )}
          <p>{START_SHARING_ASKS}</p>
          <p class="row">
            <button
              type="button"
              class="primary"
              disabled={busy}
              onClick={() => void act(() => native.joinStartSharing(), JOIN_ACTIONS.starting)}
            >
              Start sharing
            </button>
          </p>
        </>
      );
      break;
    case "done":
      shownPhase = (
        <>
          <p>{JOIN_DONE}</p>
          <p class="row">
            <button type="button" class="primary" onClick={leave}>
              Continue
            </button>
          </p>
        </>
      );
      break;
    case "failed":
      shownPhase = (
        <Ended words={view.error?.message ?? null} alert>
          {startAgain}
        </Ended>
      );
      break;
  }

  return (
    <section aria-live="polite">
      <h1>Join my cloud</h1>
      {shownPhase}
      {action !== null && (
        <p class="muted" role="status">
          {action}
        </p>
      )}
      {error !== null && (
        <p class="error" role="alert">
          {error}
        </p>
      )}
      {OPEN_TO_JOIN.has(view.phase) && (
        <div class="paste">
          <p class="muted">{PASTE_INVITE_HINT}</p>
          <label>
            {PASTE_INVITE_LABEL}
            <textarea
              class="pc-invite-text"
              rows={3}
              value={pasted}
              autocomplete="off"
              spellcheck={false}
              onInput={(event) => setPasted(event.currentTarget.value)}
            />
          </label>
          <p class="row">
            <button type="button" disabled={busy || pasted.trim() === ""} onClick={pasteInvite}>
              Join with this invite
            </button>
          </p>
        </div>
      )}
      {(HOLDS_INVITE.has(view.phase) || ENDED.has(view.phase)) && (
        <p class="row">
          {HOLDS_INVITE.has(view.phase) ? (
            <button type="button" onClick={() => void cancel()}>
              Cancel
            </button>
          ) : (
            <button type="button" disabled={busy} onClick={leave}>
              Back
            </button>
          )}
        </p>
      )}
    </section>
  );
}

/** An invite that ended, or a join that did not happen: what the app says, and a new invite. */
function Ended(props: { words: string | null; alert?: boolean; children: JSX.Element }): JSX.Element {
  return (
    <>
      {props.words !== null && (
        <p class={props.alert === true ? "warning" : undefined} role={props.alert === true ? "alert" : undefined}>
          {props.words}
        </p>
      )}
      <p class="row">{props.children}</p>
    </>
  );
}

/** A check phrase (§5.4, §5.5): its six words, as the app sends them. */
function Phrase({ words, label }: { words: string | null; label: string }): JSX.Element | null {
  if (words === null) return null;
  return (
    <ol class="phrase" aria-label={label}>
      {words.split(" ").map((word, i) => (
        // A phrase may hold a word twice, and its words never move: a word's place is its key.
        <li key={i}>{word}</li>
      ))}
    </ol>
  );
}
