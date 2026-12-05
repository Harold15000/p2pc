// SPDX-License-Identifier: Apache-2.0
//
// `/invite` (H2 §9.2, §5.4): the phone's side of joining another PC. The invite comes from the QR code on the new PC:
// scanned here, pasted as its link, or carried by the address the phone's camera app opened (the shell took it out of
// the address before anything else ran, §5.4 step 2). The page relays it to the hub as a join request, exchanges the
// nonces with the new PC, waits for the approval on the hub PC, hands the join token over and shows the hub phrase.
//
// The page never holds the listener nonce or the join token (the transport keeps them), and it shows nothing of the
// invite. An invite that a link carried is used only after the owner says so: a link can come from anywhere, and
// every join request shows up on the hub PC and counts against this device's few requests an hour. Leaving the page
// gives the join up and withdraws its request.

import type { JSX } from "preact";
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "preact/hooks";

import { SessionBlocked, serverOf } from "../hub/session";
import { type JoinEnv, JoinFlow, type JoinProblem, type JoinState, checkInvite } from "../invite/flow";
import { type Invite, decodeInvite, inviteFromScan } from "../invite/invite";
import { InviteScanner } from "../invite/InviteScanner";
import { APPROVE_ON_HUB, CHECK_HUB_PHRASE, joinMessage } from "../invite/messages";
import { takePendingInvite } from "../invite/pending";
import { needsHomeScreenFirst } from "../pairing/platform";
import type { AppContext } from "../shell/context";
import type { PageDef, PageProps } from "../shell/pages";
import { hashOf } from "../shell/router";
import { OwnCopyHelp } from "../ui/help";

type View =
  | { kind: "choose" }
  /** An invite that the address carried: the owner says whether to use it. */
  | { kind: "confirm"; invite: Invite }
  | { kind: "scanning" }
  /** The invite was not sent. */
  | { kind: "refused"; problem: JoinProblem }
  | { kind: "joining"; state: JoinState };

/** After these, the session's own state may have changed: the shell asks the hub again and says what it finds. */
const SESSION_PROBLEMS: ReadonlySet<JoinProblem> = new Set(["hub_unreachable", "blocked", "failed"]);

function InvitePage({ app, clock }: PageProps & { clock: () => number }): JSX.Element {
  const latest = useRef(app);
  latest.current = app;
  const flow = useRef<JoinFlow | null>(null);
  const env = useMemo<JoinEnv>(
    () => ({
      async join(invite) {
        const session = latest.current.session;
        if (session === null) {
          // A paired device whose session could not start shows as offline; asking again starts it.
          void latest.current.refresh();
          throw new SessionBlocked("offline");
        }
        return session.join(invite);
      },
      allowedRelays: app.build.relays,
      now: clock,
    }),
    [],
  );
  const [view, setView] = useState<View>(() => {
    // Taken even where it cannot be used, so that nothing keeps it.
    const pending = takePendingInvite();
    if (pending === null || app.device === null) return { kind: "choose" };
    const checked = checkInvite(pending, env);
    return checked.ok ? { kind: "confirm", invite: checked.invite } : { kind: "refused", problem: checked.problem };
  });

  /** Ends the join that runs, if any, and withdraws its request. */
  const giveUp = (): void => {
    const current = flow.current;
    flow.current = null;
    void current?.cancel();
  };

  // As the page goes: a layout effect's cleanup runs then, a passive effect's only after the next page is painted.
  useLayoutEffect(() => giveUp, []);

  const unpaired = app.device === null;
  useEffect(() => {
    if (!unpaired) return;
    giveUp();
    setView({ kind: "choose" });
  }, [unpaired]);

  const begin = (invite: Invite): void => {
    const started: JoinFlow = new JoinFlow(env, invite, (state) => {
      // A join that was given up says nothing more.
      if (flow.current !== started) return;
      setView({ kind: "joining", state });
      if (state.kind === "failed" && SESSION_PROBLEMS.has(state.problem)) void latest.current.refresh();
    });
    flow.current = started;
    setView({ kind: "joining", state: started.state });
    void started.run();
  };

  const offer = (text: string): void => {
    const checked = checkInvite(text, env);
    if (checked.ok) begin(checked.invite);
    else setView({ kind: "refused", problem: checked.problem });
  };

  const startAgain = (): void => {
    giveUp();
    setView({ kind: "choose" });
  };

  if (unpaired) return <NotPaired app={app} />;
  switch (view.kind) {
    case "choose":
      return <Choose onScan={() => setView({ kind: "scanning" })} onInvite={offer} />;
    case "confirm":
      return (
        <Confirm
          hubName={serverOf(app.state)?.hubName ?? app.device?.paired?.hubName ?? ""}
          onAdd={() => begin(view.invite)}
          onCancel={startAgain}
        />
      );
    case "scanning":
      return <InviteScanner camera={app.camera} onInvite={offer} onCancel={startAgain} />;
    case "refused":
      return (
        <section>
          <h1>The PC was not added</h1>
          <p class="error" role="alert">
            {joinMessage(view.problem)}
          </p>
          {view.problem === "relay_not_allowed" && <OwnCopyHelp build={app.build} />}
          <button type="button" onClick={startAgain}>
            Use another invite
          </button>
        </section>
      );
    case "joining":
      return <Joining state={view.state} onRetry={() => void flow.current?.run()} onStartAgain={startAgain} />;
  }
}

function NotPaired({ app }: { app: AppContext }): JSX.Element {
  return (
    <section>
      <h1>Add a PC</h1>
      <p>
        Only a device that is paired with your cloud can add a PC to it. Pair this device first, then scan the QR code
        on the new PC again.
      </p>
      {needsHomeScreenFirst(app.platform) && (
        <p>
          If P2PC is already on your Home Screen, open it from there and use Scan invite code: the app on the Home
          Screen keeps its own pairing.
        </p>
      )}
      <p>
        <a href={hashOf("/pair")}>Pair this device</a>
      </p>
    </section>
  );
}

function Choose(props: { onScan(): void; onInvite(invite: string): void }): JSX.Element {
  return (
    <section>
      <h1>Add a PC</h1>
      <p>On the new PC, open the P2PC app and choose to join a cloud. It shows a QR code: scan it here.</p>
      <button type="button" class="primary" onClick={props.onScan}>
        Scan invite code
      </button>
      <PasteLink onInvite={props.onInvite} />
    </section>
  );
}

function PasteLink({ onInvite }: { onInvite(invite: string): void }): JSX.Element {
  const field = useRef<HTMLInputElement>(null);
  const [wrong, setWrong] = useState(false);
  const submit = (): void => {
    const input = field.current;
    // Read from the field itself: what it holds now, however it got there (typed, pasted, filled in).
    const invite = inviteFromScan(input?.value ?? "");
    if (invite === null || !decodeInvite(invite).ok) {
      setWrong(true);
      return;
    }
    // The invite does not stay in the field.
    if (input !== null) input.value = "";
    onInvite(invite);
  };
  return (
    <div class="paste">
      <label for="invite-link">Or paste the invite link</label>
      <div class="row">
        <input
          ref={field}
          id="invite-link"
          type="text"
          autocomplete="off"
          autocapitalize="off"
          spellcheck={false}
          onInput={() => setWrong(false)}
        />
        <button type="button" onClick={submit}>
          Add
        </button>
      </div>
      {wrong && (
        <p class="error" role="alert">
          This is not a P2PC invite link.
        </p>
      )}
    </div>
  );
}

function Confirm(props: { hubName: string; onAdd(): void; onCancel(): void }): JSX.Element {
  return (
    <section>
      <h1>Add a PC to {props.hubName === "" ? "your cloud" : props.hubName}?</h1>
      <p>
        Go on only if you have just scanned the QR code on the screen of your own new PC. Your hub PC then asks you to
        approve it.
      </p>
      <div class="row">
        <button type="button" class="primary" onClick={props.onAdd}>
          Add this PC
        </button>
        <button type="button" onClick={props.onCancel}>
          Cancel
        </button>
      </div>
    </section>
  );
}

/** The hub phrase (§5.4 step 7): the six words that the new PC shows too. */
function HubPhrase({ words }: { words: readonly string[] }): JSX.Element {
  return (
    <ol class="phrase" aria-label="The six words">
      {words.map((word, index) => (
        <li key={index}>{word}</li>
      ))}
    </ol>
  );
}

function Working(props: { text: string; onCancel(): void }): JSX.Element {
  return (
    <section>
      <h1>Adding a PC</h1>
      <p class="muted" role="status">
        {props.text}
      </p>
      <button type="button" onClick={props.onCancel}>
        Cancel
      </button>
    </section>
  );
}

function Joining(props: { state: JoinState; onRetry(): void; onStartAgain(): void }): JSX.Element {
  const { state } = props;
  switch (state.kind) {
    case "requesting":
    case "cancelled":
      return <Working text="Asking your hub..." onCancel={props.onStartAgain} />;
    case "revealing":
      return <Working text="Reaching the new PC..." onCancel={props.onStartAgain} />;
    case "awaiting_approval":
      return (
        <section>
          <h1>Adding a PC</h1>
          <p role="status">
            <strong>{APPROVE_ON_HUB}</strong>
          </p>
          <p class="muted">
            The new PC shows six words, and your hub PC shows the request with six words. Approve it there only if
            they are the same.
          </p>
          <button type="button" onClick={props.onStartAgain}>
            Cancel
          </button>
        </section>
      );
    case "delivering":
      return (
        <section>
          <h1>Adding a PC</h1>
          <HubPhrase words={state.hubPhrase} />
          <p class="muted" role="status">
            Handing the invite over to the new PC...
          </p>
        </section>
      );
    case "done":
      return (
        <section>
          <h1>Check the words on the new PC</h1>
          <HubPhrase words={state.hubPhrase} />
          <p>{CHECK_HUB_PHRASE}</p>
          <div class="row">
            <button type="button" onClick={props.onStartAgain}>
              Add another PC
            </button>
          </div>
          <p>
            <a href={hashOf("/")}>Go to the home page</a>
          </p>
        </section>
      );
    case "failed":
      return (
        <section>
          <h1>{state.problem === "unconfirmed" ? "Look at the new PC" : "The PC was not added"}</h1>
          <p class="error" role="alert">
            {joinMessage(state.problem)}
          </p>
          {state.hubPhrase !== null && <HubPhrase words={state.hubPhrase} />}
          <div class="row">
            {state.retry && (
              <button type="button" class="primary" onClick={props.onRetry}>
                Try again
              </button>
            )}
            <button type="button" onClick={props.onStartAgain}>
              Start again
            </button>
          </div>
        </section>
      );
  }
}

/** The page, with the clock it reads an invite's expiry against. */
export function invitePage(clock: () => number = () => Date.now()): PageDef {
  const component = (props: PageProps): JSX.Element => <InvitePage app={props.app} clock={clock} />;
  return { path: "/invite", title: "Add a PC", nav: 80, unpaired: true, component };
}

export const page: PageDef = invitePage();
