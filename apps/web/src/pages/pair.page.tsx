// SPDX-License-Identifier: Apache-2.0
//
// `/pair` (H2 §9.2, §5.3, §9.3). It pairs with the ticket that the QR code's address carried (the shell took it out of
// the address before anything else ran, §5.2), or with one scanned with the camera or pasted. On iOS in a browser tab
// it does not use the ticket: it shows the three steps to the Home Screen first, and pairs in the tab only if asked.

import type { JSX } from "preact";
import { useEffect, useRef, useState } from "preact/hooks";

import type { PairOutcome } from "../pairing/flow";
import { needsHomeScreenFirst } from "../pairing/platform";
import { ticketFromScan } from "../pairing/ticket";
import type { AppContext } from "../shell/context";
import type { PageDef, PageProps } from "../shell/pages";
import { OwnCopyHelp } from "../ui/help";
import { SAFARI_MAY_FORGET, displayHubName, pairMessage } from "../ui/messages";
import { QrScanner } from "../ui/QrScanner";

type Refusal = Exclude<PairOutcome, { kind: "paired" }>;

type View =
  | { kind: "home_screen_first" }
  | { kind: "choose" }
  | { kind: "scanning" }
  | { kind: "pairing" }
  | { kind: "paired"; hubName: string }
  | { kind: "refused"; outcome: Refusal; ticket: string };

function PairPage({ app }: PageProps): JSX.Element {
  const [ticket] = useState(() => app.takePendingTicket());
  const inSafariTab = needsHomeScreenFirst(app.platform);
  const [view, setView] = useState<View>(() =>
    inSafariTab ? { kind: "home_screen_first" } : ticket !== null ? { kind: "pairing" } : { kind: "choose" },
  );
  const mounted = useRef(true);
  useEffect(
    () => () => {
      mounted.current = false;
    },
    [],
  );

  const pairWith = async (text: string): Promise<void> => {
    setView({ kind: "pairing" });
    const outcome = await app.pair(text);
    if (!mounted.current) return;
    setView(
      outcome.kind === "paired"
        ? { kind: "paired", hubName: outcome.record.paired?.hubName ?? "" }
        : { kind: "refused", outcome, ticket: text },
    );
  };

  useEffect(() => {
    if (!inSafariTab && ticket !== null) void pairWith(ticket);
    // Once, with the ticket the page was opened with.
  }, []);

  switch (view.kind) {
    case "home_screen_first":
      return (
        <HomeScreenFirst
          onAnyway={() => {
            if (ticket !== null) void pairWith(ticket);
            else setView({ kind: "choose" });
          }}
        />
      );
    case "choose":
      return app.device !== null ? (
        <AlreadyPaired app={app} />
      ) : (
        <Choose
          inSafariTab={inSafariTab}
          onScan={() => setView({ kind: "scanning" })}
          onTicket={(pasted) => void pairWith(pasted)}
        />
      );
    case "scanning":
      return (
        <QrScanner
          camera={app.camera}
          onTicket={(scanned) => void pairWith(scanned)}
          onCancel={() => setView({ kind: "choose" })}
        />
      );
    case "pairing":
      return (
        <section>
          <h1>Pairing</h1>
          <p class="muted" role="status">
            Pairing with your hub...
          </p>
        </section>
      );
    case "paired":
      return <Paired app={app} hubName={view.hubName} inSafariTab={inSafariTab} />;
    case "refused":
      return (
        <Refused
          app={app}
          outcome={view.outcome}
          onRetry={() => void pairWith(view.ticket)}
          onBack={() => setView({ kind: "choose" })}
        />
      );
  }
}

function HomeScreenFirst({ onAnyway }: { onAnyway(): void }): JSX.Element {
  return (
    <section>
      <h1>Add P2PC to your Home Screen first</h1>
      <p>Safari forgets what a site stores after 7 days without use. P2PC on your Home Screen keeps its pairing.</p>
      <ol class="steps">
        <li>
          <strong>Add to Home Screen</strong>
          <span class="muted">: tap the Share button, then Add to Home Screen.</span>
        </li>
        <li>
          <strong>Open P2PC from your Home Screen</strong>
        </li>
        <li>
          <strong>Tap Scan and scan the same QR code again</strong>
        </li>
      </ol>
      <button type="button" class="secondary" onClick={onAnyway}>
        Use in Safari anyway
      </button>
      <p class="warning">{SAFARI_MAY_FORGET}</p>
    </section>
  );
}

function Choose(props: { inSafariTab: boolean; onScan(): void; onTicket(ticket: string): void }): JSX.Element {
  return (
    <section>
      <h1>Pair this device</h1>
      <p>On your hub PC, open the P2PC app and show a pairing code. Then scan it here.</p>
      {props.inSafariTab && <p class="warning">{SAFARI_MAY_FORGET}</p>}
      <button type="button" class="primary" onClick={props.onScan}>
        Scan pairing code
      </button>
      <PasteLink onTicket={props.onTicket} />
    </section>
  );
}

function PasteLink({ onTicket }: { onTicket(ticket: string): void }): JSX.Element {
  const field = useRef<HTMLInputElement>(null);
  const [wrong, setWrong] = useState(false);
  const submit = (): void => {
    // Read from the field itself: what it holds now, however it got there (typed, pasted, filled in).
    const ticket = ticketFromScan((field.current?.value ?? "").trim());
    if (ticket === null) setWrong(true);
    else onTicket(ticket);
  };
  return (
    <div class="paste">
      <label for="pair-link">Or paste the pairing link</label>
      <div class="row">
        <input
          ref={field}
          id="pair-link"
          type="text"
          autocomplete="off"
          autocapitalize="off"
          spellcheck={false}
          onInput={() => setWrong(false)}
        />
        <button type="button" onClick={submit}>
          Pair
        </button>
      </div>
      {wrong && (
        <p class="error" role="alert">
          This is not a P2PC pairing link.
        </p>
      )}
    </div>
  );
}

function Paired(props: { app: AppContext; hubName: string; inSafariTab: boolean }): JSX.Element {
  const { app } = props;
  const offer = app.installOffer;
  return (
    <section>
      <h1>Paired with {displayHubName(props.hubName)}</h1>
      {props.inSafariTab && <p class="warning">{SAFARI_MAY_FORGET}</p>}
      {offer !== null && !app.platform.standalone && (
        <div class="row">
          <p>Install P2PC to open it like an app.</p>
          <button type="button" onClick={() => void offer.prompt()}>
            Install
          </button>
        </div>
      )}
      <button type="button" class="primary" onClick={() => app.router.navigate("/")}>
        Continue
      </button>
    </section>
  );
}

function Refused(props: { app: AppContext; outcome: Refusal; onRetry(): void; onBack(): void }): JSX.Element {
  const message = pairMessage(props.outcome);
  return (
    <section>
      <h1>Not paired</h1>
      <p class="error" role="alert">
        {message.text}
      </p>
      {props.outcome.kind === "relay_not_allowed" && <OwnCopyHelp build={props.app.build} />}
      {message.retry && (
        <button type="button" class="primary" onClick={props.onRetry}>
          Try again
        </button>
      )}
      <button type="button" onClick={props.onBack}>
        Use another pairing code
      </button>
    </section>
  );
}

function AlreadyPaired({ app }: { app: AppContext }): JSX.Element {
  return (
    <section>
      <h1>This browser is paired</h1>
      <p>
        It is paired with {displayHubName(app.device?.paired?.hubName)}. To pair it with another cloud, use Forget this cloud in
        Settings first.
      </p>
      <p>
        <a href="#/">Go to the home page</a>
      </p>
    </section>
  );
}

export const page: PageDef = { path: "/pair", title: "Pair", unpaired: true, component: PairPage };
