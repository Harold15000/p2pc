// SPDX-License-Identifier: Apache-2.0
//
// `/settings` (H2 §9.2): this device (name, scopes, "Forget this cloud" = revoke itself on the hub, then forget the
// pairing here), the versions (web app, hub, API), the relay in use, and "How to verify this app" (§9.6). It sends
// nothing to the hub but what the session allows (§14.3).

import type { JSX } from "preact";
import { useEffect, useRef, useState } from "preact/hooks";

import { serverOf } from "../hub/session";
import type { AppContext } from "../shell/context";
import type { PageDef, PageProps } from "../shell/pages";
import { VerifyHelp } from "../ui/help";
import { FORGET_LOCALLY_WARNING, type ForgetMessage, displayHubName, forgetMessage } from "../ui/messages";

/** What each scope of the hub (`p2pc_proto::api::Scope`) lets this device do, in plain words. */
const SCOPE_WORDS: ReadonlyMap<string, string> = new Map([
  ["admin", "Manage your cloud"],
  ["jobs:write", "Run jobs"],
  ["jobs:read", "See jobs"],
  ["nodes:read", "See your PCs"],
  ["nodes:write", "Manage your PCs"],
  ["services:connect", "Open running apps"],
  ["templates:launch", "Start apps"],
  ["blobs:write", "Upload files"],
  ["nodes:invite", "Add PCs"],
  ["nodes:join", "Let PCs join"],
]);

/** A scope in plain words; a scope from a newer hub, which this build has no words for, as it is. */
export function scopeWords(scope: string): string {
  return SCOPE_WORDS.get(scope) ?? scope;
}

function SettingsPage({ app }: PageProps): JSX.Element {
  const device = app.device;
  const server = serverOf(app.state);
  const hubName = displayHubName(server?.hubName ?? device?.paired?.hubName);
  return (
    <div class="settings">
      <h1>Settings</h1>
      <section aria-labelledby="this-device">
        <h2 id="this-device">This device</h2>
        <dl>
          <dt>Name</dt>
          <dd>{device?.label ?? ""}</dd>
          <dt>Paired with</dt>
          <dd>{hubName}</dd>
          <dt>Allowed to</dt>
          <dd>
            <ul class="plain">
              {(device?.paired?.scopes ?? []).map((scope) => (
                <li key={scope} title={scope}>
                  {scopeWords(scope)}
                </li>
              ))}
            </ul>
          </dd>
        </dl>
        <Forget app={app} hubName={hubName} />
      </section>
      <section aria-labelledby="versions">
        <h2 id="versions">Versions</h2>
        <dl>
          <dt>Web app version</dt>
          <dd>{app.build.webVersion}</dd>
          <dt>Hub version</dt>
          <dd>{server?.version ?? "Unknown"}</dd>
          <dt>API version</dt>
          <dd>{server === null ? "Unknown" : String(server.apiVersion)}</dd>
          <dt>Oldest hub this web app works with</dt>
          <dd>{app.build.minHubVersion}</dd>
        </dl>
      </section>
      <section aria-labelledby="connection">
        <h2 id="connection">Connection</h2>
        <dl>
          <dt>Relay in use</dt>
          <dd>{app.session?.relay() ?? "Not connected"}</dd>
        </dl>
      </section>
      <section aria-labelledby="verify">
        <h2 id="verify">How to verify this app</h2>
        <VerifyHelp build={app.build} />
      </section>
    </div>
  );
}

type ForgetView =
  | { kind: "idle" }
  | { kind: "confirm" }
  | { kind: "working" }
  | { kind: "failed"; message: ForgetMessage };

const FORGET_FAILED: ForgetMessage = { text: "Something went wrong. Try again.", offerLocal: false };

function Forget({ app, hubName }: { app: AppContext; hubName: string }): JSX.Element {
  const [view, setView] = useState<ForgetView>({ kind: "idle" });
  const mounted = useRef(true);
  useEffect(
    () => () => {
      mounted.current = false;
    },
    [],
  );

  const forget = async (): Promise<void> => {
    setView({ kind: "working" });
    let message: ForgetMessage | null;
    try {
      const outcome = await app.forget();
      // Forgotten: the shell takes the browser to /pair.
      message = outcome === "forgotten" ? null : forgetMessage(outcome);
    } catch {
      message = FORGET_FAILED;
    }
    if (mounted.current && message !== null) setView({ kind: "failed", message });
  };

  const forgetHere = async (): Promise<void> => {
    setView({ kind: "working" });
    try {
      await app.forgetLocally();
    } catch {
      if (mounted.current) setView({ kind: "failed", message: FORGET_FAILED });
    }
  };

  switch (view.kind) {
    case "idle":
      return (
        <button type="button" class="danger" onClick={() => setView({ kind: "confirm" })}>
          Forget this cloud
        </button>
      );
    case "confirm":
      return (
        <div class="confirm">
          <p>
            Your hub will revoke this device, and this browser will forget {hubName}. To use it again, you pair again.
          </p>
          <button type="button" class="danger" onClick={() => void forget()}>
            Yes, forget this cloud
          </button>
          <button type="button" onClick={() => setView({ kind: "idle" })}>
            Cancel
          </button>
        </div>
      );
    case "working":
      return (
        <p class="muted" role="status">
          Forgetting...
        </p>
      );
    case "failed":
      return (
        <div class="confirm">
          <p class="error" role="alert">
            {view.message.text}
          </p>
          {view.message.offerLocal && (
            <>
              <p class="warning">{FORGET_LOCALLY_WARNING}</p>
              <button type="button" class="danger" onClick={() => void forgetHere()}>
                Forget on this device only
              </button>
            </>
          )}
          <button type="button" onClick={() => setView({ kind: "idle" })}>
            Cancel
          </button>
        </div>
      );
  }
}

export const page: PageDef = { path: "/settings", title: "Settings", nav: 90, component: SettingsPage };
