// SPDX-License-Identifier: Apache-2.0
//
// The shell (H2 §9.2): the top bar with the hub's name and state, the navigation between pages, the banners of the
// session's state (among them §14.3's "Update the P2PC app on your hub PC"), and the page of the current route. A page
// that needs a paired device sends a browser that is not paired to `/pair`.

import type { JSX } from "preact";
import { useEffect, useMemo, useState } from "preact/hooks";

import { serverOf } from "../hub/session";
import { displayHubName, sessionBanner, stateLabel } from "../ui/messages";
import type { AppContext, Services } from "./context";
import { type PageDef, findPage } from "./pages";
import { hashOf } from "./router";
import { Shell, type ShellSnapshot } from "./shell";

export function App({ services }: { services: Services }): JSX.Element {
  const shell = useMemo(() => new Shell(services), [services]);
  const [snapshot, setSnapshot] = useState<ShellSnapshot>(shell.snapshot);
  const [route, setRoute] = useState(services.router.route);

  useEffect(() => {
    const stop = shell.subscribe(setSnapshot);
    void shell.start();
    return () => {
      stop();
      void shell.close();
    };
  }, [shell]);

  useEffect(() => services.router.subscribe(setRoute), [services.router]);

  // Back from the background, the connection may have gone: ask the hub again.
  useEffect(() => {
    const visible = (): void => {
      if (document.visibilityState === "visible") void shell.refresh();
    };
    document.addEventListener("visibilitychange", visible);
    return () => document.removeEventListener("visibilitychange", visible);
  }, [shell]);

  const page = findPage(services.pages, route);
  const ready = snapshot.phase === "ready";
  const mustPair = ready && page !== undefined && page.unpaired !== true && snapshot.device === null;

  useEffect(() => {
    if (mustPair) services.router.navigate("/pair", { replace: true });
  }, [mustPair, services.router]);

  useEffect(() => {
    document.title = page === undefined ? "P2PC" : `${page.title} - P2PC`;
  }, [page]);

  const app: AppContext = {
    build: services.build,
    platform: services.platform,
    router: services.router,
    camera: services.camera,
    device: snapshot.device,
    session: snapshot.session,
    state: snapshot.state,
    clock: services.clock,
    openVault: () => services.openVault(),
    installOffer: snapshot.installOffer,
    takePendingTicket: () => shell.takePendingTicket(),
    pair: (ticket) => shell.pair(ticket),
    forget: () => shell.forget(),
    forgetLocally: () => shell.forgetLocally(),
    refresh: () => shell.refresh(),
  };

  let content: JSX.Element;
  if (snapshot.phase === "failed") {
    content = (
      <p class="error" role="alert">
        {snapshot.failure}
      </p>
    );
  } else if (!ready || mustPair) {
    content = (
      <p class="muted" role="status">
        Starting P2PC...
      </p>
    );
  } else if (page === undefined) {
    content = <NotFound />;
  } else {
    const Page = page.component;
    content = <Page app={app} />;
  }

  return (
    <div class="shell">
      <TopBar app={app} />
      {app.device !== null && <Nav pages={services.pages} route={route} />}
      {snapshot.notice !== null && (
        <div class="banner" role="status">
          <p>{snapshot.notice}</p>
        </div>
      )}
      <SessionBanner app={app} onReload={() => services.reload()} />
      <main class="content">{content}</main>
    </div>
  );
}

function TopBar({ app }: { app: AppContext }): JSX.Element {
  const hubName = displayHubName(serverOf(app.state)?.hubName ?? app.device?.paired?.hubName, { capitalized: true });
  return (
    <header class="topbar">
      <a class="brand" href={hashOf("/")}>
        P2PC
      </a>
      {app.device !== null && (
        <span class="hub">
          <span class="hub-name">{hubName}</span>
          <span class={`status status-${app.state?.kind ?? "none"}`}>{stateLabel(app.state)}</span>
        </span>
      )}
    </header>
  );
}

function Nav({ pages, route }: { pages: readonly PageDef[]; route: string }): JSX.Element | null {
  const items = pages.filter((page) => page.nav !== undefined).sort((a, b) => (a.nav ?? 0) - (b.nav ?? 0));
  if (items.length < 2) return null;
  return (
    <nav class="tabs" aria-label="Pages">
      {items.map((page) => (
        <a key={page.path} href={hashOf(page.path)} aria-current={page.path === route ? "page" : undefined}>
          {page.title}
        </a>
      ))}
    </nav>
  );
}

function SessionBanner({ app, onReload }: { app: AppContext; onReload(): void }): JSX.Element | null {
  const banner = app.state === null ? null : sessionBanner(app.state);
  if (banner === null) return null;
  return (
    <div class="banner" role="status">
      <p>{banner.text}</p>
      {banner.action === "retry" && (
        <button type="button" onClick={() => void app.refresh()}>
          Try again
        </button>
      )}
      {banner.action === "reload" && (
        <button type="button" onClick={onReload}>
          Reload
        </button>
      )}
      {banner.action === "pair_again" && (
        <button type="button" onClick={() => void app.forgetLocally()}>
          Pair again
        </button>
      )}
      {banner.action === "own_copy" && <a href={hashOf("/settings")}>How to use your own copy</a>}
    </div>
  );
}

function NotFound(): JSX.Element {
  return (
    <section>
      <h1>This page does not exist</h1>
      <p>
        <a href={hashOf("/")}>Go to the home page</a>
      </p>
    </section>
  );
}
