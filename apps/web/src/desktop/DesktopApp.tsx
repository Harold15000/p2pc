// SPDX-License-Identifier: Apache-2.0
//
// The desktop app's window (H2 §8, D3): the shell of the desktop build. It asks the app for its state (`status`) every
// five seconds and when the window gets the focus back, shows first run while the app is in `setup` (§8.2), and
// afterwards the pages under src/desktop/ (page-modules.ts) under a navigation bar. Every decision is the app's: the
// window shows what the app answers, as text only, and sends the user's choices.

import type { JSX } from "preact";
import { useCallback, useEffect, useRef, useState } from "preact/hooks";

import { findPage } from "../shell/pages";
import { hashOf } from "../shell/router";
import { type DesktopContext, type DesktopPageDef, type DesktopServices, STATUS_POLL_MS } from "./context";
import { STARTING, commandMessage } from "./messages";
import { commandErrorOf } from "./native";
import { FirstRun } from "./setup/FirstRun";
import type { StatusView } from "./views";

export { STATUS_POLL_MS };

export function DesktopApp({ services }: { services: DesktopServices }): JSX.Element {
  const [status, setStatus] = useState<StatusView | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  const [route, setRoute] = useState(services.router.route);
  const [justReady, setJustReady] = useState(false);
  // Answers are shown in the order the window asked for them: a state asked for before a control's answer arrives
  // after it does not replace it.
  const asked = useRef(0);
  const shown = useRef(0);
  // The app was in `setup` while this window was open: when it leaves it, "Your cloud is ready." (§8.2).
  const sawSetup = useRef(false);

  const show = useCallback((ticket: number, next: StatusView): void => {
    if (ticket < shown.current) return;
    shown.current = ticket;
    if (next.state === "setup") {
      sawSetup.current = true;
    } else if (sawSetup.current) {
      sawSetup.current = false;
      setJustReady(true);
    }
    setFailure(null);
    setStatus(next);
  }, []);

  const refresh = useCallback(async (): Promise<void> => {
    const ticket = ++asked.current;
    try {
      show(ticket, await services.native.status());
    } catch (error) {
      if (ticket >= shown.current) setFailure(commandMessage(commandErrorOf(error).code));
    }
  }, [services.native, show]);

  useEffect(() => {
    void refresh();
    const stopPolling = services.every(STATUS_POLL_MS, () => void refresh());
    const stopFocus = services.onFocus(() => void refresh());
    return () => {
      stopPolling();
      stopFocus();
    };
  }, [services, refresh]);

  useEffect(() => services.router.subscribe(setRoute), [services.router]);

  const page = findPage(services.pages, route);
  const inSetup = status?.state === "setup";
  const showsPage = status !== null && page !== undefined && (!inSetup || page.duringSetup === true);

  useEffect(() => {
    document.title = showsPage ? `${page.title} - P2PC` : "P2PC";
  }, [showsPage, page]);

  let content: JSX.Element;
  if (status === null) {
    content =
      failure === null ? (
        <p class="muted" role="status">
          {STARTING}
        </p>
      ) : (
        <p class="error" role="alert">
          {failure}
        </p>
      );
  } else {
    const desktop: DesktopContext = {
      native: services.native,
      device: services.device,
      router: services.router,
      status,
      showStatus: (next) => show(++asked.current, next),
      refresh,
      justReady,
      every: services.every,
    };
    if (showsPage) {
      const Page = page.component;
      content = <Page desktop={desktop} />;
    } else if (inSetup) {
      content = <FirstRun desktop={desktop} />;
    } else {
      content = <NotFound />;
    }
  }

  return (
    <div class="shell">
      <header class="topbar">
        <a class="brand" href={hashOf("/")}>
          P2PC
        </a>
        {status !== null && (
          <span class="status">
            <span class={`pc-dot pc-dot-${status.tray}`} aria-hidden="true" />
            {status.label}
          </span>
        )}
      </header>
      {status !== null && !inSetup && <Nav pages={services.pages} route={route} />}
      {status !== null && failure !== null && (
        <div class="banner" role="alert">
          <p>{failure}</p>
        </div>
      )}
      <main class="content">{content}</main>
    </div>
  );
}

function Nav({ pages, route }: { pages: readonly DesktopPageDef[]; route: string }): JSX.Element | null {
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
