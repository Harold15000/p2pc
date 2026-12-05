// SPDX-License-Identifier: Apache-2.0
//
// Reading something from the hub while a page shows it: once at once, then again every `everyMs` on the shell's
// clock, and at once when the hub comes back online. It stops when the page goes, and an answer that arrives after that
// is dropped. A failed read keeps the last value that was read, so a short loss of the hub does not empty the page.

import { useEffect, useRef, useState } from "preact/hooks";

import type { AppContext } from "../shell/context";
import { HubApi } from "./api";

export interface Poll<T> {
  /** The last value read; `null` before the first. */
  value: T | null;
  /** Why the last read failed; `null` once a read succeeds. */
  error: unknown;
  /** Reads again now. */
  refresh(): void;
}

export function usePoll<T>(app: AppContext, read: (api: HubApi) => Promise<T>, everyMs: number): Poll<T> {
  const [state, setState] = useState<{ value: T | null; error: unknown }>({ value: null, error: null });
  const [round, setRound] = useState(0);
  // The latest `read`: a page passes a new function on every render.
  const latest = useRef(read);
  latest.current = read;
  const { session, clock } = app;
  const online = app.state?.kind === "online";

  useEffect(() => {
    if (session === null) return;
    const api = new HubApi(session);
    let live = true;
    let cancel = (): void => {};
    const run = async (): Promise<void> => {
      try {
        const value = await latest.current(api);
        if (live) setState({ value, error: null });
      } catch (error) {
        if (live) setState((last) => ({ value: last.value, error }));
      }
      if (live) cancel = clock.after(everyMs, () => void run());
    };
    void run();
    return () => {
      live = false;
      cancel();
    };
  }, [session, clock, everyMs, online, round]);

  return { ...state, refresh: () => setRound((r) => r + 1) };
}
