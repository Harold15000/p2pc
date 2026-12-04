// SPDX-License-Identifier: Apache-2.0
//
// The parts of the browser that main.tsx hands the shell, kept apart so that tests can drive them.

import type { InstallOffer } from "./context";

/** Chrome's and Edge's `beforeinstallprompt` event. */
interface PromptEvent extends Event {
  prompt(): Promise<unknown>;
}

function canPrompt(event: Event): event is PromptEvent {
  return typeof (event as Partial<PromptEvent>).prompt === "function";
}

export type InstallOfferListener = (offer: InstallOffer | null) => void;

/**
 * Follows the browser's offer to install the app. The browser's own banner is held back: the pairing page offers
 * "Install" once the device is paired (§9.1). Call it at start, since the event may come before the shell runs. It
 * returns the shell's `onInstallOffer`.
 */
export function installOffers(target: Pick<EventTarget, "addEventListener">): (listener: InstallOfferListener) => () => void {
  const listeners = new Set<InstallOfferListener>();
  let current: InstallOffer | null = null;
  const set = (offer: InstallOffer | null): void => {
    current = offer;
    for (const listener of [...listeners]) listener(offer);
  };
  target.addEventListener("beforeinstallprompt", (event) => {
    if (!canPrompt(event)) return;
    event.preventDefault();
    let used = false;
    const offer: InstallOffer = {
      async prompt() {
        // The browser shows an offer once.
        if (used) return;
        used = true;
        if (current === offer) set(null);
        await event.prompt();
      },
    };
    set(offer);
  });
  target.addEventListener("appinstalled", () => set(null));
  return (listener) => {
    listeners.add(listener);
    listener(current);
    return () => {
      listeners.delete(listener);
    };
  };
}

type TabStorage = Pick<Storage, "getItem" | "setItem">;

/** `sessionStorage`, or a memory for this page when the browser refuses it (a sandboxed frame, a strict setting). */
export function tabStorageOf(get: () => TabStorage): TabStorage {
  try {
    return get();
  } catch {
    const memory = new Map<string, string>();
    return {
      getItem: (key) => memory.get(key) ?? null,
      setItem: (key, value) => {
        memory.set(key, value);
      },
    };
  }
}
