// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";

import { installOffers, tabStorageOf } from "./browser";
import type { InstallOffer } from "./context";

/** Chrome's `beforeinstallprompt`. */
class PromptEvent extends Event {
  prompted = 0;

  constructor() {
    super("beforeinstallprompt", { cancelable: true });
  }

  async prompt(): Promise<void> {
    this.prompted += 1;
  }
}

describe("installOffers", () => {
  it("keeps the browser's install offer for the Install button, and drops it once used or installed", async () => {
    const target = new EventTarget();
    const listen = installOffers(target);
    const event = new PromptEvent();
    target.dispatchEvent(event);
    // The browser's own banner stays away: the app offers "Install" after pairing (§9.1).
    expect(event.defaultPrevented).toBe(true);

    const seen: Array<InstallOffer | null> = [];
    const stop = listen((offer) => seen.push(offer));
    expect(seen).toHaveLength(1);
    const offer = seen[0];
    await offer?.prompt();
    expect(event.prompted).toBe(1);
    expect(seen.at(-1)).toBeNull();
    // An offer works once.
    await offer?.prompt();
    expect(event.prompted).toBe(1);

    target.dispatchEvent(new PromptEvent());
    expect(seen.at(-1)).not.toBeNull();
    target.dispatchEvent(new Event("appinstalled"));
    expect(seen.at(-1)).toBeNull();

    stop();
    target.dispatchEvent(new PromptEvent());
    expect(seen.at(-1)).toBeNull();
  });

  it("ignores an event that cannot prompt", () => {
    const target = new EventTarget();
    const listen = installOffers(target);
    target.dispatchEvent(new Event("beforeinstallprompt"));
    const seen: Array<InstallOffer | null> = [];
    listen((offer) => seen.push(offer));
    expect(seen).toEqual([null]);
  });
});

describe("tabStorageOf", () => {
  it("uses sessionStorage, or remembers in memory when the browser refuses it", () => {
    const real = { getItem: () => "x", setItem: () => undefined };
    expect(tabStorageOf(() => real)).toBe(real);
    const fallback = tabStorageOf(() => {
      throw new DOMException("denied", "SecurityError");
    });
    fallback.setItem("a", "1");
    expect(fallback.getItem("a")).toBe("1");
    expect(fallback.getItem("b")).toBeNull();
  });
});
