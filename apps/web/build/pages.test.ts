// SPDX-License-Identifier: Apache-2.0
//
// The paths the build serves the page at (build/pages.ts): the root, and one directory for each link a QR code opens,
// /pair (§5.2) and /invite (§5.4 step 2). Each of them must open its own page once the app reads the address, as
// src/shell/first.ts does, so that the build, the service worker and the app agree on them.

import { describe, expect, it } from "vitest";

import { type AddressHost, takeInviteFromAddress, takeTicketFromAddress } from "../src/shell/address";
import { LINK_PAGES, NAVIGATIONS, PAGE_FILES } from "./pages";

/** A window whose address `replaceState` changes, as a browser's does. */
function host(pathname: string): AddressHost & { address(): string } {
  const location = { pathname, hash: "", search: "" };
  return {
    location,
    history: {
      replaceState(_state, _unused, url) {
        const next = new URL(url, "https://app.example.invalid");
        location.pathname = next.pathname;
        location.hash = next.hash;
        location.search = next.search;
      },
    },
    address: () => `${location.pathname}${location.search}${location.hash}`,
  };
}

/** The address after the app's first step (src/shell/first.ts): the invite, then the ticket. */
function opened(pathname: string): string {
  const h = host(pathname);
  takeInviteFromAddress(h);
  takeTicketFromAddress(h);
  return h.address();
}

describe("the pages of the build", () => {
  it("are the root and the two links a QR code opens", () => {
    expect(LINK_PAGES).toEqual(["pair", "invite"]);
    expect(PAGE_FILES).toEqual(["index.html", "pair/index.html", "invite/index.html"]);
  });

  it("open the page of their link, by any of the paths a host may answer them at", () => {
    for (const page of LINK_PAGES) {
      for (const path of [`/${page}`, `/${page}/`, `/${page}/index.html`]) {
        expect(NAVIGATIONS, path).toContain(path);
        expect(opened(path), path).toBe(`/#/${page}`);
      }
    }
    expect(NAVIGATIONS).toContain("/");
    expect(opened("/")).toBe("/");
    expect(NAVIGATIONS).toContain("/index.html");
    expect(opened("/index.html")).toBe("/#/");
    expect(NAVIGATIONS).toHaveLength(2 + 3 * LINK_PAGES.length);
  });
});
