// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";

import { type AddressHost, takeInviteFromAddress, takeTicketFromAddress } from "./address";

// A made-up ticket: this module does not decode it.
const TICKET = "p2pc_pair_onxw2zjanrxw4zzan5ygk4dvpbqxezlemvzxi2lomvqq"; // gitleaks:allow

function host(pathname: string, hash: string, search = ""): AddressHost & { urls: string[] } {
  const urls: string[] = [];
  return {
    urls,
    location: { pathname, hash, search },
    history: {
      replaceState(_state: unknown, _unused: string, url: string) {
        urls.push(url);
      },
    },
  };
}

describe("takeTicketFromAddress (H2 §5.2)", () => {
  it("takes the ticket from the fragment of the QR link and leaves the pairing page in the address bar", () => {
    const h = host("/pair", `#${TICKET}`);
    expect(takeTicketFromAddress(h)).toBe(TICKET);
    // One replaceState: the ticket is neither in the address bar nor in history.
    expect(h.urls).toEqual(["/#/pair"]);
  });

  it("drops a query string with the ticket", () => {
    const h = host("/pair", `#${TICKET}`, "?utm=x");
    takeTicketFromAddress(h);
    expect(h.urls).toEqual(["/#/pair"]);
  });

  it("takes a ticket whatever the path, since the fragment is what matters", () => {
    const h = host("/", `#${TICKET}`);
    expect(takeTicketFromAddress(h)).toBe(TICKET);
    expect(h.urls).toEqual(["/#/pair"]);
  });

  it("removes a fragment that looks like a ticket even when it is malformed, and still returns it", () => {
    const h = host("/pair", "#p2pc_pair_!!");
    expect(takeTicketFromAddress(h)).toBe("p2pc_pair_!!");
    expect(h.urls).toEqual(["/#/pair"]);
  });

  it("removes any other fragment that is not a route, and returns nothing", () => {
    const h = host("/", "#something-else");
    expect(takeTicketFromAddress(h)).toBeNull();
    expect(h.urls).toEqual(["/#/"]);
  });

  it("opens the pairing page for /pair without a fragment", () => {
    const h = host("/pair", "");
    expect(takeTicketFromAddress(h)).toBeNull();
    expect(h.urls).toEqual(["/#/pair"]);
  });

  it("keeps a route and moves it to the root path", () => {
    const h = host("/pair/", "#/settings");
    expect(takeTicketFromAddress(h)).toBeNull();
    expect(h.urls).toEqual(["/#/settings"]);
  });

  it("changes nothing when the address is already a route at the root", () => {
    for (const hash of ["", "#/", "#/settings"]) {
      const h = host("/", hash);
      expect(takeTicketFromAddress(h)).toBeNull();
      expect(h.urls, hash).toEqual([]);
    }
  });

  it("moves an unknown path to the root", () => {
    const h = host("/index.html", "");
    takeTicketFromAddress(h);
    expect(h.urls).toEqual(["/#/"]);
  });
});

// A made-up invite: this module does not decode it.
const INVITE = "p2pc_inv_onxw2zjanrxw4zzan5ygk4dvpbqxezlemvzxi2lomvqq"; // gitleaks:allow

describe("takeInviteFromAddress (H2 §5.4 step 2)", () => {
  it("takes the invite from the fragment of the QR link and leaves the invite page in the address bar", () => {
    const h = host("/invite", `#${INVITE}`);
    expect(takeInviteFromAddress(h)).toBe(INVITE);
    // One replaceState: the invite is neither in the address bar nor in history.
    expect(h.urls).toEqual(["/#/invite"]);
  });

  it("drops a query string with the invite", () => {
    const h = host("/invite/", `#${INVITE}`, "?utm=x");
    expect(takeInviteFromAddress(h)).toBe(INVITE);
    expect(h.urls).toEqual(["/#/invite"]);
  });

  it("takes an invite whatever the path, since the fragment is what matters", () => {
    for (const pathname of ["/", "/pair", "/index.html"]) {
      const h = host(pathname, `#${INVITE}`);
      expect(takeInviteFromAddress(h), pathname).toBe(INVITE);
      expect(h.urls, pathname).toEqual(["/#/invite"]);
    }
  });

  it("removes a fragment that looks like an invite even when it is malformed, and still returns it", () => {
    const h = host("/invite", "#p2pc_inv_!!");
    expect(takeInviteFromAddress(h)).toBe("p2pc_inv_!!");
    expect(h.urls).toEqual(["/#/invite"]);
  });

  it("opens the invite page for /invite without an invite", () => {
    for (const [pathname, hash] of [
      ["/invite", ""],
      ["/invite/", ""],
      ["/invite/index.html", ""],
      ["/invite", "#something-else"],
    ] as const) {
      const h = host(pathname, hash);
      expect(takeInviteFromAddress(h), pathname).toBeNull();
      expect(h.urls, `${pathname}${hash}`).toEqual(["/#/invite"]);
    }
  });

  it("leaves every other address to the pairing step: a ticket, a route, another path", () => {
    for (const [pathname, hash] of [
      ["/pair", `#${TICKET}`],
      ["/invite", `#${TICKET}`],
      ["/invite", "#/settings"],
      ["/", "#/invite"],
      ["/", ""],
      ["/pair", ""],
      ["/index.html", "#something-else"],
    ] as const) {
      const h = host(pathname, hash);
      expect(takeInviteFromAddress(h), `${pathname}${hash}`).toBeNull();
      expect(h.urls, `${pathname}${hash}`).toEqual([]);
    }
  });

  it("leaves an address that the pairing step then keeps as it is", () => {
    // What the browser's address is after the invite was taken out of it.
    const after = host("/", "#/invite");
    expect(takeTicketFromAddress(after)).toBeNull();
    expect(after.urls).toEqual([]);
  });
});
