// SPDX-License-Identifier: Apache-2.0
//
// The first thing the web app does (H2 §5.2): a pairing QR code opens `https://<origin>/pair#p2pc_pair_…`, with the
// ticket in the fragment, which browsers never send to the static host. The ticket is taken out of the address bar
// and out of history with `history.replaceState` before anything else runs, so that neither a bookmark, the home
// screen icon (iOS copies the address), the history list nor a later script finds it there.

import { routeOf } from "./router";

/** The fragment of a pairing link starts with this (the ticket's own prefix, §5.2). */
const TICKET_FRAGMENT = "#p2pc_pair_";

/** The paths a host serves the app at for the pairing link. */
const PAIR_PATHS = new Set(["/pair", "/pair/", "/pair/index.html"]);

/** What this step needs of `window`. */
export interface AddressHost {
  location: { pathname: string; hash: string; search: string };
  history: { replaceState(state: unknown, unused: string, url: string): void };
}

/**
 * Takes a pairing ticket out of the address, if there is one, and returns it (unchecked: the pairing page decodes it).
 * Leaves the address as `/#<route>`: the pairing page for a ticket or for `/pair`, the route of the hash otherwise.
 * The address is replaced, never pushed, so the original entry is gone from history.
 */
export function takeTicketFromAddress(host: AddressHost): string | null {
  const { pathname, hash, search } = host.location;
  let ticket: string | null = null;
  let route: string;
  if (hash.startsWith(TICKET_FRAGMENT)) {
    ticket = hash.slice(1);
    route = "/pair";
  } else if (hash.startsWith("#/")) {
    route = routeOf(hash);
  } else {
    route = PAIR_PATHS.has(pathname) ? "/pair" : "/";
  }
  const canonical = pathname === "/" && search === "" && (hash === `#${route}` || (hash === "" && route === "/"));
  if (!canonical) host.history.replaceState(null, "", `/#${route}`);
  return ticket;
}

/** The fragment of an invite link starts with this (the invite's own prefix, §5.4 step 2). */
const INVITE_FRAGMENT = "#p2pc_inv_";

/** The paths a host serves the app at for the invite link. */
const INVITE_PATHS = new Set(["/invite", "/invite/", "/invite/index.html"]);

/**
 * Takes an invite out of the address, if there is one, and returns it (unchecked: the invite page decodes it). The QR
 * code of a PC that wants to join opens `https://<origin>/invite#p2pc_inv_…` (§5.4 step 2), and the invite holds a
 * code that is a secret until that PC has used it, so it leaves the address bar and the history as a ticket does. It
 * runs before `takeTicketFromAddress`, and leaves `/#/invite` for an invite or for `/invite` without a route; every
 * other address is left to that function.
 */
export function takeInviteFromAddress(host: AddressHost): string | null {
  const { pathname, hash } = host.location;
  const invite = hash.startsWith(INVITE_FRAGMENT) ? hash.slice(1) : null;
  if (invite !== null || (INVITE_PATHS.has(pathname) && !hash.startsWith("#/") && !hash.startsWith(TICKET_FRAGMENT))) {
    host.history.replaceState(null, "", "/#/invite");
  }
  return invite;
}
