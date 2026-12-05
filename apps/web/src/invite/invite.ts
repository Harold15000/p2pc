// SPDX-License-Identifier: Apache-2.0
//
// Invites (H2 §5.4 step 2). The QR code of a PC that wants to join is `https://<web app origin>/invite#p2pc_inv_…`,
// and the invite is `p2pc_inv_<base32 of {"v":1,"l":<listener NodeId>,"a":<agent NodeId>,"r":[<relay URLs>],
// "c":<code>,"m":<listener commitment>,"e":<expiry>}>`. This decoder follows p2pc-proto's `Invite::decode` check for
// check, so that the web app can tell an invite from other text, check its relays against this build's (§9.5) and
// see that it has expired, all before it asks the hub. The WASM client decodes the invite again with p2pc-proto
// itself before it uses it. The invite holds its code, a secret until the new PC has used it: nothing here puts it
// in a string, a log or an error.

import { base32Decode } from "../pairing/base32";
import { MAX_EXPIRY, MAX_RELAYS, MIN_EXPIRY, isLoopback, parseRelay } from "../pairing/ticket";

export const INVITE_PREFIX = "p2pc_inv_";
/** p2pc-proto `MAX_INVITE_LEN`. */
export const MAX_INVITE_LEN = 2048;
/** p2pc-proto `INVITE_CODE_LEN`. */
const INVITE_CODE_LEN = 16;

/** A NodeId, or the listener commitment: 32 bytes as 64 lowercase hex characters, one spelling only. */
const HEX32 = /^[0-9a-f]{64}$/;
const FIELDS = ["a", "c", "e", "l", "m", "r", "v"];

/** Why an invite is refused (p2pc-proto `InviteFormatError`, in snake case). */
export type InviteFormatError = "malformed" | "invalid_key" | "invalid_relay" | "invalid_expiry" | "too_long";

/** A decoded invite. Its NodeIds, relays and expiry are not secret; its text is, and only `reveal` gives it. */
export class Invite {
  /** The NodeId of the new PC's invite listener: 64 lowercase hex characters. */
  readonly listener: string;
  /** The NodeId of the new PC's agent, which the join token will be bound to. */
  readonly agent: string;
  /** The listener's relay URLs, as the URL parser writes them. */
  readonly relays: readonly string[];
  /** The invite's own expiry, in unix seconds. The hub decides with its own clock (§5.4 step 3). */
  readonly expiresAt: number;
  readonly #text: string;

  constructor(text: string, listener: string, agent: string, relays: readonly string[], expiresAt: number) {
    this.#text = text;
    this.listener = listener;
    this.agent = agent;
    this.relays = Object.freeze([...relays]);
    this.expiresAt = expiresAt;
  }

  /** The invite text, for the transport only. */
  reveal(): string {
    return this.#text;
  }

  /** Whether the invite's own expiry has passed at `now` (milliseconds); equal counts as expired, as in p2pc-proto. */
  isExpired(now: number): boolean {
    return now >= this.expiresAt * 1000;
  }

  toString(): string {
    return `Invite(listener ${this.listener})`;
  }

  toJSON(): unknown {
    return { listener: this.listener, agent: this.agent, relays: this.relays, expiresAt: this.expiresAt };
  }
}

export type InviteResult = { ok: true; invite: Invite } | { ok: false; error: InviteFormatError };

const fail = (error: InviteFormatError): InviteResult => ({ ok: false, error });

/** Decodes an invite and checks its format and sizes. It does not check the expiry, and does not authenticate it. */
export function decodeInvite(text: string): InviteResult {
  if (text.length > MAX_INVITE_LEN) return fail("too_long");
  if (!text.startsWith(INVITE_PREFIX)) return fail("malformed");
  const bytes = base32Decode(text.slice(INVITE_PREFIX.length));
  if (bytes === null) return fail("malformed");
  let payload: unknown;
  try {
    payload = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    return fail("malformed");
  }
  if (typeof payload !== "object" || payload === null || Array.isArray(payload)) return fail("malformed");
  const fields = payload as Record<string, unknown>;
  if (Object.keys(fields).sort().join() !== FIELDS.join()) return fail("malformed");
  const { v, l, a, r, c, m, e } = fields;
  if (
    v !== 1 ||
    typeof l !== "string" ||
    typeof a !== "string" ||
    !Array.isArray(r) ||
    !r.every((relay) => typeof relay === "string") ||
    typeof c !== "string" ||
    typeof m !== "string" ||
    typeof e !== "number" ||
    !Number.isInteger(e)
  ) {
    return fail("malformed");
  }
  if (!HEX32.test(l) || !HEX32.test(a)) return fail("invalid_key");
  if (r.length > MAX_RELAYS) return fail("invalid_relay");
  const relays: string[] = [];
  for (const entry of r as string[]) {
    const relay = parseRelay(entry);
    if (relay === null) return fail("invalid_relay");
    relays.push(relay);
  }
  if (base32Decode(c)?.length !== INVITE_CODE_LEN) return fail("malformed");
  if (!HEX32.test(m)) return fail("malformed");
  if (e < MIN_EXPIRY || e > MAX_EXPIRY) return fail("invalid_expiry");
  return { ok: true, invite: new Invite(text, l, a, relays, e) };
}

/**
 * The invite in the text of a scanned QR code, or pasted: the link the new PC's app makes
 * (`https://<origin>/invite#p2pc_inv_…`, p2pc-proto `Invite::link`; `http` on loopback for development), or a bare
 * invite. Unchecked: decode it.
 */
export function inviteFromScan(text: string): string | null {
  const trimmed = text.trim();
  if (trimmed.startsWith(INVITE_PREFIX)) return trimmed;
  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    return null;
  }
  const schemeOk = url.protocol === "https:" || (url.protocol === "http:" && isLoopback(url.hostname));
  const linkOk =
    schemeOk &&
    url.username === "" &&
    url.password === "" &&
    (url.pathname === "/invite" || url.pathname === "/invite/") &&
    url.search === "" &&
    url.hash.startsWith(`#${INVITE_PREFIX}`);
  return linkOk ? url.hash.slice(1) : null;
}
