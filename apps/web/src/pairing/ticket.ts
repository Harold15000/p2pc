// SPDX-License-Identifier: Apache-2.0
//
// Pairing tickets (H2 §5.2): `p2pc_pair_<base32 of {"v":1,"h":<hub NodeId>,"r":[<relay URLs>],"c":<code>,"e":<expiry>}>`.
// This decoder follows p2pc-proto's `PairingTicket::decode` check for check, so that the web app can read the hub and
// its relays before it dials (the relay check of §9.5, and reusing a stored key for the same hub, §5.2). The WASM
// client decodes the ticket again with p2pc-proto itself before it uses it. The ticket is a secret until the hub
// consumes it: nothing here puts it in a string, a log or an error.

import { base32Decode } from "./base32";

export const PAIRING_TICKET_PREFIX = "p2pc_pair_";
/** p2pc-proto `MAX_PAIRING_TICKET_LEN`. */
export const MAX_PAIRING_TICKET_LEN = 2048;
/** p2pc-proto `PAIRING_CODE_LEN`. */
const PAIRING_CODE_LEN = 16;
/** p2pc-proto `auth::MAX_RELAYS` and `auth::MAX_RELAY_URL_LEN`. */
export const MAX_RELAYS = 8;
const MAX_RELAY_URL_LEN = 512;
/** The unix seconds of -9999-01-01T00:00:00Z and 9999-12-31T23:59:59Z, the range of the `time` crate's dates. */
export const MIN_EXPIRY = -377705116800;
export const MAX_EXPIRY = 253402300799;

const HUB = /^[0-9a-f]{64}$/;
const FIELDS = ["c", "e", "h", "r", "v"];

/** Why a ticket is refused (p2pc-proto `TicketError`, in snake case). */
export type TicketError = "malformed" | "invalid_hub" | "invalid_relay" | "invalid_expiry" | "too_long";

/** A decoded ticket. The hub and the relays are not secret; the ticket text is, and only `reveal` gives it. */
export class PairingTicket {
  /** The hub's NodeId: 64 lowercase hex characters. */
  readonly hub: string;
  /** The hub's relay URLs, as the URL parser writes them. */
  readonly relays: readonly string[];
  /** The ticket's own expiry, in unix seconds: a hint only, the hub decides with its own row. */
  readonly expiresAt: number;
  readonly #text: string;

  constructor(text: string, hub: string, relays: readonly string[], expiresAt: number) {
    this.#text = text;
    this.hub = hub;
    this.relays = Object.freeze([...relays]);
    this.expiresAt = expiresAt;
  }

  /** The ticket text, for the WASM client only. */
  reveal(): string {
    return this.#text;
  }

  toString(): string {
    return `PairingTicket(hub ${this.hub})`;
  }

  toJSON(): unknown {
    return { hub: this.hub, relays: this.relays, expiresAt: this.expiresAt };
  }
}

export type DecodeResult = { ok: true; ticket: PairingTicket } | { ok: false; error: TicketError };

const fail = (error: TicketError): DecodeResult => ({ ok: false, error });

function utf8Length(text: string): number {
  return new TextEncoder().encode(text).length;
}

/** H1's relay check (p2pc-proto `auth::relay_ok`): `http` or `https`, a host, no credentials, at most 512 bytes. */
export function parseRelay(raw: string): string | null {
  if (utf8Length(raw) > MAX_RELAY_URL_LEN) return null;
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return null;
  }
  const ok =
    (url.protocol === "https:" || url.protocol === "http:") &&
    url.hostname !== "" &&
    url.username === "" &&
    url.password === "" &&
    url.href.length <= MAX_RELAY_URL_LEN;
  return ok ? url.href : null;
}

/** Decodes a ticket and checks its format and sizes. It does not check the expiry, and does not authenticate it. */
export function decodeTicket(text: string): DecodeResult {
  if (text.length > MAX_PAIRING_TICKET_LEN) return fail("too_long");
  if (!text.startsWith(PAIRING_TICKET_PREFIX)) return fail("malformed");
  const bytes = base32Decode(text.slice(PAIRING_TICKET_PREFIX.length));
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
  const { v, h, r, c, e } = fields;
  const shaped =
    Number.isInteger(v) &&
    typeof h === "string" &&
    Array.isArray(r) &&
    r.every((relay) => typeof relay === "string") &&
    typeof c === "string" &&
    Number.isInteger(e);
  if (!shaped || v !== 1) return fail("malformed");
  if (!HUB.test(h as string)) return fail("invalid_hub");
  if (base32Decode(c as string)?.length !== PAIRING_CODE_LEN) return fail("malformed");
  const raw = r as string[];
  if (raw.length > MAX_RELAYS) return fail("invalid_relay");
  const relays: string[] = [];
  for (const entry of raw) {
    const relay = parseRelay(entry);
    if (relay === null) return fail("invalid_relay");
    relays.push(relay);
  }
  const expiresAt = e as number;
  if (expiresAt < MIN_EXPIRY || expiresAt > MAX_EXPIRY) return fail("invalid_expiry");
  return { ok: true, ticket: new PairingTicket(text, h as string, relays, expiresAt) };
}

export function isLoopback(hostname: string): boolean {
  return hostname === "localhost" || hostname === "127.0.0.1" || hostname === "[::1]";
}

/**
 * The ticket in the text of a scanned QR code, or pasted: the link the hub makes (`https://<origin>/pair#p2pc_pair_…`,
 * p2pc-proto `PairingTicket::link`; `http` on loopback for development), or a bare ticket. Unchecked: decode it.
 */
export function ticketFromScan(text: string): string | null {
  const trimmed = text.trim();
  if (trimmed.startsWith(PAIRING_TICKET_PREFIX)) return trimmed;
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
    (url.pathname === "/pair" || url.pathname === "/pair/") &&
    url.search === "" &&
    url.hash.startsWith(`#${PAIRING_TICKET_PREFIX}`);
  return linkOk ? url.hash.slice(1) : null;
}
