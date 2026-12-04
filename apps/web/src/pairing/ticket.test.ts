// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";

import { base32Decode, base32Encode } from "./base32";
import { MAX_PAIRING_TICKET_LEN, decodeTicket, ticketFromScan } from "./ticket";

const HUB = "ae58ff8833241ac82d6ff7611046ed67b5072d142c588d0063e942d9a75502b6";
const CODE = "aaaqeayeaudaocajbifqydiob4"; // the bytes 0..15

/**
 * A ticket for HUB, relay https://relay.example.com/, the code above, expiring at 1700000600: the compact JSON of
 * p2pc-proto's `TicketPayload`, in its field order. `crates/p2pc-device-wasm` decodes the same string with
 * p2pc-proto's `PairingTicket::decode` and encodes it back, so the two decoders cannot drift.
 */
const VECTOR =
  "p2pc_pair_pmrhmir2gewce2bchirgczjvhbtgmobygmztenbrmfrtqmtegztgmnzwgeytanbwmvsdmn3cguydomtege2deyzvha4gimbqgyzwkojugjsdsyjxgu2tamtcgyrcyitsei5fwitior2ha4z2f4xxezlmmf4s4zlymfwxa3dffzrw63jpejosyitdei5ceylbmfywkylzmvqxkzdbn5rwc2tcnfthc6lenfxwenbcfqrgkir2ge3tambqgaydmmbqpu"; // gitleaks:allow

function encode(payload: unknown): string {
  return `p2pc_pair_${base32Encode(new TextEncoder().encode(JSON.stringify(payload)))}`;
}

const GOOD = { v: 1, h: HUB, r: ["https://relay.example.com/"], c: CODE, e: 1700000600 };

describe("base32 (RFC 4648, lowercase, unpadded, canonical)", () => {
  it("round-trips every length", () => {
    for (let n = 0; n < 12; n++) {
      const bytes = Uint8Array.from({ length: n }, (_, i) => (i * 37 + n) & 0xff);
      expect(base32Decode(base32Encode(bytes)), String(n)).toEqual(bytes);
    }
  });

  it("refuses uppercase, padding, other characters, impossible lengths and non-zero trailing bits", () => {
    for (const text of ["MY", "my======", "m1", "a", "abc", "abcdef", "mz"]) {
      expect(base32Decode(text), text).toBeNull();
    }
  });
});

describe("decodeTicket (as p2pc-proto's PairingTicket::decode)", () => {
  it("decodes the shared vector", () => {
    const result = decodeTicket(VECTOR);
    if (!result.ok) throw new Error(result.error);
    expect(result.ticket.hub).toBe(HUB);
    expect(result.ticket.relays).toEqual(["https://relay.example.com/"]);
    expect(result.ticket.expiresAt).toBe(1700000600);
    expect(result.ticket.reveal()).toBe(VECTOR);
  });

  it("is the same payload as the test's encoder makes", () => {
    expect(encode(GOOD)).toBe(VECTOR);
  });

  it("keeps the ticket out of strings, JSON and errors", () => {
    const result = decodeTicket(VECTOR);
    if (!result.ok) throw new Error(result.error);
    const shown = [String(result.ticket), JSON.stringify(result.ticket), `${result.ticket}`];
    for (const text of shown) {
      expect(text).not.toContain(CODE);
      expect(text).not.toContain(VECTOR.slice(10, 40));
    }
  });

  it("refuses what is not a ticket", () => {
    for (const text of ["", "p2pc_pair_", "p2pc_join_aaaa", VECTOR.toUpperCase(), `${VECTOR}!`, ` ${VECTOR}`]) {
      expect(decodeTicket(text), text).toEqual({ ok: false, error: "malformed" });
    }
  });

  it("refuses a ticket longer than 2048 characters before decoding it", () => {
    const long = encode({ ...GOOD, r: Array.from({ length: 8 }, (_, i) => `https://${"a".repeat(150)}${i}.example.com/`) });
    expect(long.length).toBeGreaterThan(MAX_PAIRING_TICKET_LEN);
    expect(decodeTicket(long)).toEqual({ ok: false, error: "too_long" });
  });

  it("refuses a payload of the wrong shape", () => {
    const { v: _v, ...noVersion } = GOOD;
    for (const payload of [
      noVersion,
      { ...GOOD, x: 1 },
      { ...GOOD, v: 2 },
      { ...GOOD, h: 5 },
      { ...GOOD, r: "https://relay.example.com/" },
      { ...GOOD, r: [5] },
      { ...GOOD, c: "aaaa" },
      { ...GOOD, c: CODE.toUpperCase() },
      { ...GOOD, e: 1.5 },
      { ...GOOD, e: "1700000600" },
      [GOOD],
      null,
    ]) {
      expect(decodeTicket(encode(payload)), JSON.stringify(payload)).toEqual({ ok: false, error: "malformed" });
    }
  });

  it("refuses a hub that is not 64 lowercase hex characters", () => {
    for (const h of [HUB.toUpperCase(), HUB.slice(1), `${HUB}0`, `${HUB.slice(1)}g`]) {
      expect(decodeTicket(encode({ ...GOOD, h })), h).toEqual({ ok: false, error: "invalid_hub" });
    }
  });

  it("refuses relays as H1 does: at most 8, http or https, a host, no credentials, at most 512 bytes", () => {
    const nine = Array.from({ length: 9 }, (_, i) => `https://r${i}.example.com/`);
    for (const r of [
      nine,
      ["ftp://relay.example.com/"],
      ["https://user@relay.example.com/"],
      ["https://user:pass@relay.example.com/"],
      ["not a url"],
      [`https://relay.example.com/${"a".repeat(512)}`],
    ]) {
      expect(decodeTicket(encode({ ...GOOD, r })), JSON.stringify(r)).toEqual({ ok: false, error: "invalid_relay" });
    }
    const eight = Array.from({ length: 8 }, (_, i) => `https://r${i}.example.com/`);
    expect(decodeTicket(encode({ ...GOOD, r: eight })).ok).toBe(true);
    expect(decodeTicket(encode({ ...GOOD, r: [] })).ok).toBe(true);
  });

  it("refuses an expiry outside the dates it can represent", () => {
    for (const e of [253402300800, -377705116801]) {
      expect(decodeTicket(encode({ ...GOOD, e })), String(e)).toEqual({ ok: false, error: "invalid_expiry" });
    }
  });
});

describe("ticketFromScan", () => {
  it("takes the ticket from the QR link, or a bare ticket", () => {
    expect(ticketFromScan(`https://app.example.com/pair#${VECTOR}`)).toBe(VECTOR);
    expect(ticketFromScan(`https://app.example.com/pair/#${VECTOR}`)).toBe(VECTOR);
    expect(ticketFromScan(VECTOR)).toBe(VECTOR);
    expect(ticketFromScan(`  ${VECTOR}\n`)).toBe(VECTOR);
    // A development origin on loopback, as p2pc-proto's link allows.
    expect(ticketFromScan(`http://localhost:5173/pair#${VECTOR}`)).toBe(VECTOR);
  });

  it("finds nothing in other text", () => {
    for (const text of [
      "",
      "hello",
      `http://app.example.com/pair#${VECTOR}`,
      `https://app.example.com/other#${VECTOR}`,
      `https://app.example.com/pair?t=${VECTOR}`,
      `https://user@app.example.com/pair#${VECTOR}`,
      `javascript:alert(1)//#${VECTOR}`,
      "p2pc_join_aaaa",
    ]) {
      expect(ticketFromScan(text), text).toBeNull();
    }
  });
});
