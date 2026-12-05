// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";

import { base32Encode } from "../pairing/base32";
import { MAX_INVITE_LEN, decodeInvite, inviteFromScan } from "./invite";

const LISTENER = "3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29"; // gitleaks:allow
const AGENT = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"; // gitleaks:allow
const CODE = "a4dqobyha4dqobyha4dqobyha4"; // 16 bytes of 7
const COMMITMENT = "09".repeat(32);

/**
 * An invite of the listener and the agent above, relay https://relay.example.com/, the code and the commitment above,
 * expiring at 1900000000: the compact JSON of p2pc-proto's `InvitePayload`, in its field order.
 * `crates/p2pc-device-wasm` encodes the same fields to this string with p2pc-proto's `Invite::encode` and decodes it
 * back, so the two decoders cannot drift.
 */
const VECTOR =
  "p2pc_inv_pmrhmir2gewce3bchirdgyrwmezdoytdmnswentbgqzginrsmezwcodegazgcntggbsdomzwguztemjvg43tczdfgi2dgyjwgnqwgmbuhbqtcodcgu4wiyjshercyitbei5cezbxgvqtsobqge4deyrrgbqwen3egu2geztfmqzwgojwgqydom3bgbswkmjxgjtdgzdbme3demzsgvqwmmbsgfqtmodgg4ydonjrgfqselbcoirduwzcnb2hi4dthixs64tfnrqxsltfpbqw24dmmuxgg33nf4rf2lbcmmrduitbgrshc33cpfugcndeofxwe6lime2gi4lpmj4wqyjueiwce3jchirdaojqheydsmbzga4taojqheydsmbzga4taojqheydsmbzga4taojqheydsmbzga4taojqheydsmbzga4taojqheydsmbzga4taojqhercyitfei5dcojqgaydambqgayh2"; // gitleaks:allow

function encode(payload: unknown): string {
  return `p2pc_inv_${base32Encode(new TextEncoder().encode(JSON.stringify(payload)))}`;
}

const GOOD = {
  v: 1,
  l: LISTENER,
  a: AGENT,
  r: ["https://relay.example.com/"],
  c: CODE,
  m: COMMITMENT,
  e: 1900000000,
};

describe("decodeInvite (as p2pc-proto's Invite::decode)", () => {
  it("decodes the shared vector", () => {
    const result = decodeInvite(VECTOR);
    if (!result.ok) throw new Error(result.error);
    expect(result.invite.listener).toBe(LISTENER);
    expect(result.invite.agent).toBe(AGENT);
    expect(result.invite.relays).toEqual(["https://relay.example.com/"]);
    expect(result.invite.expiresAt).toBe(1900000000);
    expect(result.invite.reveal()).toBe(VECTOR);
  });

  it("is the same payload as the test's encoder makes", () => {
    expect(encode(GOOD)).toBe(VECTOR);
  });

  it("keeps the invite and its code out of strings, JSON and errors", () => {
    const result = decodeInvite(VECTOR);
    if (!result.ok) throw new Error(result.error);
    const shown = [String(result.invite), JSON.stringify(result.invite), `${result.invite}`, Object.keys(result.invite).join()];
    for (const text of shown) {
      expect(text).not.toContain(CODE);
      expect(text).not.toContain(VECTOR.slice(9, 40));
    }
    expect(JSON.parse(JSON.stringify(result.invite))).toEqual({
      listener: LISTENER,
      agent: AGENT,
      relays: ["https://relay.example.com/"],
      expiresAt: 1900000000,
    });
  });

  it("refuses what is not an invite", () => {
    const pairing = VECTOR.replace("p2pc_inv_", "p2pc_pair_");
    for (const text of ["", "p2pc_inv_", "p2pc_join_aaaa", pairing, VECTOR.toUpperCase(), `${VECTOR}!`, ` ${VECTOR}`]) {
      expect(decodeInvite(text), text).toEqual({ ok: false, error: "malformed" });
    }
  });

  it("refuses an invite longer than 2048 characters before decoding it", () => {
    const long = encode({ ...GOOD, r: Array.from({ length: 8 }, (_, i) => `https://${"a".repeat(150)}${i}.example.com/`) });
    expect(long.length).toBeGreaterThan(MAX_INVITE_LEN);
    expect(decodeInvite(long)).toEqual({ ok: false, error: "too_long" });
  });

  it("refuses a payload of the wrong shape", () => {
    const { v: _v, ...noVersion } = GOOD;
    const { m: _m, ...noCommitment } = GOOD;
    for (const payload of [
      noVersion,
      noCommitment,
      { ...GOOD, x: 1 },
      { ...GOOD, v: 2 },
      { ...GOOD, v: "1" },
      { ...GOOD, l: 5 },
      { ...GOOD, a: null },
      { ...GOOD, r: "https://relay.example.com/" },
      { ...GOOD, r: [5] },
      { ...GOOD, c: "aaaa" },
      { ...GOOD, c: CODE.toUpperCase() },
      { ...GOOD, c: 7 },
      { ...GOOD, m: COMMITMENT.slice(2) },
      { ...GOOD, m: COMMITMENT.toUpperCase().replace(/0/g, "A") },
      { ...GOOD, m: `${COMMITMENT.slice(2)}zz` },
      { ...GOOD, m: 9 },
      { ...GOOD, e: 1.5 },
      { ...GOOD, e: "1900000000" },
      [GOOD],
      "p2pc",
      null,
    ]) {
      expect(decodeInvite(encode(payload)), JSON.stringify(payload)).toEqual({ ok: false, error: "malformed" });
    }
  });

  it("refuses a listener or an agent that is not 64 lowercase hex characters", () => {
    for (const key of [LISTENER.toUpperCase(), LISTENER.slice(1), `${LISTENER}0`, `${LISTENER.slice(1)}g`, ""]) {
      expect(decodeInvite(encode({ ...GOOD, l: key })), key).toEqual({ ok: false, error: "invalid_key" });
      expect(decodeInvite(encode({ ...GOOD, a: key })), key).toEqual({ ok: false, error: "invalid_key" });
    }
  });

  it("refuses relays as H1 does: at most 8, http or https, a host, no credentials, at most 512 bytes", () => {
    const nine = Array.from({ length: 9 }, (_, i) => `https://r${i}.example.com/`);
    for (const r of [
      nine,
      ["ftp://relay.example.com/"],
      ["https://user@relay.example.com/"],
      ["https://user:pass@relay.example.com/"], // gitleaks:allow
      ["not a url"],
      [`https://relay.example.com/${"a".repeat(512)}`],
    ]) {
      expect(decodeInvite(encode({ ...GOOD, r })), JSON.stringify(r)).toEqual({ ok: false, error: "invalid_relay" });
    }
    const eight = Array.from({ length: 8 }, (_, i) => `https://r${i}.example.com/`);
    expect(decodeInvite(encode({ ...GOOD, r: eight })).ok).toBe(true);
    expect(decodeInvite(encode({ ...GOOD, r: [] })).ok).toBe(true);
  });

  it("refuses an expiry outside the dates it can represent", () => {
    for (const e of [253402300800, -377705116801]) {
      expect(decodeInvite(encode({ ...GOOD, e })), String(e)).toEqual({ ok: false, error: "invalid_expiry" });
    }
  });

  it("names the first thing that is wrong, in p2pc-proto's order", () => {
    const bad = { l: "x", a: "x", r: ["not a url"], c: "aaaa", m: "x", e: 253402300800 };
    expect(decodeInvite(encode({ ...GOOD, ...bad }))).toEqual({ ok: false, error: "invalid_key" });
    expect(decodeInvite(encode({ ...GOOD, ...bad, l: LISTENER, a: AGENT }))).toEqual({ ok: false, error: "invalid_relay" });
    expect(decodeInvite(encode({ ...GOOD, c: "aaaa", m: "x", e: 253402300800 }))).toEqual({ ok: false, error: "malformed" });
    expect(decodeInvite(encode({ ...GOOD, m: "x", e: 253402300800 }))).toEqual({ ok: false, error: "malformed" });
  });
});

describe("Invite.isExpired", () => {
  it("counts the invite as expired from its expiry on, as p2pc-proto does", () => {
    const result = decodeInvite(VECTOR);
    if (!result.ok) throw new Error(result.error);
    expect(result.invite.isExpired(1_899_999_999_999)).toBe(false);
    expect(result.invite.isExpired(1_900_000_000_000)).toBe(true);
    expect(result.invite.isExpired(1_900_000_000_001)).toBe(true);
  });
});

describe("inviteFromScan", () => {
  it("takes the invite from the QR link, or a bare invite", () => {
    expect(inviteFromScan(`https://app.example.com/invite#${VECTOR}`)).toBe(VECTOR);
    expect(inviteFromScan(`https://app.example.com/invite/#${VECTOR}`)).toBe(VECTOR);
    expect(inviteFromScan(VECTOR)).toBe(VECTOR);
    expect(inviteFromScan(`  ${VECTOR}\n`)).toBe(VECTOR);
    // A development origin on loopback, as p2pc-proto's link allows.
    expect(inviteFromScan(`http://localhost:5173/invite#${VECTOR}`)).toBe(VECTOR);
  });

  it("finds nothing in other text", () => {
    const ticket = VECTOR.replace("p2pc_inv_", "p2pc_pair_");
    for (const text of [
      "",
      "hello",
      `http://app.example.com/invite#${VECTOR}`,
      `https://app.example.com/pair#${VECTOR}`,
      `https://app.example.com/invite#${ticket}`,
      `https://app.example.com/invite?i=${VECTOR}`,
      `https://app.example.com/invite?x=1#${VECTOR}`,
      `https://user@app.example.com/invite#${VECTOR}`,
      `javascript:alert(1)//#${VECTOR}`,
      ticket,
      "p2pc_join_aaaa",
    ]) {
      expect(inviteFromScan(text), text).toBeNull();
    }
  });
});
