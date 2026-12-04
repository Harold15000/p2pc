// SPDX-License-Identifier: Apache-2.0
//
// The device side of pairing (H2 §5.3), for a ticket the web app has already taken out of the address (§5.2):
// 1. decode the ticket and check that this build may use its relays (§9.5), and the label;
// 2. make the device key from the CSPRNG, or reuse the one stored for this hub by an attempt whose answer was lost,
//    and store it **before** dialling (§5.3 step 1);
// 3. pair through the transport, which retries while the ticket is valid;
// 4. store what the hub answered (§5.3 step 4).

import type { DeviceRecord, DeviceStore } from "../storage/keystore";
import { type DeviceTransport, PairError } from "../transport/types";
import { MAX_LABEL_BYTES, MAX_PLATFORM_BYTES, displayTextOk } from "./display-text";
import { relaysAllowed } from "./relays";
import { decodeTicket } from "./ticket";

const DEVICE_KEY_LEN = 32;

export interface PairEnv {
  transport: DeviceTransport;
  store: DeviceStore;
  crypto: Pick<Crypto, "getRandomValues">;
  /** This build's relay origins (its CSP `connect-src`). */
  allowedRelays: readonly string[];
  /** `navigator.storage.persist()` (§9.3). */
  persist(): Promise<boolean>;
}

export type PairOutcome =
  | { kind: "paired"; record: DeviceRecord }
  /** Not a ticket, or the hub refused it: unknown, expired, revoked or used (one answer for all, §5.3). */
  | { kind: "invalid_ticket" }
  /** The ticket names a relay this build's CSP does not allow (§9.5). */
  | { kind: "relay_not_allowed" }
  | { kind: "invalid_label" }
  /** This browser is paired already; "Forget this cloud" comes first. */
  | { kind: "already_paired"; hubName: string }
  /** The ticket expired before the hub could be reached. */
  | { kind: "expired" }
  | { kind: "unreachable" }
  | { kind: "busy" }
  | { kind: "hub_too_old" }
  | { kind: "failed" };

/** The stored key for `hub`, if an earlier attempt stored one and it still decrypts. */
async function pendingKeyFor(store: DeviceStore, hub: string): Promise<Uint8Array<ArrayBuffer> | null> {
  const loaded = await store.load();
  if (loaded.kind !== "device" || loaded.record.state !== "pending" || loaded.record.hub.nodeId !== hub) return null;
  try {
    return await loaded.deviceKey();
  } catch {
    return null;
  }
}

function outcomeOf(error: unknown): PairOutcome {
  if (!(error instanceof PairError)) return { kind: "failed" };
  switch (error.code) {
    case "invalid_ticket":
      return { kind: "invalid_ticket" };
    case "invalid_input":
      return error.field === "ticket" ? { kind: "invalid_ticket" } : { kind: "invalid_label" };
    case "expired":
      return { kind: "expired" };
    case "unreachable":
      return { kind: "unreachable" };
    case "rate_limited":
      return { kind: "busy" };
    case "hub_too_old":
      return { kind: "hub_too_old" };
    case "protocol":
      return { kind: "failed" };
  }
}

export async function pairDevice(
  env: PairEnv,
  ticketText: string,
  device: { label: string; platform: string },
): Promise<PairOutcome> {
  const decoded = decodeTicket(ticketText);
  if (!decoded.ok) return { kind: "invalid_ticket" };
  const ticket = decoded.ticket;
  if (!relaysAllowed(ticket.relays, env.allowedRelays)) return { kind: "relay_not_allowed" };
  const label = device.label.trim();
  if (label === "" || !displayTextOk(label, MAX_LABEL_BYTES) || !displayTextOk(device.platform, MAX_PLATFORM_BYTES)) {
    return { kind: "invalid_label" };
  }

  const loaded = await env.store.load();
  if (loaded.kind === "device" && loaded.record.state === "paired") {
    return { kind: "already_paired", hubName: loaded.record.paired?.hubName ?? "" };
  }

  const key =
    (await pendingKeyFor(env.store, ticket.hub)) ?? env.crypto.getRandomValues(new Uint8Array(DEVICE_KEY_LEN));
  try {
    try {
      await env.persist();
    } catch {
      // Not every browser has it; the iOS steps of §9.3 cover the browser that matters.
    }
    await env.store.savePending(key, { nodeId: ticket.hub, relays: [...ticket.relays] }, {
      label,
      platform: device.platform,
    });
    let paired;
    try {
      paired = await env.transport.pair({ deviceKey: key, ticket: ticket.reveal(), label, platform: device.platform });
    } catch (error) {
      // A refused ticket means this key is no device of the hub's, or a revoked one (§5.2): it is of no further use.
      if (error instanceof PairError && error.code === "invalid_ticket") await env.store.deleteRecord();
      return outcomeOf(error);
    }
    await env.store.markPaired({
      deviceId: paired.deviceId,
      hubName: paired.hubName,
      accountId: paired.accountId,
      scopes: paired.scopes,
      serverVersion: paired.serverVersion,
      apiVersion: paired.apiVersion,
    });
    const done = await env.store.load();
    return done.kind === "device" ? { kind: "paired", record: done.record } : { kind: "failed" };
  } finally {
    key.fill(0);
  }
}
