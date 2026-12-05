// SPDX-License-Identifier: Apache-2.0
//
// What the native side of a device transport sends, checked and turned into the transport's types: the hub's answers
// in snake case, and failures as `{code, field?, status?, api_code?}`, or for a phone-assisted join as
// `{code, field?, state?, reason?, hub?: <a failure>}`. The WebAssembly binding sends them as JSON text
// (crates/p2pc-device-wasm/src/convert.rs); the desktop app's commands as IPC values
// (apps/desktop/src-tauri/src/bridge/wire.rs). tauri.ts reads them with these rules. wasm.ts keeps its own copy of the
// same rules for the binding's text; the transport contract (contract.test.ts) holds both to the same results.
//
// Every value is checked, since the other side could be of another build: a value that is not what it sends is
// `Malformed`, which the transports report as a `protocol` DeviceError.

import {
  type ConnectionStatus,
  DeviceError,
  type DeviceFailure,
  type HubAddress,
  type InviteRefusal,
  JoinError,
  type JoinFailure,
  type JoinRequestState,
  type ServerInfo,
} from "./types";

/** The answer is not what the native side sends. */
export class Malformed extends Error {}

export function record(value: unknown): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw new Malformed();
  return value as Record<string, unknown>;
}

export function string(value: unknown): string {
  if (typeof value !== "string") throw new Malformed();
  return value;
}

export function nullableString(value: unknown): string | null {
  return value === null || value === undefined ? null : string(value);
}

export function integer(value: unknown): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value)) throw new Malformed();
  return value;
}

export function strings(value: unknown): string[] {
  if (!Array.isArray(value)) throw new Malformed();
  return value.map(string);
}

/** Headers as name and value pairs: `[["content-type", "application/json"], …]`. */
export function headerPairs(value: unknown): Array<[string, string]> {
  if (!Array.isArray(value)) throw new Malformed();
  return value.map((pair) => {
    if (!Array.isArray(pair) || pair.length !== 2) throw new Malformed();
    return [string(pair[0]), string(pair[1])];
  });
}

export function hubOf(value: unknown): HubAddress {
  const hub = record(value);
  return { nodeId: string(hub.node_id), relays: strings(hub.relays) };
}

/** The API's JSON of `ServerInfo` (p2pc-proto): it leaves out `api_version` when it is 1, and the names when unset. */
export function serverInfoOf(value: unknown): ServerInfo {
  const s = record(value);
  return {
    nodeId: string(s.node_id),
    relays: strings(s.relays),
    version: string(s.version),
    apiVersion: s.api_version === undefined ? 1 : integer(s.api_version),
    minWebVersion: nullableString(s.min_web_version),
    hubName: nullableString(s.hub_name),
  };
}

const STATUSES: ReadonlySet<string> = new Set<ConnectionStatus>(["disconnected", "connected", "not_paired", "closed"]);

/** A status this build does not know reads as `disconnected`. */
export function statusOf(value: unknown): ConnectionStatus {
  return typeof value === "string" && STATUSES.has(value) ? (value as ConnectionStatus) : "disconnected";
}

/** A check phrase (§5.4 step 7): six words of the fixed list, which is lowercase letters. */
export function phraseOf(value: unknown): string[] {
  const words = strings(value);
  if (words.length !== 6 || !words.every((word) => /^[a-z]{1,16}$/.test(word))) throw new Malformed();
  return words;
}

const DEVICE_FAILURES: ReadonlySet<string> = new Set<DeviceFailure>([
  "not_paired",
  "closed",
  "invalid_request",
  "request_body",
  "invalid_hub",
  "unreachable",
  "busy",
  "timeout",
  "protocol",
  "api",
  "too_large",
  "other",
]);

const JOIN_FAILURES: ReadonlySet<string> = new Set<JoinFailure>([
  "invalid_input",
  "request",
  "refused",
  "unreachable",
  "protocol",
  "closed",
]);

const JOIN_STATES: ReadonlySet<string> = new Set<JoinRequestState>([
  "awaiting_reveal",
  "pending",
  "approved",
  "rejected",
  "expired",
  "delivered",
]);

const INVITE_REFUSALS: ReadonlySet<string> = new Set<InviteRefusal>([
  "invalid_code",
  "expired",
  "already_open",
  "hub_mismatch",
  "unknown",
]);

/** The DeviceError of a failure the native side sent; one that is not its failure (or `null`) is `other`. */
export function deviceErrorFrom(failure: Record<string, unknown> | null): DeviceError {
  const code = failure?.code;
  if (typeof code !== "string" || !DEVICE_FAILURES.has(code)) return new DeviceError("other");
  if (code !== "api") return new DeviceError(code as DeviceFailure);
  const status = typeof failure?.status === "number" ? failure.status : undefined;
  const apiCode = typeof failure?.api_code === "string" ? failure.api_code : undefined;
  return new DeviceError("api", status, apiCode);
}

/**
 * Why a step of a join failed. A call of the hub that failed (`hub`) is the DeviceError that a request would give,
 * and so is anything that is not the native side's failure; the rest is a JoinError.
 */
export function joinErrorFrom(failure: Record<string, unknown> | null): JoinError | DeviceError {
  const code = failure?.code;
  if (code === "hub") {
    const hub = failure?.hub;
    return deviceErrorFrom(typeof hub === "object" && hub !== null ? (hub as Record<string, unknown>) : null);
  }
  if (typeof code !== "string" || !JOIN_FAILURES.has(code)) return new DeviceError("other");
  switch (code as JoinFailure) {
    case "invalid_input":
      return new JoinError("invalid_input", { field: typeof failure?.field === "string" ? failure.field : undefined });
    case "request": {
      const state = failure?.state;
      if (typeof state !== "string" || !JOIN_STATES.has(state)) return new DeviceError("other");
      return new JoinError("request", { state: state as JoinRequestState });
    }
    case "refused": {
      const reason = failure?.reason;
      const known = typeof reason === "string" && INVITE_REFUSALS.has(reason);
      return new JoinError("refused", { reason: known ? (reason as InviteRefusal) : "unknown" });
    }
    default:
      return new JoinError(code as JoinFailure);
  }
}
