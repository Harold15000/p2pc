// SPDX-License-Identifier: Apache-2.0
//
// Reading the hub's answers, for the upload module and the transcribe page. What a hub sends is data: a body is read
// up to a limit, and nothing here trusts its shape.

import { SessionBlocked } from "../hub/session";
import { DeviceError, type HttpResponse } from "../transport/types";

/** At most this much of an error body is read, as p2pc-device reads it. */
export const PROBLEM_LIMIT = 64 * 1024;

export type Json = Record<string, unknown>;

export function isObject(value: unknown): value is Json {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** The JSON object in `bytes`, or `null` when they are not one. */
export function jsonOf(bytes: Uint8Array): Json | null {
  try {
    const value: unknown = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    return isObject(value) ? value : null;
  } catch {
    return null;
  }
}

/**
 * The JSON object in the answer's body, of at most `limit` bytes; `null` when the body is not a JSON object. It
 * fails as the transport does: a longer body is a `too_large` DeviceError.
 */
export async function readJson(response: HttpResponse, limit: number): Promise<Json | null> {
  return jsonOf(await response.bytes(limit));
}

/** An error as the hub answers it (RFC 9457 `application/problem+json`, p2pc-proto `Problem`). */
export interface HubProblem {
  status: number;
  /** The API's error code, such as `unknown_blob`; `null` when the body has none. */
  code: string | null;
  /** The hub's sentence about it, for the user; `null` when the body has none. */
  detail: string | null;
}

/** What the hub says about an answer that is an error. A body that cannot be read leaves only the status. */
export async function problemOf(response: HttpResponse): Promise<HubProblem> {
  let body: Json | null = null;
  try {
    body = await readJson(response, PROBLEM_LIMIT);
  } catch {
    // The status alone decides.
  }
  return {
    status: response.status,
    code: typeof body?.code === "string" ? body.code : null,
    detail: typeof body?.detail === "string" ? body.detail : null,
  };
}

/** The `code` of the hub's error body, if it has one. */
export async function problemCode(response: HttpResponse): Promise<string | null> {
  return (await problemOf(response)).code;
}

/** Why a call of the hub brought no answer. */
export type Unanswered =
  /** The hub could not be reached: the call may be made again. */
  | "hub_unreachable"
  /** The hub or this web app is too old, or this device is no longer paired: the shell's banner says which. */
  | "blocked"
  | "failed";

/** What an error thrown by a call of the hub session means. */
export function unanswered(error: unknown): Unanswered {
  if (error instanceof SessionBlocked) {
    return error.state === "offline" || error.state === "connecting" ? "hub_unreachable" : "blocked";
  }
  if (error instanceof DeviceError) {
    if (error.code === "not_paired") return "blocked";
    if (error.code === "unreachable" || error.code === "timeout" || error.code === "busy") return "hub_unreachable";
  }
  return "failed";
}
