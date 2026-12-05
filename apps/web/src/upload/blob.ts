// SPDX-License-Identifier: Apache-2.0
//
// Blob uploads (H2 §7.5, §9.4): the web app hashes a file (WebCrypto SHA-256), asks the hub whether the account has
// the blob (`HEAD`), and uploads it if it is missing. The body goes out piece by piece, read from the file as the hub
// takes it, so that the progress it reports is what was handed over and a large file is held whole only while it is
// hashed (WebCrypto hashes in one piece). The limits are the hub's: its size limit, the quotas of the account and of
// the device, and two uploads at once (§7.5 "Checks before reading the body"); the hub answers those before it reads
// the body, and the upload then stops at once. A broken upload is not resumed: the next one starts from zero (O-11).

import { type BodyUpload, DeviceError, type HttpRequest, type HttpResponse, type UploadRequest } from "../transport/types";
import { problemCode, readJson, unanswered } from "./api";

const MIB = 1024 * 1024;

/** Above this size the web app warns before it uploads (§7.5, §9.4). */
export const LARGE_UPLOAD_BYTES = 200 * MIB;

/** The size of a piece of the body: small enough for a progress that moves, large enough to cost few calls. */
export const PIECE_BYTES = 256 * 1024;

/** The most the hub's answer about one stored blob may hold. */
const STORED_LIMIT = 64 * 1024;

const DIGEST = /^[0-9a-f]{64}$/;

/** A file as the upload reads it; a `File` is one. */
export interface BlobSource {
  readonly size: number;
  arrayBuffer(): Promise<ArrayBuffer>;
  slice(start: number, end: number): { arrayBuffer(): Promise<ArrayBuffer> };
}

/** What an upload needs of the hub session (`HubSession`). */
export interface BlobHubApi {
  request(request: HttpRequest): Promise<HttpResponse>;
  upload(request: UploadRequest): Promise<BodyUpload>;
}

export type UploadProblem =
  /** The browser could not read the file: it is gone, or too large to be held for hashing. */
  | "unreadable"
  /** The hub read other bytes than the ones that were hashed: the file changed meanwhile. */
  | "changed"
  /** Larger than the hub's `max_blob_mb` (`413 too_large`). */
  | "too_large"
  /** The account's blob quota, or this device's, has no room for it (`507 quota_exceeded`). */
  | "quota"
  /** This device has two uploads in progress already (`429 too_many_uploads`). */
  | "too_many_uploads"
  /** The upload was slower than the hub allows (`408 request_timeout`). */
  | "too_slow"
  /** This device may not upload (`403`: it was paired without `blobs:write`). */
  | "not_allowed"
  /** The connection broke under the upload. The next upload starts from zero (O-11). */
  | "broken"
  /** The hub could not be reached; nothing was sent. */
  | "hub_unreachable"
  /** The hub or this web app is too old, or this device is no longer paired: the shell's banner says which. */
  | "blocked"
  | "cancelled"
  | "failed";

export type DigestOutcome = { ok: true; sha256: string } | { ok: false; problem: "unreadable" };

/** `uploaded`: false when the account had the blob already. */
export type UploadOutcome = { ok: true; uploaded: boolean } | { ok: false; problem: UploadProblem };

export interface UploadOptions {
  /** Called with the bytes handed over so far, from 0 to `total`. */
  onProgress?(sent: number, total: number): void;
  /** Aborting it gives the upload up. */
  signal?: AbortSignal;
  /** The size of a piece; tests use small ones. */
  pieceBytes?: number;
}

/** Whether the web app warns before it uploads a file of `size` bytes. */
export function isLargeUpload(size: number): boolean {
  return size > LARGE_UPLOAD_BYTES;
}

function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

/**
 * The file's SHA-256, in lowercase hex. WebCrypto hashes one buffer, so the file is read whole here; a file the
 * browser cannot read, or cannot hold, is `unreadable`.
 */
export async function digestOf(file: BlobSource, subtle: Pick<SubtleCrypto, "digest">): Promise<DigestOutcome> {
  try {
    const bytes = await file.arrayBuffer();
    if (bytes.byteLength !== file.size) return { ok: false, problem: "unreadable" };
    return { ok: true, sha256: hex(new Uint8Array(await subtle.digest("SHA-256", bytes))) };
  } catch {
    return { ok: false, problem: "unreadable" };
  }
}

/**
 * The largest blob the hub accepts, in bytes (`max_blob_mb` of `GET /v1/server`), or `null` when the hub does not
 * say or cannot be asked: the hub then decides when the upload starts (`413 too_large`).
 */
export async function maxBlobBytes(hub: Pick<BlobHubApi, "request">): Promise<number | null> {
  try {
    const response = await hub.request({ method: "GET", path: "/v1/server" });
    if (response.status !== 200) return null;
    const mib = (await readJson(response, STORED_LIMIT))?.max_blob_mb;
    if (typeof mib !== "number" || !Number.isSafeInteger(mib) || mib < 0) return null;
    const bytes = mib * MIB;
    return Number.isSafeInteger(bytes) ? bytes : null;
  } catch {
    return null;
  }
}

/** What a refusal of `POST /v1/blobs` means (§7.5). */
async function refusal(response: HttpResponse): Promise<UploadProblem> {
  switch (response.status) {
    case 413:
      return "too_large";
    case 507:
      return "quota";
    case 429:
      return "too_many_uploads";
    case 408:
      return "too_slow";
    case 403:
      return "not_allowed";
    case 400:
    case 422: {
      const code = await problemCode(response);
      return code === "digest_mismatch" || code === "body_length_mismatch" ? "changed" : "failed";
    }
    default:
      return "failed";
  }
}

/** Whether the hub's answer says that it stored this blob, and not another. */
async function storedIs(response: HttpResponse, sha256: string, size: number): Promise<boolean> {
  try {
    const stored = await readJson(response, STORED_LIMIT);
    return stored?.sha256 === sha256 && stored.size === size;
  } catch {
    return false;
  }
}

/** Sends the body of `file` and gives the hub's answer; `sent` is how much of it was handed over. */
async function send(
  upload: BodyUpload,
  file: BlobSource,
  options: UploadOptions,
): Promise<{ response: HttpResponse; sent: number } | { problem: UploadProblem }> {
  const { signal, onProgress } = options;
  const pieceBytes = options.pieceBytes ?? PIECE_BYTES;
  const total = file.size;
  const giveUp = (): void => upload.abort();
  signal?.addEventListener("abort", giveUp);
  // The hub may answer before the body is out (a refusal by size or quota): no piece is sent after its answer.
  const answered = upload.response().then(
    () => false,
    () => false,
  );
  let sent = 0;
  try {
    onProgress?.(0, total);
    while (sent < total) {
      if (signal?.aborted === true) return { problem: "cancelled" };
      const end = Math.min(total, sent + pieceBytes);
      let piece: Uint8Array;
      try {
        piece = new Uint8Array(await file.slice(sent, end).arrayBuffer());
      } catch {
        return { problem: "unreadable" };
      }
      // The file is no longer the one that was hashed.
      if (piece.length !== end - sent) return { problem: "unreadable" };
      // A piece the hub does not take any more (it has answered, or the request failed) ends the body here.
      if (!(await Promise.race([upload.write(piece), answered]))) break;
      sent = end;
      onProgress?.(sent, total);
    }
    return { response: await upload.response(), sent };
  } catch (error) {
    if (signal?.aborted === true) return { problem: "cancelled" };
    // The hub was there when the upload started: what failed since is the upload itself.
    return { problem: error instanceof DeviceError && error.code === "not_paired" ? "blocked" : "broken" };
  } finally {
    signal?.removeEventListener("abort", giveUp);
  }
}

/**
 * Makes sure the account has the blob of `file`, whose SHA-256 is `sha256` (`digestOf`): asks with `HEAD`, and
 * uploads the file if the hub does not have it.
 */
export async function uploadBlob(
  hub: BlobHubApi,
  file: BlobSource,
  sha256: string,
  options: UploadOptions = {},
): Promise<UploadOutcome> {
  const fail = (problem: UploadProblem): UploadOutcome => ({ ok: false, problem });
  // Asked again after each wait: the signal changes meanwhile.
  const cancelled = (): boolean => options.signal?.aborted === true;
  // The digest goes into a path.
  if (!DIGEST.test(sha256)) return fail("failed");
  if (cancelled()) return fail("cancelled");
  const total = file.size;

  let head: HttpResponse;
  try {
    head = await hub.request({ method: "HEAD", path: `/v1/blobs/${sha256}` });
  } catch (error) {
    return fail(unanswered(error));
  }
  if (cancelled()) return fail("cancelled");
  if (head.status === 200) {
    options.onProgress?.(total, total);
    return { ok: true, uploaded: false };
  }
  if (head.status === 403) return fail("not_allowed");
  if (head.status !== 404) return fail("failed");

  let upload: BodyUpload;
  try {
    upload = await hub.upload({
      path: "/v1/blobs",
      headers: [
        ["x-p2pc-sha256", sha256],
        ["content-type", "application/octet-stream"],
      ],
      length: total,
    });
  } catch (error) {
    return fail(unanswered(error));
  }
  try {
    const done = await send(upload, file, options);
    if ("problem" in done) return fail(done.problem);
    const { response, sent } = done;
    if (response.status !== 200 && response.status !== 201) return fail(await refusal(response));
    // A hub cannot have stored a body it was not sent, and it names the blob it stored.
    if (sent !== total || !(await storedIs(response, sha256, total))) return fail("failed");
    return { ok: true, uploaded: response.status === 201 };
  } finally {
    // Once the answer is read, whatever is left of the request is given up: a body the hub refused is not sent on.
    upload.abort();
  }
}
