// SPDX-License-Identifier: Apache-2.0

import { webcrypto } from "node:crypto";

import { beforeEach, describe, expect, it } from "vitest";

import type { HubSession } from "../hub/session";
import type { BodyUpload } from "../transport/types";
import {
  type BlobHubApi,
  LARGE_UPLOAD_BYTES,
  type UploadOutcome,
  digestOf,
  isLargeUpload,
  maxBlobBytes,
  uploadBlob,
} from "./blob";
import { BlobHub, TestFile, bytesResponse, sessionWith, sha256Hex, someBytes } from "./testing";

const subtle = webcrypto.subtle as unknown as SubtleCrypto;
const PIECE = 1024;

let hub: BlobHub;
let session: HubSession;

beforeEach(async () => {
  hub = new BlobHub();
  ({ session } = await sessionWith(hub));
});

/** What reached the hub about blobs. */
function sent(): string[] {
  return hub.requests.filter((r) => r.path.startsWith("/v1/blobs")).map((r) => `${r.method} ${r.path}`);
}

/** Hashes and uploads `file`, with the progress it reported. */
async function upload(
  file: TestFile,
  options: { signal?: AbortSignal } = {},
): Promise<{ outcome: UploadOutcome; digest: string; progress: Array<[number, number]> }> {
  const hashed = await digestOf(file, subtle);
  if (!hashed.ok) throw new Error(hashed.problem);
  const progress: Array<[number, number]> = [];
  const outcome = await uploadBlob(session, file, hashed.sha256, {
    pieceBytes: PIECE,
    onProgress: (done, total) => void progress.push([done, total]),
    ...options,
  });
  return { outcome, digest: hashed.sha256, progress };
}

describe("digestOf", () => {
  it("is the SHA-256 of the file, in lowercase hex", async () => {
    const file = new TestFile(someBytes(5000));
    expect(await digestOf(file, subtle)).toEqual({ ok: true, sha256: sha256Hex(file.bytes) });
    expect(await digestOf(new TestFile(new Uint8Array()), subtle)).toEqual({
      ok: true,
      // The digest of no bytes, a public constant.
      sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", // gitleaks:allow
    });
  });

  it("says that a file cannot be read, instead of failing", async () => {
    const file = new TestFile(someBytes(10));
    file.failWhole = true;
    expect(await digestOf(file, subtle)).toEqual({ ok: false, problem: "unreadable" });
  });

  it("refuses a file whose bytes are not the size it says", async () => {
    const file = new TestFile(someBytes(10));
    Object.defineProperty(file, "size", { value: 12 });
    expect(await digestOf(file, subtle)).toEqual({ ok: false, problem: "unreadable" });
  });
});

describe("the warning above 200 MiB (§7.5, §9.4)", () => {
  it("starts above 200 MiB, not at it", () => {
    expect(LARGE_UPLOAD_BYTES).toBe(200 * 1024 * 1024);
    expect(isLargeUpload(LARGE_UPLOAD_BYTES)).toBe(false);
    expect(isLargeUpload(LARGE_UPLOAD_BYTES + 1)).toBe(true);
  });
});

describe("maxBlobBytes", () => {
  it("is the hub's max_blob_mb, in bytes", async () => {
    expect(await maxBlobBytes(session)).toBe(2048 * 1024 * 1024);
    hub.maxBlobMb = 1;
    expect(await maxBlobBytes(session)).toBe(1024 * 1024);
  });

  it("is unknown when the hub does not say, says nonsense or cannot be asked", async () => {
    hub.maxBlobMb = null;
    expect(await maxBlobBytes(session)).toBeNull();
    for (const nonsense of [-1, 1.5, 2 ** 60]) {
      hub.maxBlobMb = nonsense;
      expect(await maxBlobBytes(session), String(nonsense)).toBeNull();
    }
    hub.maxBlobMb = 2048;
    hub.refusals.set("server", { status: 500, code: "internal" });
    expect(await maxBlobBytes(session)).toBeNull();
    hub.refusals.clear();
    hub.reachable = false;
    expect(await maxBlobBytes(session)).toBeNull();
  });
});

describe("uploadBlob (H2 §7.5, §9.4)", () => {
  it("asks whether the hub has the blob, then sends it in pieces with its digest and its length", async () => {
    const file = new TestFile(someBytes(3 * PIECE + 100));
    const { outcome, digest, progress } = await upload(file);

    expect(outcome).toEqual({ ok: true, uploaded: true });
    expect(sent()).toEqual([`HEAD /v1/blobs/${digest}`, "POST /v1/blobs"]);
    const post = hub.requests.at(-1);
    expect(post?.headers).toEqual([
      ["x-p2pc-sha256", digest],
      ["content-type", "application/octet-stream"],
      ["content-length", String(file.size)],
    ]);
    expect(hub.blobs.get(digest)).toEqual(file.bytes);
    // Piece by piece, never the whole file at once, and the progress follows what was handed over.
    expect(file.sliceReads).toEqual([
      [0, PIECE],
      [PIECE, 2 * PIECE],
      [2 * PIECE, 3 * PIECE],
      [3 * PIECE, 3 * PIECE + 100],
    ]);
    expect(progress).toEqual([
      [0, file.size],
      [PIECE, file.size],
      [2 * PIECE, file.size],
      [3 * PIECE, file.size],
      [file.size, file.size],
    ]);
  });

  it("uploads nothing when the hub has the blob", async () => {
    const file = new TestFile(someBytes(2000));
    hub.hold(file.bytes);
    const { outcome, digest, progress } = await upload(file);
    expect(outcome).toEqual({ ok: true, uploaded: false });
    expect(sent()).toEqual([`HEAD /v1/blobs/${digest}`]);
    expect(file.sliceReads).toEqual([]);
    expect(progress).toEqual([]);
  });

  it("uploads an empty file as an empty body", async () => {
    const file = new TestFile(new Uint8Array());
    const { outcome, digest } = await upload(file);
    expect(outcome).toEqual({ ok: true, uploaded: true });
    expect(hub.blobs.get(digest)).toEqual(new Uint8Array());
  });

  it("refuses a digest that is not one, before it asks the hub", async () => {
    const file = new TestFile(someBytes(10));
    for (const digest of ["", "abc", "A".repeat(64), `${"a".repeat(64)}/../x`]) {
      expect(await uploadBlob(session, file, digest), digest).toEqual({ ok: false, problem: "failed" });
    }
    expect(sent()).toEqual([]);
  });

  it("stops at once when the hub refuses before it reads the body: too large, over quota, too many uploads", async () => {
    const cases: Array<[() => void, string]> = [
      [() => void (hub.maxBlobMb = 0), "too_large"],
      [() => void (hub.quotaBytes = 100), "quota"],
      [() => void (hub.uploadsElsewhere = 2), "too_many_uploads"],
      [() => void hub.refusals.set("upload", { status: 403, code: "forbidden" }), "not_allowed"],
      [() => void hub.refusals.set("upload", { status: 500, code: "internal" }), "failed"],
    ];
    for (const [arrange, problem] of cases) {
      hub = Object.assign(hub, { maxBlobMb: 2048, quotaBytes: 1 << 30, uploadsElsewhere: 0 });
      hub.refusals.clear();
      hub.requests.length = 0;
      arrange();
      const file = new TestFile(someBytes(5 * PIECE));
      const { outcome } = await upload(file);
      expect(outcome, problem).toEqual({ ok: false, problem });
      // The hub answered without the body: none reached it, and the file was not read to its end.
      expect(sent().filter((line) => line.startsWith("POST")), problem).toEqual([]);
      expect(file.sliceReads.length, problem).toBeLessThan(5);
      expect(hub.blobs.size).toBe(0);
    }
  });

  it("says what the hub found wrong with a body it read", async () => {
    const cases: Array<[{ status: number; code: string }, string]> = [
      [{ status: 408, code: "request_timeout" }, "too_slow"],
      [{ status: 422, code: "digest_mismatch" }, "changed"],
      [{ status: 400, code: "body_length_mismatch" }, "changed"],
      [{ status: 507, code: "quota_exceeded" }, "quota"],
      [{ status: 413, code: "too_large" }, "too_large"],
      [{ status: 429, code: "too_many_uploads" }, "too_many_uploads"],
      [{ status: 422, code: "validation_failed" }, "failed"],
      [{ status: 400, code: "invalid_content_length" }, "failed"],
      [{ status: 411, code: "length_required" }, "failed"],
      [{ status: 503, code: "unavailable" }, "failed"],
    ];
    for (const [refusal, problem] of cases) {
      hub.refusals.set("stored", refusal);
      const { outcome } = await upload(new TestFile(someBytes(100)));
      expect(outcome, refusal.code).toEqual({ ok: false, problem });
    }
  });

  it("a file that changed after it was hashed is refused by the hub's own digest check", async () => {
    const file = new TestFile(someBytes(2 * PIECE));
    file.bytesLater = someBytes(2 * PIECE, 9);
    const { outcome } = await upload(file);
    expect(outcome).toEqual({ ok: false, problem: "changed" });
    expect(hub.blobs.size).toBe(0);
  });

  it("gives the upload up when the file can no longer be read, or got shorter", async () => {
    const gone = new TestFile(someBytes(4 * PIECE));
    gone.failSliceFrom = 2 * PIECE;
    expect((await upload(gone)).outcome).toEqual({ ok: false, problem: "unreadable" });

    const shorter = new TestFile(someBytes(4 * PIECE));
    shorter.bytesLater = shorter.bytes.slice(0, 3 * PIECE - 1);
    expect((await upload(shorter)).outcome).toEqual({ ok: false, problem: "unreadable" });
    expect(hub.blobs.size).toBe(0);
    expect(sent().filter((line) => line.startsWith("POST"))).toEqual([]);
  });

  it("a broken upload starts from zero (O-11)", async () => {
    const file = new TestFile(someBytes(4 * PIECE));
    hub.duringUpload = async (received) => {
      if (received === 2 * PIECE) hub.reachable = false;
    };
    const first = await upload(file);
    expect(first.outcome).toEqual({ ok: false, problem: "broken" });
    expect(hub.blobs.size).toBe(0);

    hub.duringUpload = null;
    hub.reachable = true;
    file.sliceReads.length = 0;
    const second = await upload(file);
    expect(second.outcome).toEqual({ ok: true, uploaded: true });
    // Every byte again: nothing of the broken upload is reused.
    expect(file.sliceReads[0]).toEqual([0, PIECE]);
    expect(file.sliceReads).toHaveLength(4);
    expect(second.progress[0]).toEqual([0, file.size]);
    expect(hub.blobs.get(second.digest)).toEqual(file.bytes);
  });

  it("stops when it is cancelled: before it starts, and in the middle of the body", async () => {
    const before = new AbortController();
    before.abort();
    const file = new TestFile(someBytes(4 * PIECE));
    expect((await upload(file, { signal: before.signal })).outcome).toEqual({ ok: false, problem: "cancelled" });
    expect(sent()).toEqual([]);

    const during = new AbortController();
    hub.duringUpload = async (received) => {
      if (received === 2 * PIECE) during.abort();
    };
    const { outcome } = await upload(file, { signal: during.signal });
    expect(outcome).toEqual({ ok: false, problem: "cancelled" });
    expect(hub.blobs.size).toBe(0);
    expect(file.sliceReads.length).toBeLessThan(4);
    expect(sent().filter((line) => line.startsWith("POST"))).toEqual([]);
  });

  it("says that the hub cannot be reached, or will not be asked, before anything is sent", async () => {
    const file = new TestFile(someBytes(100));
    hub.reachable = false;
    expect((await upload(file)).outcome).toEqual({ ok: false, problem: "hub_unreachable" });
    hub.reachable = true;
    hub.version = "0.1.0";
    expect((await upload(file)).outcome).toEqual({ ok: false, problem: "blocked" });
    hub.version = "0.2.0";
    for (const device of hub.devices.values()) device.revoked = true;
    expect((await upload(file)).outcome).toEqual({ ok: false, problem: "blocked" });
    expect(sent()).toEqual([]);
  });

  it("a device without blobs:write is told so by the HEAD", async () => {
    hub.allowed = false;
    const file = new TestFile(someBytes(100));
    expect((await upload(file)).outcome).toEqual({ ok: false, problem: "not_allowed" });
    expect(file.sliceReads).toEqual([]);
  });

  it("a hub that answers the HEAD with anything else is not sent the file", async () => {
    hub.refusals.set("head", { status: 500, code: "internal" });
    const file = new TestFile(someBytes(100));
    expect((await upload(file)).outcome).toEqual({ ok: false, problem: "failed" });
    expect(file.sliceReads).toEqual([]);
  });

  it("does not take a hub's word that it stored something else", async () => {
    const file = new TestFile(someBytes(100));
    const digest = sha256Hex(file.bytes);
    const answers = [
      new TextEncoder().encode("<html>stored</html>"),
      new TextEncoder().encode(JSON.stringify({ sha256: "f".repeat(64), size: 100 })),
      new TextEncoder().encode(JSON.stringify({ sha256: digest, size: 99 })),
      new TextEncoder().encode(JSON.stringify([digest])),
      // Longer than any answer about one blob.
      new Uint8Array(200_000).fill(0x20),
    ];
    for (const answer of answers) {
      hub.blobs.clear();
      hub.storedInstead = bytesResponse(201, answer);
      expect((await upload(file)).outcome, new TextDecoder().decode(answer.slice(0, 40))).toEqual({
        ok: false,
        problem: "failed",
      });
    }
  });

  it("does not wait for a piece the hub stopped taking once the hub has answered, and gives the rest up", async () => {
    const events: string[] = [];
    const refusal = bytesResponse(
      422,
      new TextEncoder().encode(JSON.stringify({ code: "digest_mismatch" })),
    );
    const stalled: BodyUpload = {
      // The hub reads no more: the transport never has room for this piece.
      write: () => new Promise<boolean>(() => {}),
      response: async () => ({
        ...refusal,
        bytes: async (limit: number) => {
          events.push("answer read");
          return refusal.bytes(limit);
        },
      }),
      abort: () => void events.push("given up"),
    };
    const api: BlobHubApi = {
      request: async () => bytesResponse(404, new Uint8Array()),
      upload: async () => stalled,
    };
    const file = new TestFile(someBytes(4 * PIECE));
    const outcome = await uploadBlob(api, file, sha256Hex(file.bytes), { pieceBytes: PIECE });
    expect(outcome).toEqual({ ok: false, problem: "changed" });
    // The answer is read before the request is given up: giving it up may end the stream the answer comes on.
    expect(events).toEqual(["answer read", "given up"]);
    expect(file.sliceReads).toHaveLength(1);
  });

  it("gives up a request whose file cannot be read, and one whose connection broke", async () => {
    for (const arrange of [
      (file: TestFile) => void (file.failSliceFrom = 0),
      () => void (hub.duringUpload = async () => void (hub.reachable = false)),
    ]) {
      let given = 0;
      const api: BlobHubApi = {
        request: (request) => session.request(request),
        upload: async (request) => {
          const upload = await session.upload(request);
          return {
            write: (bytes) => upload.write(bytes),
            response: () => upload.response(),
            abort: () => {
              given += 1;
              upload.abort();
            },
          };
        },
      };
      hub.reachable = true;
      hub.duringUpload = null;
      const file = new TestFile(someBytes(4 * PIECE));
      arrange(file);
      const outcome = await uploadBlob(api, file, sha256Hex(file.bytes), { pieceBytes: PIECE });
      expect(outcome.ok).toBe(false);
      expect(given).toBeGreaterThan(0);
    }
  });

  it("does not take a hub's word that it stored a body it did not read", async () => {
    const file = new TestFile(someBytes(4 * PIECE));
    const digest = sha256Hex(file.bytes);
    // Before it has read the body, the hub says what it says of a blob it stored: this digest and this size.
    const stored = JSON.stringify({ sha256: digest, size: file.size });
    class Eager extends BlobHub {
      override uploadRefusal(): ReturnType<BlobHub["uploadRefusal"]> {
        return bytesResponse(201, new TextEncoder().encode(stored));
      }
    }
    const { session: other } = await sessionWith(new Eager());
    expect(await uploadBlob(other, file, digest, { pieceBytes: PIECE })).toEqual({ ok: false, problem: "failed" });
    // The answer alone would do: only that the body did not go out speaks against it.
    expect(file.sliceReads.length).toBeLessThan(4);
  });
});
