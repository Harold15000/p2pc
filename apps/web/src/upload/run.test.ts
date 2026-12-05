// SPDX-License-Identifier: Apache-2.0

import { webcrypto } from "node:crypto";

import { beforeEach, describe, expect, it } from "vitest";

import type { HubSession } from "../hub/session";
import { DeviceError } from "../transport/types";
import { type RunEnv, type RunState, TranscribeRun } from "./run";
import { BlobHub, TestFile, jobId, sessionWith, sha256Hex, someBytes } from "./testing";
import { type TranscribeTemplate, loadTemplate } from "./transcribe";

const PIECE = 1024;

let hub: BlobHub;
let session: HubSession;
let template: TranscribeTemplate;
let env: RunEnv;
let keys: string[];

beforeEach(async () => {
  hub = new BlobHub();
  ({ session } = await sessionWith(hub));
  const loaded = await loadTemplate(session);
  if (!loaded.ok) throw new Error(loaded.problem);
  template = loaded.template;
  hub.requests.length = 0;
  keys = [];
  env = {
    hub: session,
    subtle: webcrypto.subtle as unknown as SubtleCrypto,
    newKey: () => {
      const key = `key-${keys.length + 1}`;
      keys.push(key);
      return key;
    },
    pieceBytes: PIECE,
  };
});

/** What reached the hub, without the `GET /v1/server` of a connection. */
function sent(): string[] {
  return hub.requests.filter((r) => r.path !== "/v1/server").map((r) => `${r.method} ${r.path}`);
}

function launchBodies(): Array<Record<string, unknown>> {
  return hub.requests
    .filter((r) => r.path.endsWith("/launch"))
    .map((r) => JSON.parse(new TextDecoder().decode(r.body)) as Record<string, unknown>);
}

/** A run of `file`, with every state it reported. */
function start(file: TestFile, choices: Record<string, string> = {}): { run: TranscribeRun; states: RunState[] } {
  const states: RunState[] = [];
  const run = new TranscribeRun(env, template, file, choices, (state) => void states.push(state));
  return { run, states };
}

const kinds = (states: RunState[]): string[] => states.map((state) => state.kind);

describe("TranscribeRun (H2 §9.4)", () => {
  it("hashes the file, uploads it, and launches the template with it", async () => {
    const file = new TestFile(someBytes(2 * PIECE + 10));
    const { run, states } = start(file, { language: "es" });
    expect(run.state).toEqual({ kind: "reading" });

    const end = await run.run();
    const digest = sha256Hex(file.bytes);
    expect(end).toMatchObject({ kind: "launched", job: { id: jobId(1), status: "queued" } });
    expect(run.state).toBe(end);
    expect(states).toEqual([
      { kind: "reading" },
      { kind: "asking" },
      { kind: "uploading", sent: 0, total: file.size },
      { kind: "uploading", sent: PIECE, total: file.size },
      { kind: "uploading", sent: 2 * PIECE, total: file.size },
      { kind: "uploading", sent: file.size, total: file.size },
      { kind: "launching" },
      end,
    ]);
    expect(sent()).toEqual([`HEAD /v1/blobs/${digest}`, "POST /v1/blobs", "POST /v1/templates/transcribe/launch"]);
    expect(hub.blobs.get(digest)).toEqual(file.bytes);
    expect(hub.lastJob?.params).toEqual({ audio: `sha256:${digest}`, language: "es", model: "small" });
  });

  it("uploads nothing when the hub has the blob", async () => {
    const file = new TestFile(someBytes(3 * PIECE));
    const digest = hub.hold(file.bytes);
    const { run, states } = start(file);
    expect(await run.run()).toMatchObject({ kind: "launched" });
    expect(sent()).toEqual([`HEAD /v1/blobs/${digest}`, "POST /v1/templates/transcribe/launch"]);
    expect(file.sliceReads).toEqual([]);
    expect(kinds(states)).toEqual(["reading", "asking", "launching", "launched"]);
  });

  it("refuses an empty file before it reads or sends anything", async () => {
    const file = new TestFile(new Uint8Array());
    const { run } = start(file);
    expect(await run.run()).toEqual({ kind: "failed", problem: "empty", retry: false, detail: null });
    expect(file.wholeReads).toBe(0);
    expect(sent()).toEqual([]);
    // Trying again changes nothing.
    expect(await run.run()).toMatchObject({ kind: "failed", problem: "empty" });
    expect(sent()).toEqual([]);
  });

  it("says that the file cannot be read, and reads it again when asked to try again", async () => {
    const file = new TestFile(someBytes(100));
    file.failWhole = true;
    const { run } = start(file);
    expect(await run.run()).toEqual({ kind: "failed", problem: "unreadable", retry: true, detail: null });
    expect(sent()).toEqual([]);
    file.failWhole = false;
    expect(await run.run()).toMatchObject({ kind: "launched" });
    expect(file.wholeReads).toBe(2);
  });

  it("a broken upload starts from zero when it is tried again, without hashing the file again (O-11)", async () => {
    const file = new TestFile(someBytes(4 * PIECE));
    hub.duringUpload = async (received) => {
      if (received === 2 * PIECE) hub.reachable = false;
    };
    const { run, states } = start(file);
    expect(await run.run()).toEqual({ kind: "failed", problem: "broken", retry: true, detail: null });
    expect(hub.blobs.size).toBe(0);
    expect(hub.jobs).toHaveLength(0);

    hub.duringUpload = null;
    hub.reachable = true;
    file.sliceReads.length = 0;
    states.length = 0;
    expect(await run.run()).toMatchObject({ kind: "launched" });
    expect(file.wholeReads).toBe(1);
    expect(file.sliceReads[0]).toEqual([0, PIECE]);
    expect(file.sliceReads).toHaveLength(4);
    expect(states.slice(0, 2)).toEqual([{ kind: "asking" }, { kind: "uploading", sent: 0, total: file.size }]);
    expect(hub.blobs.get(sha256Hex(file.bytes))).toEqual(file.bytes);
  });

  it("hashes again a file that changed under the upload", async () => {
    const file = new TestFile(someBytes(2 * PIECE));
    file.bytesLater = someBytes(2 * PIECE, 5);
    const { run } = start(file);
    expect(await run.run()).toEqual({ kind: "failed", problem: "changed", retry: true, detail: null });
    // The file settles on its new content: the next try hashes what is there now.
    const settled = new TestFile(file.bytesLater);
    Object.assign(file, { bytes: settled.bytes, bytesLater: null });
    expect(await run.run()).toMatchObject({ kind: "launched" });
    expect(file.wholeReads).toBe(2);
    expect(hub.lastJob?.params.audio).toBe(`sha256:${sha256Hex(settled.bytes)}`);
  });

  it("says which limit of the hub stopped the upload, and offers another try only where one can help", async () => {
    const cases: Array<[() => void, string, boolean]> = [
      [() => void (hub.maxBlobMb = 0), "too_large", false],
      [() => void (hub.quotaBytes = 10), "quota", true],
      [() => void (hub.uploadsElsewhere = 2), "too_many_uploads", true],
      [() => void hub.refusals.set("stored", { status: 408, code: "request_timeout" }), "too_slow", true],
      [() => void (hub.allowed = false), "not_allowed", false],
      [() => void (hub.reachable = false), "hub_unreachable", true],
      [() => void hub.refusals.set("head", { status: 500, code: "internal" }), "failed", true],
    ];
    for (const [arrange, problem, retry] of cases) {
      Object.assign(hub, { maxBlobMb: 2048, quotaBytes: 1 << 30, uploadsElsewhere: 0, allowed: true, reachable: true });
      hub.refusals.clear();
      arrange();
      const { run } = start(new TestFile(someBytes(PIECE)));
      expect(await run.run(), problem).toEqual({ kind: "failed", problem, retry, detail: null });
      expect(hub.jobs).toHaveLength(0);
    }
  });

  it("does not try again what cannot succeed", async () => {
    hub.maxBlobMb = 0;
    const { run } = start(new TestFile(someBytes(PIECE)));
    await run.run();
    hub.maxBlobMb = 2048;
    hub.requests.length = 0;
    expect(await run.run()).toMatchObject({ kind: "failed", problem: "too_large", retry: false });
    expect(sent()).toEqual([]);
  });

  it("a launch whose answer was lost is sent again as the same launch, and uploads nothing twice", async () => {
    const file = new TestFile(someBytes(2 * PIECE));
    hub.afterServe = (request) => {
      if (!request.path.endsWith("/launch")) return;
      hub.afterServe = null;
      throw new DeviceError("unreachable");
    };
    const { run } = start(file);
    expect(await run.run()).toEqual({ kind: "failed", problem: "hub_unreachable", retry: true, detail: null });
    // The hub did launch it.
    expect(hub.jobs).toHaveLength(1);

    hub.requests.length = 0;
    expect(await run.run()).toMatchObject({ kind: "launched", job: { id: jobId(1) } });
    expect(hub.jobs).toHaveLength(1);
    expect(sent()).toEqual(["POST /v1/templates/transcribe/launch"]);
    expect(keys).toEqual(["key-1"]);
    expect(launchBodies()[0]?.idempotency_key).toBe("key-1");
  });

  it("uploads the file when the hub's blob went between its answer and the launch, once", async () => {
    const file = new TestFile(someBytes(2 * PIECE));
    const digest = hub.hold(file.bytes);
    // The blob expires right after the hub said it has it (§7.5 "Lifetime").
    hub.afterServe = (request) => {
      if (request.method !== "HEAD") return;
      hub.afterServe = null;
      hub.blobs.clear();
    };
    const { run } = start(file);
    expect(await run.run()).toMatchObject({ kind: "launched" });
    expect(sent()).toEqual([
      `HEAD /v1/blobs/${digest}`,
      "POST /v1/templates/transcribe/launch",
      `HEAD /v1/blobs/${digest}`,
      "POST /v1/blobs",
      "POST /v1/templates/transcribe/launch",
    ]);
    expect(hub.jobs).toHaveLength(1);

    // A hub that never finds the blob is not asked for ever.
    hub.requests.length = 0;
    hub.refusals.set("launch", { status: 422, code: "unknown_blob" });
    const again = start(new TestFile(someBytes(PIECE, 3)));
    expect(await again.run.run()).toEqual({ kind: "failed", problem: "failed", retry: true, detail: null });
    expect(sent().filter((line) => line.endsWith("/launch"))).toHaveLength(2);
  });

  it("says what the hub refused to launch, with the hub's words about a daily limit", async () => {
    const detail = "Your daily limit does not allow the template `transcribe`: it needs 4 units, and 1 units are left.";
    const cases: Array<[{ status: number; code: string; detail?: string }, string, boolean, string | null]> = [
      [{ status: 402, code: "cap_exceeded", detail }, "cap", false, detail],
      [{ status: 403, code: "forbidden" }, "not_allowed", false, null],
      [{ status: 503, code: "templates_unavailable" }, "unavailable", true, null],
      [{ status: 422, code: "inputs_exceed_disk" }, "too_large", false, null],
      [{ status: 422, code: "invalid_params" }, "refused", false, null],
      [{ status: 500, code: "internal" }, "failed", true, null],
    ];
    for (const [refusal, problem, retry, said] of cases) {
      hub.refusals.set("launch", refusal);
      const { run } = start(new TestFile(someBytes(PIECE)));
      expect(await run.run(), refusal.code).toEqual({ kind: "failed", problem, retry, detail: said });
    }
    expect(hub.jobs).toHaveLength(0);
  });

  it("stops when it is cancelled during the upload: nothing is stored, nothing is launched, nothing more is said", async () => {
    const file = new TestFile(someBytes(4 * PIECE));
    const { run, states } = start(file);
    hub.duringUpload = async (received) => {
      if (received === 2 * PIECE) run.cancel();
    };
    expect(await run.run()).toEqual({ kind: "cancelled" });
    expect(states.at(-1)).toEqual({ kind: "cancelled" });
    expect(states.filter((state) => state.kind === "cancelled")).toHaveLength(1);
    expect(hub.blobs.size).toBe(0);
    expect(sent().filter((line) => line.startsWith("POST"))).toEqual([]);
    // A cancelled run stays cancelled.
    expect(await run.run()).toEqual({ kind: "cancelled" });
    expect(sent().filter((line) => line.startsWith("POST"))).toEqual([]);
  });

  it("stops when it is cancelled while the file is read", async () => {
    const file = new TestFile(someBytes(PIECE));
    const { run, states } = start(file);
    const running = run.run();
    run.cancel();
    expect(await running).toEqual({ kind: "cancelled" });
    expect(kinds(states)).toEqual(["reading", "cancelled"]);
    expect(sent()).toEqual([]);
  });

  it("runs once, however often it is started", async () => {
    const file = new TestFile(someBytes(2 * PIECE));
    const { run } = start(file);
    const [first, second] = await Promise.all([run.run(), run.run()]);
    expect(first).toMatchObject({ kind: "launched" });
    expect(second.kind === "launched" || second.kind === "reading").toBe(true);
    expect(sent().filter((line) => line === "POST /v1/blobs")).toHaveLength(1);
    expect(hub.jobs).toHaveLength(1);
    // And a run that launched does not launch again.
    expect(await run.run()).toBe(first);
    expect(hub.jobs).toHaveLength(1);
  });
});
