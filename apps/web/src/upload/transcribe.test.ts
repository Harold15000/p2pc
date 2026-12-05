// SPDX-License-Identifier: Apache-2.0

import { beforeEach, describe, expect, it } from "vitest";

import type { HubSession } from "../hub/session";
import { BlobHub, bytesResponse, jobId, sessionWith, someBytes, transcribeTemplate } from "./testing";
import {
  type TranscribeTemplate,
  isOver,
  launchTranscription,
  listTranscriptions,
  loadTemplate,
  readOutput,
  readTranscription,
} from "./transcribe";

let hub: BlobHub;
let session: HubSession;
let phone: string;

beforeEach(async () => {
  hub = new BlobHub();
  ({ session, phone } = await sessionWith(hub));
});

function json(status: number, body: unknown): ReturnType<typeof bytesResponse> {
  return bytesResponse(status, new TextEncoder().encode(JSON.stringify(body)));
}

async function template(): Promise<TranscribeTemplate> {
  const loaded = await loadTemplate(session);
  if (!loaded.ok) throw new Error(loaded.problem);
  return loaded.template;
}

/** What reached the hub, without the `GET /v1/server` of the connection. */
function sent(): string[] {
  return hub.requests.filter((r) => r.path !== "/v1/server").map((r) => `${r.method} ${r.path}`);
}

describe("loadTemplate (H2 §7.6)", () => {
  it("reads from the hub's list what the page shows before a launch and what it lets the user choose", async () => {
    expect(await loadTemplate(session)).toEqual({
      ok: true,
      template: {
        description: "Turn a recording into text with Whisper, on your own computers.",
        licenses: ["whisper.cpp: MIT", "Whisper models: MIT"],
        downloadMb: 1600,
        audio: "audio",
        choices: [
          { name: "language", label: "Language", values: ["auto", "en", "es", "fr"], initial: "auto" },
          { name: "model", label: "Model", values: ["base", "small", "medium"], initial: "small" },
        ],
      },
    });
    expect(sent()).toEqual(["GET /v1/templates"]);
  });

  it("says why there is no transcription to offer", async () => {
    hub.templates = [];
    hub.bundleError = "the bundle on disk is damaged";
    expect(await loadTemplate(session)).toEqual({ ok: false, problem: "no_bundle" });

    hub.bundleError = null;
    hub.templates = [{ ...transcribeTemplate(), id: "private-chat", ui: "chat" }];
    expect(await loadTemplate(session)).toEqual({ ok: false, problem: "no_template" });

    hub.templates = [transcribeTemplate()];
    hub.allowed = false;
    expect(await loadTemplate(session)).toEqual({ ok: false, problem: "not_allowed" });

    hub.allowed = true;
    hub.refusals.set("templates", { status: 500, code: "internal" });
    expect(await loadTemplate(session)).toEqual({ ok: false, problem: "failed" });

    hub.refusals.clear();
    hub.reachable = false;
    expect(await loadTemplate(session)).toEqual({ ok: false, problem: "hub_unreachable" });
  });

  it("does not offer a template that it could not launch", async () => {
    const base = transcribeTemplate();
    const params = base.params as Array<Record<string, unknown>>;
    const blob = params[0];
    const shapes: Array<[string, Record<string, unknown>]> = [
      ["another UI", { ...base, ui: "chat" }],
      ["no file parameter", { ...base, params: params.slice(1) }],
      ["two file parameters", { ...base, params: [...params, { ...blob, name: "second" }] }],
      [
        "a parameter it has no value for",
        { ...base, params: [...params, { name: "beam", type: "int", min: 1, max: 8, default: null, target: "env:BEAM" }] },
      ],
      ["a choice without values", { ...base, params: [blob, { name: "language", type: "enum", values: [] }] }],
      ["a choice whose values are not words", { ...base, params: [blob, { name: "model", type: "enum", values: [1] }] }],
      ["a parameter without a name", { ...base, params: [blob, { type: "enum", values: ["a"] }] }],
      ["parameters that are not a list", { ...base, params: "audio" }],
    ];
    for (const [what, shape] of shapes) {
      hub.templates = [shape];
      expect(await loadTemplate(session), what).toEqual({ ok: false, problem: "unsupported" });
    }
  });

  it("does not offer a template that is larger than a form holds", async () => {
    const base = transcribeTemplate();
    const params = base.params as Array<Record<string, unknown>>;
    const blob = params[0];
    const flags = (count: number): unknown[] =>
      Array.from({ length: count }, (_, index) => ({ name: `flag_${index}`, type: "bool", default: false }));
    const values = (count: number): string[] => Array.from({ length: count }, (_, index) => `v${index}`);
    const choice = (change: Record<string, unknown>): Record<string, unknown> => ({
      name: "model",
      type: "enum",
      values: ["base"],
      ...change,
    });
    const shapes: Array<[string, Record<string, unknown>]> = [
      ["more parameters than a form holds", { ...base, params: [blob, ...flags(64)] }],
      ["a choice with more values than a list holds", { ...base, params: [blob, choice({ values: values(257) })] }],
      ["a value that is longer than a word", { ...base, params: [blob, choice({ values: ["a".repeat(129)] })] }],
      ["a name that is longer than a word", { ...base, params: [blob, choice({ name: "m".repeat(129) })] }],
    ];
    for (const [what, shape] of shapes) {
      hub.templates = [shape];
      expect(await loadTemplate(session), what).toEqual({ ok: false, problem: "unsupported" });
    }

    // At the bounds, it is offered.
    const widest = choice({ name: "m".repeat(128), values: [...values(255), "a".repeat(128)] });
    hub.templates = [{ ...base, params: [blob, widest, ...flags(62)] }];
    const loaded = await template();
    expect(loaded.choices).toHaveLength(1);
    expect(loaded.choices[0]?.values).toHaveLength(256);
  });

  it("shows no more of the template's own words than a page holds", async () => {
    const base = transcribeTemplate();
    const params = base.params as Array<Record<string, unknown>>;
    hub.templates = [
      {
        ...base,
        description: "d".repeat(5000),
        licenses: Array.from({ length: 40 }, (_, index) => `${index} `.padEnd(600, "x")),
        params: [params[0], { ...params[1], label: "l".repeat(600) }],
      },
    ];
    const loaded = await template();
    expect(loaded.description).toHaveLength(2000);
    expect(loaded.licenses.map((license) => license.length)).toEqual(new Array(32).fill(500));
    expect(loaded.licenses[31]?.startsWith("31 x")).toBe(true);
    expect(loaded.choices[0]?.label).toHaveLength(500);
  });

  it("leaves to the hub what it need not choose, and fills in what the template leaves out", async () => {
    const base = transcribeTemplate();
    const params = base.params as Array<Record<string, unknown>>;
    hub.templates = [
      {
        id: "transcribe",
        ui: "transcribe",
        title: "Transcribe",
        params: [
          params[0],
          // A default that is not one of the values, and no label.
          { name: "model", type: "enum", values: ["tiny", "base"], default: "huge", target: "env:MODEL" },
          // The hub uses its default.
          { name: "threads", type: "int", min: 1, max: 8, default: 4, target: "env:THREADS" },
          { name: "timestamps", type: "bool", default: false, target: "env:TIMESTAMPS" },
        ],
      },
    ];
    expect(await loadTemplate(session)).toEqual({
      ok: true,
      template: {
        description: "",
        licenses: [],
        downloadMb: 0,
        audio: "audio",
        choices: [{ name: "model", label: "model", values: ["tiny", "base"], initial: "tiny" }],
      },
    });
  });

  it("does not trust the shape of the hub's answer", async () => {
    const answers: unknown[] = [
      "templates",
      [],
      { templates: "transcribe" },
      { templates: [null, 7, "transcribe"], bundle_error: null },
      { templates: [{ id: "transcribe" }] },
    ];
    for (const answer of answers) {
      hub.instead.set("templates", () => json(200, answer));
      const loaded = await loadTemplate(session);
      expect(loaded.ok, JSON.stringify(answer)).toBe(false);
    }
    hub.instead.set("templates", () => bytesResponse(200, new TextEncoder().encode("<html>")));
    expect(await loadTemplate(session)).toEqual({ ok: false, problem: "failed" });
    // Far more than a list of templates holds.
    hub.instead.set("templates", () => bytesResponse(200, new Uint8Array(3 * 1024 * 1024).fill(0x20)));
    expect(await loadTemplate(session)).toEqual({ ok: false, problem: "failed" });
  });
});

describe("launchTranscription (H2 §7.6)", () => {
  const KEY = "k-0123456789abcdef"; // gitleaks:allow

  it("launches the template with the blob and the choices, under an idempotency key", async () => {
    const digest = hub.hold(someBytes(100));
    const launched = await launchTranscription(session, await template(), {
      sha256: digest,
      choices: { language: "es", model: "base" },
      key: KEY,
    });
    expect(launched).toMatchObject({ ok: true, job: { id: jobId(1), status: "queued" } });
    expect(sent().at(-1)).toBe("POST /v1/templates/transcribe/launch");
    const request = hub.requests.at(-1);
    expect(request?.headers).toEqual([["content-type", "application/json"]]);
    expect(JSON.parse(new TextDecoder().decode(request?.body))).toEqual({
      params: { audio: `sha256:${digest}`, language: "es", model: "base" },
      idempotency_key: KEY,
    });
    expect(hub.lastJob?.params).toEqual({ audio: `sha256:${digest}`, language: "es", model: "base" });
  });

  it("launches once however often the same launch is sent", async () => {
    const digest = hub.hold(someBytes(100));
    const launch = { sha256: digest, choices: { language: "auto", model: "small" }, key: KEY };
    const first = await launchTranscription(session, await template(), launch);
    const again = await launchTranscription(session, await template(), launch);
    expect(first).toEqual(again);
    expect(hub.jobs).toHaveLength(1);
  });

  it("sends only choices of the template, and nothing else", async () => {
    const digest = hub.hold(someBytes(100));
    const launched = await launchTranscription(session, await template(), {
      sha256: digest,
      choices: { model: "medium", command: "rm" },
      key: KEY,
    });
    expect(launched.ok).toBe(true);
    // The choice it was not given is the template's own; the one the template does not have is not sent.
    expect(hub.lastJob?.params).toEqual({ audio: `sha256:${digest}`, language: "auto", model: "medium" });
  });

  it("refuses a digest or a key that is not one, before it asks the hub", async () => {
    const digest = hub.hold(someBytes(100));
    const choices = { language: "auto", model: "small" };
    const loaded = await template();
    hub.requests.length = 0;
    for (const sha256 of ["", "abc", digest.toUpperCase(), `${digest}"`]) {
      const launched = await launchTranscription(session, loaded, { sha256, choices, key: KEY });
      expect(launched, sha256).toEqual({ ok: false, problem: "failed", detail: null });
    }
    for (const key of ["", "a b", "k\n", "é", "k".repeat(256)]) {
      const launched = await launchTranscription(session, loaded, { sha256: digest, choices, key });
      expect(launched, key).toEqual({ ok: false, problem: "failed", detail: null });
    }
    expect(sent()).toEqual([]);
  });

  it("says what the hub refused", async () => {
    const loaded = await template();
    const digest = hub.hold(someBytes(100));
    const launch = { sha256: digest, choices: { language: "auto", model: "small" }, key: KEY };

    // A blob the hub does not hold (or holds no more: unreferenced blobs go after 24 hours).
    const missing = await launchTranscription(session, loaded, { ...launch, sha256: "ab".repeat(32) });
    expect(missing).toMatchObject({ ok: false, problem: "unknown_blob" });

    // A value the template does not list.
    const invalid = await launchTranscription(session, loaded, { ...launch, choices: { model: "huge" } });
    expect(invalid).toMatchObject({ ok: false, problem: "refused" });

    const detail = "Your daily limit does not allow the template `transcribe`: it needs 4 units, and 1 units are left.";
    const cases: Array<[{ status: number; code: string; detail?: string }, string, string | null]> = [
      [{ status: 402, code: "cap_exceeded", detail }, "cap", detail],
      [{ status: 403, code: "forbidden" }, "not_allowed", null],
      [{ status: 403, code: "image_not_allowed" }, "not_allowed", null],
      [{ status: 404, code: "unknown_template" }, "unavailable", null],
      [{ status: 503, code: "templates_unavailable" }, "unavailable", null],
      [{ status: 422, code: "inputs_exceed_disk" }, "too_large", null],
      [{ status: 422, code: "validation_failed" }, "refused", null],
      [{ status: 409, code: "idempotency_conflict" }, "refused", null],
      [{ status: 500, code: "internal" }, "failed", null],
    ];
    for (const [refusal, problem, said] of cases) {
      hub.refusals.set("launch", refusal);
      const launched = await launchTranscription(session, loaded, launch);
      expect(launched, refusal.code).toEqual({ ok: false, problem, detail: said });
    }
    expect(hub.jobs).toHaveLength(0);

    hub.refusals.clear();
    hub.reachable = false;
    expect(await launchTranscription(session, loaded, launch)).toEqual({
      ok: false,
      problem: "hub_unreachable",
      detail: null,
    });
  });

  it("does not take an answer that is not a job for a launch", async () => {
    const loaded = await template();
    const digest = hub.hold(someBytes(100));
    const launch = { sha256: digest, choices: {}, key: KEY };
    const job = hub.jobJson(hub.addJob(phone)) as Record<string, unknown>;
    const answers: unknown[] = [
      "launched",
      {},
      { ...job, id: "job_1" },
      { ...job, id: `${jobId(1)}/../../devices` },
      { ...job, status: "exploded" },
      { ...job, created_at: "yesterday" },
    ];
    for (const answer of answers) {
      hub.instead.set("launch", () => json(201, answer));
      const launched = await launchTranscription(session, loaded, launch);
      expect(launched, JSON.stringify(answer)).toEqual({ ok: false, problem: "failed", detail: null });
    }
  });
});

describe("the transcribe jobs of the device (H2 §5.5, §9.4)", () => {
  it("lists them from GET /v1/jobs, newest first, and nothing else", async () => {
    let now = 1_900_000_000_000;
    hub.now = () => now;
    const first = hub.addJob(phone);
    now += 60_000;
    hub.addJob(phone, { template: "resize-images" });
    hub.addJob("another device");
    now += 60_000;
    const second = hub.addJob(phone);
    hub.move(second, "running");
    hub.move(first, "failed", { exitCode: 1 });

    const listed = await listTranscriptions(session);
    expect(listed).toEqual({
      ok: true,
      jobs: [
        {
          id: second.id,
          status: "running",
          reason: null,
          error: null,
          exitCode: null,
          createdAt: 1_900_000_120_000,
          finishedAt: null,
        },
        {
          id: first.id,
          status: "failed",
          reason: null,
          error: null,
          exitCode: 1,
          createdAt: 1_900_000_000_000,
          finishedAt: 1_900_000_120_000,
        },
      ],
    });
    expect(sent()).toEqual(["GET /v1/jobs?kind=batch&limit=100"]);
  });

  it("carries the hub's words about a job as text", async () => {
    const job = hub.addJob(phone, { reason: "waiting for approval on the hub PC", error: "disk_limit" });
    const listed = await listTranscriptions(session);
    expect(listed).toMatchObject({
      ok: true,
      jobs: [{ id: job.id, reason: "waiting for approval on the hub PC", error: "disk_limit" }],
    });
  });

  it("skips what it cannot read as a job, and puts the newest first itself", async () => {
    const good = hub.jobJson(hub.addJob(phone)) as Record<string, unknown>;
    const newer = { ...good, id: jobId(7), created_at: "2031-01-01T00:00:00Z" };
    const items: unknown[] = [
      null,
      "job",
      good,
      { ...good, id: "job_../../devices" },
      { ...good, id: jobId(2), status: "exploded" },
      { ...good, id: jobId(3), created_at: 5 },
      { ...good, id: jobId(4), spec: null },
      { ...good, id: jobId(5), spec: { template: null } },
      { ...good, id: jobId(6), spec: { template: { id: "private-chat" } } },
      newer,
    ];
    hub.instead.set("jobs", () => json(200, { items, next_cursor: null }));
    const listed = await listTranscriptions(session);
    expect(listed.ok && listed.jobs.map((job) => job.id)).toEqual([jobId(7), good.id]);
  });

  it("takes no more of the list than it asked for, whatever the hub sends", async () => {
    const good = hub.jobJson(hub.addJob(phone)) as Record<string, unknown>;
    // Each a minute after the one before: a reader that took them all would put the last first.
    const items = Array.from({ length: 250 }, (_, index) => ({
      ...good,
      id: jobId(index + 1),
      created_at: new Date(1_900_000_000_000 + index * 60_000).toISOString(),
    }));
    hub.instead.set("jobs", () => json(200, { items, next_cursor: null }));
    const listed = await listTranscriptions(session);
    expect(listed.ok && listed.jobs.length).toBe(100);
    expect(listed.ok && listed.jobs[0]?.id).toBe(jobId(100));
    expect(listed.ok && listed.jobs.at(-1)?.id).toBe(jobId(1));
  });

  it("says why there is no list", async () => {
    hub.instead.set("jobs", () => json(200, { items: "none" }));
    expect(await listTranscriptions(session)).toEqual({ ok: false, problem: "failed" });
    hub.instead.clear();
    hub.refusals.set("jobs", { status: 403, code: "forbidden" });
    expect(await listTranscriptions(session)).toEqual({ ok: false, problem: "not_allowed" });
    hub.refusals.set("jobs", { status: 500, code: "internal" });
    expect(await listTranscriptions(session)).toEqual({ ok: false, problem: "failed" });
    hub.refusals.clear();
    hub.reachable = false;
    expect(await listTranscriptions(session)).toEqual({ ok: false, problem: "hub_unreachable" });
  });

  it("reads one job, and says when the hub does not show it to this device", async () => {
    const mine = hub.addJob(phone);
    const theirs = hub.addJob("another device");
    hub.move(mine, "succeeded", { exitCode: 0 });
    expect(await readTranscription(session, mine.id)).toMatchObject({
      ok: true,
      job: { id: mine.id, status: "succeeded", exitCode: 0 },
    });
    expect(await readTranscription(session, theirs.id)).toEqual({ ok: false, problem: "gone" });
    hub.reachable = false;
    expect(await readTranscription(session, mine.id)).toEqual({ ok: false, problem: "hub_unreachable" });
  });

  it("does not take the hub's answer about one job for another", async () => {
    const asked = hub.addJob(phone);
    const other = hub.addJob(phone);
    hub.instead.set("job", () => json(200, hub.jobJson(other)));
    expect(await readTranscription(session, asked.id)).toEqual({ ok: false, problem: "failed" });
  });

  it("asks for no job whose ID is not one: the ID goes into a path", async () => {
    for (const id of ["", "job_1", `${jobId(1)}/outputs/x`, `${jobId(1)}?x=1`, "../devices", jobId(1).toLowerCase()]) {
      expect(await readTranscription(session, id), id).toEqual({ ok: false, problem: "failed" });
      expect(await readOutput(session, id, "transcript.txt", 100), id).toEqual({ ok: false, problem: "failed" });
    }
    expect(sent()).toEqual([]);
  });

  it("knows which states are final", () => {
    expect(["queued", "assigned", "running"].map((status) => isOver(status as "queued"))).toEqual([false, false, false]);
    for (const status of ["succeeded", "failed", "timed_out", "cancelled", "lost"] as const) {
      expect(isOver(status), status).toBe(true);
    }
  });
});

describe("the transcript (H1 outputs, H2 §9.4)", () => {
  it("reads the files the template writes from the outputs endpoint", async () => {
    const job = hub.addJob(phone);
    hub.succeed(job, "Hello, world.");
    const text = await readOutput(session, job.id, "transcript.txt", 1000);
    expect(text.ok && new TextDecoder().decode(text.bytes)).toBe("Hello, world.");
    const subtitles = await readOutput(session, job.id, "transcript.vtt", 1000);
    expect(subtitles.ok && new TextDecoder().decode(subtitles.bytes)).toContain("WEBVTT");
    expect(sent()).toEqual([
      `GET /v1/jobs/${job.id}/outputs/transcript.txt`,
      `GET /v1/jobs/${job.id}/outputs/transcript.vtt`,
    ]);
  });

  it("says when a file was deleted after its retention, is not there, or is longer than the reader takes", async () => {
    const job = hub.addJob(phone);
    hub.succeed(job, "Hello, world.");
    expect(await readOutput(session, job.id, "transcript.txt", 5)).toEqual({ ok: false, problem: "too_long" });
    job.expired.add("transcript.txt");
    expect(await readOutput(session, job.id, "transcript.txt", 1000)).toEqual({ ok: false, problem: "expired" });
    job.outputs.delete("transcript.srt");
    expect(await readOutput(session, job.id, "transcript.srt", 1000)).toEqual({ ok: false, problem: "missing" });
    hub.refusals.set("output", { status: 500, code: "internal" });
    expect(await readOutput(session, job.id, "transcript.vtt", 1000)).toEqual({ ok: false, problem: "failed" });
    hub.refusals.clear();
    hub.reachable = false;
    expect(await readOutput(session, job.id, "transcript.vtt", 1000)).toEqual({
      ok: false,
      problem: "hub_unreachable",
    });
  });

  it("asks only for the template's own files", async () => {
    const job = hub.addJob(phone);
    hub.succeed(job, "Hello, world.");
    for (const path of ["../../../devices", "transcript.txt/../x", "model.bin", ""]) {
      const read = await readOutput(session, job.id, path as "transcript.txt", 1000);
      expect(read, path).toEqual({ ok: false, problem: "failed" });
    }
    expect(sent()).toEqual([]);
  });
});
