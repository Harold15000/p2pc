// SPDX-License-Identifier: Apache-2.0
//
// For the tests of the upload module and the transcribe page: a hub with blobs (H2 §7.5), the template list and the
// launch of `transcribe` (§7.6), the template view of its jobs (§5.5) and their outputs (H1). It checks what a hub
// checks (the digest of an upload, the limits before it reads a body, the parameters of a launch), and a test can
// make any route answer something else.

import { createHash } from "node:crypto";

import { IDBFactory } from "fake-indexeddb";

import { HubSession } from "../hub/session";
import { DeviceStore } from "../storage/keystore";
import { FakeHub } from "../testing/fake-hub";
import { DeviceError, type HttpRequest, type HttpResponse, type UploadRequest } from "../transport/types";

const MIB = 1024 * 1024;
const HEX32 = /^[0-9a-f]{64}$/;

/** The ID of the test hub's job number `serial`, in the shape of a real one: `job_` and a ULID. */
export function jobId(serial: number): string {
  return `job_01ARZ3NDEKTSV4RRFFQ69G${String(serial).padStart(4, "0")}`;
}

export function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

/** The session of a device that paired with `hub` on an earlier visit, and the device's name on that hub. */
export async function sessionWith(hub: FakeHub): Promise<{ session: HubSession; phone: string }> {
  const store = await DeviceStore.open({ indexedDB: new IDBFactory(), crypto: globalThis.crypto, now: () => 1000 });
  const key = Uint8Array.from({ length: 32 }, (_, i) => i + 1);
  await store.savePending(key, { nodeId: hub.nodeId, relays: [...hub.relays] }, { label: "Phone", platform: "Test" });
  await store.markPaired(await hub.pair({ deviceKey: key, ticket: hub.ticket(), label: "Phone", platform: "Test" }));
  const session = await HubSession.start({
    transport: hub,
    store,
    build: { webVersion: "0.2.0", minHubVersion: "0.2.0" },
    allowedRelays: ["https://relay.example.com"],
  });
  return { session, phone: Array.from(key, (byte) => byte.toString(16).padStart(2, "0")).join("") };
}

/** An answer with these bytes as its body, in pieces of `pieceBytes`. */
export function bytesResponse(
  status: number,
  bytes: Uint8Array,
  headers: Array<[string, string]> = [],
  pieceBytes = 64 * 1024,
): HttpResponse {
  let at = 0;
  return {
    status,
    headers,
    async chunk() {
      if (at >= bytes.length) return null;
      const piece = bytes.slice(at, at + pieceBytes);
      at += piece.length;
      return piece;
    },
    async bytes(limit: number) {
      const rest = bytes.slice(at);
      // As the transport does it.
      if (rest.length > limit) throw new DeviceError("too_large");
      at = bytes.length;
      return rest;
    },
  };
}

function json(status: number, body: unknown, contentType = "application/json"): HttpResponse {
  const bytes = body === undefined ? new Uint8Array() : new TextEncoder().encode(JSON.stringify(body));
  return bytesResponse(status, bytes, [["content-type", contentType]]);
}

function problem(status: number, code: string, detail?: string): HttpResponse {
  const body = { type: "about:blank", title: code, status, code, ...(detail === undefined ? {} : { detail }) };
  return json(status, body, "application/problem+json");
}

function bodyOf(request: HttpRequest): Record<string, unknown> | null {
  try {
    const value: unknown = JSON.parse(new TextDecoder().decode(request.body ?? new Uint8Array()));
    const isObject = typeof value === "object" && value !== null && !Array.isArray(value);
    return isObject ? (value as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

function header(request: { headers?: Array<[string, string]> }, name: string): string | undefined {
  return request.headers?.find(([key]) => key.toLowerCase() === name)?.[1];
}

/** The `transcribe` template as `GET /v1/templates` lists it (templates/transcribe.toml, without its spec). */
export function transcribeTemplate(): Record<string, unknown> {
  return {
    id: "transcribe",
    version: 1,
    title: "Transcribe audio",
    description: "Turn a recording into text with Whisper, on your own computers.",
    kind: "batch",
    ui: "transcribe",
    singleton: false,
    requirements: { gpu: "none", min_vram_mb: null },
    params: [
      { name: "audio", label: "Audio file", type: "blob", default: null, target: "input:/inputs/audio" },
      {
        name: "language",
        label: "Language",
        type: "enum",
        values: ["auto", "en", "es", "fr"],
        default: "auto",
        target: "env:LANGUAGE",
      },
      {
        name: "model",
        label: "Model",
        type: "enum",
        values: ["base", "small", "medium"],
        default: "small",
        target: "env:MODEL",
      },
    ],
    licenses: ["whisper.cpp: MIT", "Whisper models: MIT"],
    download_mb: 1600,
  };
}

export type JobStatus =
  | "queued"
  | "assigned"
  | "running"
  | "succeeded"
  | "failed"
  | "timed_out"
  | "cancelled"
  | "lost";

/** A job of the test hub. */
export interface FakeJob {
  id: string;
  /** The device that launched it. */
  device: string;
  template: string;
  status: JobStatus;
  reason: string | null;
  error: string | null;
  exitCode: number | null;
  /** On the hub's clock, in milliseconds. */
  createdAt: number;
  startedAt: number | null;
  finishedAt: number | null;
  /** What the launch asked for. */
  params: Record<string, unknown>;
  idempotencyKey: string | null;
  /** Its output files, by path. */
  outputs: Map<string, Uint8Array>;
  /** The paths whose file was deleted after the retention period. */
  expired: Set<string>;
}

/** The routes a test can make the hub refuse, whatever the request. */
export type BlobRoute = "server" | "head" | "upload" | "stored" | "templates" | "launch" | "jobs" | "job" | "output";

export class BlobHub extends FakeHub {
  /** The hub's clock, in milliseconds. */
  now: () => number;
  /** `max_blob_mb` of `GET /v1/server`; `null`: the hub does not say. */
  maxBlobMb: number | null = 2048;
  /** The account's blob quota, in bytes. */
  quotaBytes = 20_480 * MIB;
  /** The account's blobs, by digest. */
  readonly blobs = new Map<string, Uint8Array>();
  /** The uploads the device has in progress elsewhere (§7.5: at most 2 at once). */
  uploadsElsewhere = 0;
  /** False: the device was paired without `blobs:write` and `templates:launch`. */
  allowed = true;
  /** Set: the hub answers this on the route, whatever the request. `upload` is before the body, `stored` after. */
  readonly refusals = new Map<BlobRoute, { status: number; code: string; detail?: string }>();
  /** Set: the answer on the route, whatever the request, instead of the hub's own. */
  readonly instead = new Map<BlobRoute, () => HttpResponse>();
  /** Set: the answer to a stored upload, instead of the blob's JSON. */
  storedInstead: HttpResponse | null = null;
  /**
   * Runs once the hub has handled a request of these routes, before its answer leaves. A test that throws a
   * `DeviceError` here loses the answer on its way, as a connection that breaks does.
   */
  afterServe: ((request: HttpRequest, response: HttpResponse) => void) | null = null;
  /** The templates of the bundle the hub serves. */
  templates: Array<Record<string, unknown>> = [transcribeTemplate()];
  bundleError: string | null = null;
  readonly jobs: FakeJob[] = [];
  #serial = 0;
  readonly #waiters: Array<() => void> = [];

  constructor(now: () => number = () => 1_900_000_000_000) {
    super();
    this.now = now;
  }

  override serverInfoJson(): unknown {
    const info = super.serverInfoJson() as Record<string, unknown>;
    return this.maxBlobMb === null ? info : { ...info, max_blob_mb: this.maxBlobMb };
  }

  /** Stores `bytes` as a blob of the account, as an earlier upload would have, and gives its digest. */
  hold(bytes: Uint8Array): string {
    const digest = sha256Hex(bytes);
    this.blobs.set(digest, bytes.slice());
    return digest;
  }

  #refused(route: BlobRoute): HttpResponse | null {
    const instead = this.instead.get(route);
    if (instead !== undefined) return instead();
    const refusal = this.refusals.get(route);
    return refusal === undefined ? null : problem(refusal.status, refusal.code, refusal.detail);
  }

  #storedBytes(): number {
    let total = 0;
    for (const blob of this.blobs.values()) total += blob.length;
    return total;
  }

  /** §7.5 "Checks before reading the body". */
  override uploadRefusal(_device: string, request: UploadRequest): HttpResponse | null {
    if (request.path !== "/v1/blobs") return null;
    const refused = this.#refused("upload");
    if (refused !== null) return refused;
    if (!this.allowed) return problem(403, "forbidden");
    if (!HEX32.test(header(request, "x-p2pc-sha256") ?? "")) return problem(422, "validation_failed");
    if (this.maxBlobMb !== null && request.length > this.maxBlobMb * MIB) return problem(413, "too_large");
    if (this.#storedBytes() + request.length > this.quotaBytes) return problem(507, "quota_exceeded");
    if (this.uploadsElsewhere >= 2) return problem(429, "too_many_uploads");
    return null;
  }

  #store(request: HttpRequest): HttpResponse {
    const refused = this.#refused("stored");
    if (refused !== null) return refused;
    const body = request.body ?? new Uint8Array();
    const digest = header(request, "x-p2pc-sha256") ?? "";
    const length = header(request, "content-length");
    if (length === undefined) return problem(411, "length_required");
    if (!/^\d+$/.test(length)) return problem(400, "invalid_content_length");
    if (!HEX32.test(digest)) return problem(422, "validation_failed");
    if (Number(length) !== body.length) return problem(400, "body_length_mismatch");
    if (sha256Hex(body) !== digest) return problem(422, "digest_mismatch");
    const had = this.blobs.has(digest);
    if (!had) this.blobs.set(digest, body.slice());
    if (this.storedInstead !== null) return this.storedInstead;
    const now = this.now();
    return json(had ? 200 : 201, {
      sha256: digest,
      size: body.length,
      created_at: new Date(now).toISOString(),
      expires_at: new Date(now + 24 * 60 * 60 * 1000).toISOString(),
    });
  }

  #head(digest: string): HttpResponse {
    const blob = this.blobs.get(digest);
    if (blob === undefined) return bytesResponse(404, new Uint8Array());
    return bytesResponse(200, new Uint8Array(), [["content-length", String(blob.length)]]);
  }

  #changed(): void {
    for (const wake of this.#waiters.splice(0)) wake();
  }

  /** Resolves when a job changes or is asked about: a test's clock for the page's polling. */
  nextLook(): Promise<void> {
    return new Promise((resolve) => this.#waiters.push(resolve));
  }

  /** The job as the API returns it: `env` values are redacted, as H1 has it. */
  jobJson(job: FakeJob): unknown {
    const time = (ms: number | null): string | null => (ms === null ? null : new Date(ms).toISOString());
    return {
      id: job.id,
      project_id: "prj_1",
      name: "Transcribe audio",
      status: job.status,
      attempt: job.status === "queued" ? 0 : 1,
      spec: {
        kind: "batch",
        name: "Transcribe audio",
        env: { LANGUAGE: "<redacted>", MODEL: "<redacted>" },
        inputs: [{ path: "/inputs/audio", blob: String(job.params.audio) }],
        template: { id: job.template, version: 1, pull: null },
      },
      node_id: job.status === "queued" ? null : "node_1",
      reason: job.reason,
      cancel_requested_at: null,
      exit_code: job.exitCode,
      error: job.error,
      estimated_units: 4,
      created_at: time(job.createdAt),
      started_at: time(job.startedAt),
      finished_at: time(job.finishedAt),
    };
  }

  #launch(device: string, template: string, request: HttpRequest): HttpResponse {
    const known = this.templates.find((candidate) => candidate.id === template);
    if (this.templates.length === 0) return problem(503, "templates_unavailable");
    if (known === undefined) return problem(404, "unknown_template");
    const body = bodyOf(request);
    const params = body?.params;
    if (body === null || typeof params !== "object" || params === null || Array.isArray(params)) {
      return problem(422, "validation_failed");
    }
    const values = params as Record<string, unknown>;
    const declared = (known.params as Array<Record<string, unknown>>) ?? [];
    for (const name of Object.keys(values)) {
      if (!declared.some((param) => param.name === name)) return problem(422, "invalid_params");
    }
    for (const param of declared) {
      const value = values[String(param.name)] ?? param.default;
      if (param.type === "enum" && !(param.values as unknown[]).includes(value)) return problem(422, "invalid_params");
      if (param.type === "blob") {
        const digest = typeof value === "string" && value.startsWith("sha256:") ? value.slice(7) : "";
        if (!HEX32.test(digest)) return problem(422, "invalid_params");
        if (!this.blobs.has(digest)) return problem(422, "unknown_blob");
      }
    }
    const key = body.idempotency_key;
    if (key !== undefined && (typeof key !== "string" || !/^[\x21-\x7e]{1,255}$/.test(key))) {
      return problem(422, "validation_failed");
    }
    if (typeof key === "string") {
      const earlier = this.jobs.find((job) => job.device === device && job.idempotencyKey === key);
      if (earlier !== undefined) {
        const same = earlier.template === template && JSON.stringify(earlier.params) === JSON.stringify(values);
        return same ? json(200, this.jobJson(earlier)) : problem(409, "idempotency_conflict");
      }
    }
    this.#serial += 1;
    const job: FakeJob = {
      id: jobId(this.#serial),
      device,
      template,
      status: "queued",
      reason: null,
      error: null,
      exitCode: null,
      createdAt: this.now(),
      startedAt: null,
      finishedAt: null,
      params: values,
      idempotencyKey: typeof key === "string" ? key : null,
      outputs: new Map(),
      expired: new Set(),
    };
    this.jobs.push(job);
    this.#changed();
    return json(201, this.jobJson(job));
  }

  /** A job that another visit launched, or another device. */
  addJob(device: string, change: Partial<FakeJob> = {}): FakeJob {
    this.#serial += 1;
    const job: FakeJob = {
      id: jobId(this.#serial),
      device,
      template: "transcribe",
      status: "queued",
      reason: null,
      error: null,
      exitCode: null,
      createdAt: this.now(),
      startedAt: null,
      finishedAt: null,
      params: { audio: `sha256:${"0".repeat(64)}` },
      idempotencyKey: null,
      outputs: new Map(),
      expired: new Set(),
      ...change,
    };
    this.jobs.push(job);
    return job;
  }

  /** The job that was created last. */
  get lastJob(): FakeJob | undefined {
    return this.jobs.at(-1);
  }

  /** Moves a job on, as the scheduler and its node do. */
  move(job: FakeJob, status: JobStatus, change: Partial<FakeJob> = {}): void {
    const now = this.now();
    Object.assign(job, { status, ...change });
    if (status === "running") job.startedAt ??= now;
    if (["succeeded", "failed", "timed_out", "cancelled", "lost"].includes(status)) job.finishedAt ??= now;
    this.#changed();
  }

  /** Ends a job well, with the three files the transcribe script writes. */
  succeed(job: FakeJob, text: string): void {
    const encoder = new TextEncoder();
    job.outputs.set("transcript.txt", encoder.encode(text));
    job.outputs.set("transcript.srt", encoder.encode(`1\n00:00:00,000 --> 00:00:02,000\n${text}\n`));
    job.outputs.set("transcript.vtt", encoder.encode(`WEBVTT\n\n00:00:00.000 --> 00:00:02.000\n${text}\n`));
    this.move(job, "succeeded", { exitCode: 0 });
  }

  /** The jobs `device` sees: the template jobs it launched (§5.5 "Template view"), newest first. */
  #visible(device: string): FakeJob[] {
    return this.jobs.filter((job) => job.device === device).reverse();
  }

  #jobs(device: string, query: URLSearchParams): HttpResponse {
    for (const name of query.keys()) {
      if (!["limit", "cursor", "status", "node_id", "kind"].includes(name)) return problem(422, "validation_failed");
    }
    const limit = query.has("limit") ? Number(query.get("limit")) : 50;
    if (!Number.isInteger(limit) || limit < 1 || limit > 100) return problem(422, "validation_failed");
    const kind = query.get("kind");
    if (kind !== null && kind !== "batch" && kind !== "service") return problem(422, "validation_failed");
    const jobs = kind === "service" ? [] : this.#visible(device);
    return json(200, {
      items: jobs.slice(0, limit).map((job) => this.jobJson(job)),
      next_cursor: jobs.length > limit ? "next" : null,
    });
  }

  #output(job: FakeJob, path: string): HttpResponse {
    if (job.expired.has(path)) return problem(410, "expired");
    const bytes = job.outputs.get(path);
    if (bytes === undefined) return problem(404, "not_found");
    return bytesResponse(200, bytes, [
      ["content-type", "application/octet-stream"],
      ["content-length", String(bytes.length)],
      ["x-p2pc-sha256", sha256Hex(bytes)],
    ]);
  }

  #route(device: string, request: HttpRequest): HttpResponse | null {
    const [path = "", search = ""] = request.path.split("?");
    const { method } = request;
    if (method === "GET" && path === "/v1/server") return this.#refused("server");
    const blob = /^\/v1\/blobs\/([0-9a-f]{64})$/.exec(path);
    if (method === "HEAD" && blob !== null) {
      if (!this.allowed) return bytesResponse(403, new Uint8Array());
      const refusal = this.refusals.get("head");
      return refusal === undefined ? this.#head(blob[1] ?? "") : bytesResponse(refusal.status, new Uint8Array());
    }
    if (method === "POST" && path === "/v1/blobs") return this.#store(request);
    if (method === "GET" && path === "/v1/templates") {
      if (!this.allowed) return problem(403, "forbidden");
      return (
        this.#refused("templates") ??
        json(200, { bundle_version: 3, templates: this.templates, bundle_error: this.bundleError })
      );
    }
    const launch = /^\/v1\/templates\/([a-z][a-z0-9-]{0,62})\/launch$/.exec(path);
    if (method === "POST" && launch !== null) {
      if (!this.allowed) return problem(403, "forbidden");
      return this.#refused("launch") ?? this.#launch(device, launch[1] ?? "", request);
    }
    if (method === "GET" && path === "/v1/jobs") {
      return this.#refused("jobs") ?? this.#jobs(device, new URLSearchParams(search));
    }
    const one = /^\/v1\/jobs\/(job_[0-9A-Z]{26})(?:\/outputs\/(.+))?$/.exec(path);
    if (method === "GET" && one !== null) {
      const job = this.#visible(device).find((candidate) => candidate.id === one[1]);
      const file = one[2];
      if (file === undefined) {
        const refused = this.#refused("job");
        this.#changed();
        if (refused !== null) return refused;
        return job === undefined ? problem(404, "not_found") : json(200, this.jobJson(job));
      }
      const refused = this.#refused("output");
      if (refused !== null) return refused;
      return job === undefined ? problem(404, "not_found") : this.#output(job, decodeURIComponent(file));
    }
    return null;
  }

  override serve(device: string, request: HttpRequest): HttpResponse {
    const response = this.#route(device, request);
    if (response === null) return super.serve(device, request);
    this.requests.push({ ...request, device });
    this.afterServe?.(request, response);
    return response;
  }
}

/** A file as the upload module reads it, for tests: it counts its reads and can fail them. */
export class TestFile {
  readonly name: string;
  readonly type = "audio/mpeg";
  /** How often the file was read whole (for its digest). */
  wholeReads = 0;
  /** The ranges read for the upload, in order. */
  readonly sliceReads: Array<[number, number]> = [];
  /** Set: reading the whole file fails, as a file that is gone or too large for the browser's memory does. */
  failWhole = false;
  /** Set: reading a range from this offset on fails. */
  failSliceFrom: number | null = null;
  /** Set: the ranges come from these bytes instead: the file changed after it was hashed. */
  bytesLater: Uint8Array | null = null;
  /** Runs before a range is read: to act while an upload runs. */
  beforeSlice: ((start: number) => void | Promise<void>) | null = null;

  constructor(
    readonly bytes: Uint8Array,
    name = "recording.mp3",
  ) {
    this.name = name;
  }

  get size(): number {
    return this.bytes.length;
  }

  async arrayBuffer(): Promise<ArrayBuffer> {
    this.wholeReads += 1;
    if (this.failWhole) throw new DOMException("the file could not be read", "NotReadableError");
    return this.bytes.slice().buffer;
  }

  slice(start: number, end: number): { arrayBuffer(): Promise<ArrayBuffer> } {
    return {
      arrayBuffer: async () => {
        await this.beforeSlice?.(start);
        this.sliceReads.push([start, end]);
        if (this.failSliceFrom !== null && start >= this.failSliceFrom) {
          throw new DOMException("the file could not be read", "NotReadableError");
        }
        return (this.bytesLater ?? this.bytes).slice(start, end).buffer;
      },
    };
  }
}

/** `length` bytes that differ from one position to the next, so that a piece out of place changes the digest. */
export function someBytes(length: number, seed = 1): Uint8Array {
  const bytes = new Uint8Array(length);
  let value = seed;
  for (let i = 0; i < length; i++) {
    value = (value * 31 + 7) % 251;
    bytes[i] = value;
  }
  return bytes;
}

/** Yields to the event loop until `check` holds; fails after a bounded number of turns, never on a clock. */
export async function turnsUntil(check: () => boolean, what: string): Promise<void> {
  for (let turn = 0; turn < 500; turn++) {
    if (check()) return;
    await new Promise((resolve) => setTimeout(resolve, 0));
  }
  throw new Error(`never happened: ${what}`);
}

/** The waits of a job watch, in a test's hands: a wait ends when the test says so, or when its signal aborts. */
export class Ticks {
  readonly #waits: Array<() => void> = [];
  /** The length of the wait that was asked for last, in milliseconds. */
  lastMs: number | null = null;

  readonly wait = (ms: number, signal: AbortSignal): Promise<void> =>
    new Promise((resolve) => {
      this.lastMs = ms;
      const done = (): void => {
        const at = this.#waits.indexOf(done);
        if (at >= 0) this.#waits.splice(at, 1);
        resolve();
      };
      this.#waits.push(done);
      signal.addEventListener("abort", done, { once: true });
    });

  /** How many waits are pending. */
  get waiting(): number {
    return this.#waits.length;
  }

  /** Resolves when a wait is pending. */
  next(): Promise<void> {
    return turnsUntil(() => this.#waits.length > 0, "a wait");
  }

  /** Ends the pending wait. */
  tick(): void {
    this.#waits[0]?.();
  }

  /** Lets what is under way come to rest: a fixed number of turns of the event loop, for "nothing more happens". */
  async settled(): Promise<void> {
    for (let turn = 0; turn < 20; turn++) await new Promise((resolve) => setTimeout(resolve, 0));
  }
}
