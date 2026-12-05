// SPDX-License-Identifier: Apache-2.0
//
// The hub's jobs, PCs and templates as the pages read them (H2 §7, §7.3, §7.6), over the session. The hub is the
// owner's own, but its answers carry text that others set (the hostname a PC reported, a job's name): it is data, and
// the pages show it as text. Every body is read up to a limit and checked field by field. An answer with a field of the
// wrong type is refused whole with a HubAnswerError, which names the field and never its value, so no page works on a
// value of a type it does not expect. An id goes into a path only if it has the hub's form.

import { DeviceError, type HttpRequest, type HttpResponse } from "../transport/types";

/** At most this much of a list is read. */
export const MAX_LIST_BYTES = 4 * 1024 * 1024;
/** At most this much of one job or one launch's answer. */
const MAX_ONE_BYTES = 1024 * 1024;
/** At most this much of an error body is read for its code and detail. */
const MAX_PROBLEM_BYTES = 64 * 1024;
/** At most this many pages of PCs are read (100 each). */
const MAX_NODE_PAGES = 10;
/** The largest page of jobs the hub serves (`limit`). */
export const MAX_PAGE = 100;
/** At most this many pages of each live state are read (MAX_PAGE each). */
const MAX_LIVE_PAGES = 10;
/** The states of a job that has not ended, in the order a job moves through them. */
const LIVE_STATUSES = ["queued", "assigned", "running"] as const;

export const JOB_STATUSES = [
  "queued",
  "assigned",
  "running",
  "succeeded",
  "failed",
  "timed_out",
  "cancelled",
  "lost",
] as const;
export type JobStatus = (typeof JOB_STATUSES)[number];

/** Whether a job in `status` has ended: terminal states never change. */
export function isTerminal(status: JobStatus): boolean {
  return status !== "queued" && status !== "assigned" && status !== "running";
}

const KINDS = ["batch", "service"] as const;
export type JobKind = (typeof KINDS)[number];

const HEALTHS = ["starting", "healthy", "unhealthy"] as const;
export type Health = (typeof HEALTHS)[number];

const SETUP_STATES = ["pulling", "done", "failed"] as const;
/** Why a model download failed (§7.6 "Reading"); `unknown` for a reason this web app does not know. */
const SETUP_FAILURES = ["error_line", "bad_line", "eof", "stream_broken", "deadline", "unknown"] as const;
export type SetupFailure = (typeof SETUP_FAILURES)[number];

const UIS = ["chat", "transcribe", "none"] as const;
const GPU_NEEDS = ["required", "preferred", "none"] as const;

/** The template a job was launched from. */
export interface TemplateRef {
  id: string;
  version: number;
  /** The model the hub downloads for it, if any. */
  pull: string | null;
}

/** The hub's model download of a template service, `service.setup` (§7.2). */
export interface Setup {
  state: (typeof SETUP_STATES)[number];
  completedMb: number;
  /** `null` until the service reported it. */
  totalMb: number | null;
  tries: number;
  reason: SetupFailure | null;
}

/** The `service` view of `GET /v1/jobs/{id}` (§7.2). */
export interface ServiceView {
  /** `null` while the service is not running. */
  health: Health | null;
  restarts24h: number;
  idleDeadline: string | null;
  deadline: string | null;
  capDeadline: string | null;
  setup: Setup | null;
}

export interface Job {
  id: string;
  name: string | null;
  status: JobStatus;
  kind: JobKind;
  /** GPUs the job asked for: a template that prefers a GPU gets 0 when the cloud has none (§7.6). */
  gpu: number;
  template: TemplateRef | null;
  nodeId: string | null;
  /** The hub's words for why the job is where it is, if it has any; for a service that ended, a code (§7.2). */
  reason: string | null;
  /** A short error code, such as `health_check_failed` or `restart_limit`. */
  error: string | null;
  exitCode: number | null;
  cancelRequested: boolean;
  createdAt: string;
  startedAt: string | null;
  finishedAt: string | null;
  /** Only from `GET /v1/jobs/{id}`, for a service. */
  service: ServiceView | null;
}

export interface JobPage {
  items: Job[];
  /** The cursor of the next page; `null` on the last one. */
  next: string | null;
}

export interface Gpu {
  name: string;
  vramMb: number | null;
  /** MIG off and memory known: a GPU the PC can offer (H1 §6). */
  usable: boolean;
}

/** A PC of the cloud (`GET /v1/nodes`). */
export interface Node {
  id: string;
  name: string;
  online: boolean;
  /** Takes no new jobs. */
  draining: boolean;
  /** Its owner paused sharing (§8.4). */
  paused: boolean;
  /** Waits for approval on the hub PC (§5.5). */
  pendingApproval: boolean;
  gpus: Gpu[];
  offeredGpu: number;
  /** GPUs not taken by a running job. */
  freeGpu: number;
}

export type TemplateParam = { name: string; label: string | null; target: string } & (
  | { type: "enum"; values: string[]; default: string | null }
  | { type: "int"; min: number; max: number; default: number | null }
  | { type: "bool"; default: boolean | null }
  | { type: "blob"; default: null }
);

export interface Template {
  id: string;
  version: number;
  title: string;
  description: string;
  kind: JobKind;
  /** The page that runs it; `none` also for a UI this web app does not know. */
  ui: (typeof UIS)[number];
  singleton: boolean;
  requirements: { gpu: (typeof GPU_NEEDS)[number]; minVramMb: number | null };
  params: TemplateParam[];
  licenses: string[];
  /** The first run's download, in MiB, shown before launch. */
  downloadMb: number;
}

export interface TemplateList {
  bundleVersion: number | null;
  templates: Template[];
  /** Why the hub serves no template, if so. */
  bundleError: string | null;
}

export interface Launched {
  job: Job;
  /** `false`: the launch returned the running instance of a singleton template. */
  created: boolean;
}

export type ParamValue = string | number | boolean;

/** The hub's answer is not what this web app reads: not JSON, too large, or a field of another type. */
export class HubAnswerError extends Error {
  override name = "HubAnswerError";
}

/** The hub answered with an error (an RFC 9457 problem): its status, and its `code` and `detail` when it sent them. */
export class ApiError extends Error {
  override name = "ApiError";
  constructor(
    readonly status: number,
    readonly code: string | null,
    readonly detail: string | null,
  ) {
    super(code === null ? `the hub answered ${status}` : `the hub answered ${status} ${code}`);
  }
}

/** What the API needs of the session. */
export interface Requester {
  request(request: HttpRequest): Promise<HttpResponse>;
}

/** Ids as the hub makes them; anything else never goes into a path. */
const ID = /^[A-Za-z0-9_-]{1,128}$/;
const TEMPLATE_ID = /^[a-z][a-z0-9-]{0,62}$/;

type Obj = Record<string, unknown>;

function fail(path: string, what: string): never {
  throw new HubAnswerError(`the hub's answer has ${what} at ${path}`);
}

function object(value: unknown, path: string): Obj {
  if (typeof value !== "object" || value === null || Array.isArray(value)) fail(path, "no object");
  return value as Obj;
}

/** A list; an absent one is empty. */
function list(value: unknown, path: string): unknown[] {
  if (value === undefined) return [];
  if (!Array.isArray(value)) fail(path, "no list");
  return value;
}

function textValue(value: unknown, path: string): string {
  if (typeof value !== "string") fail(path, "no text");
  return value;
}

function text(o: Obj, key: string, path: string): string {
  return textValue(o[key], `${path}.${key}`);
}

function optText(o: Obj, key: string, path: string): string | null {
  const value = o[key];
  return value === undefined || value === null ? null : textValue(value, `${path}.${key}`);
}

function numberValue(value: unknown, path: string): number {
  if (typeof value !== "number" || !Number.isFinite(value)) fail(path, "no number");
  return value;
}

/** A number; an absent one is `fallback`, if there is one. */
function count(o: Obj, key: string, path: string, fallback?: number): number {
  if (o[key] === undefined && fallback !== undefined) return fallback;
  return numberValue(o[key], `${path}.${key}`);
}

function optCount(o: Obj, key: string, path: string): number | null {
  const value = o[key];
  return value === undefined || value === null ? null : numberValue(value, `${path}.${key}`);
}

function flag(o: Obj, key: string, path: string): boolean {
  const value = o[key];
  if (value === undefined || value === null) return false;
  if (typeof value !== "boolean") fail(`${path}.${key}`, "no true or false");
  return value;
}

function choice<T extends string>(o: Obj, key: string, path: string, values: readonly T[]): T {
  const value = text(o, key, path);
  if (!(values as readonly string[]).includes(value)) fail(`${path}.${key}`, "an unknown value");
  return value as T;
}

/** A value of `values`, `null` when absent, and `other` for a value this web app does not know. */
function optChoice<T extends string>(o: Obj, key: string, path: string, values: readonly T[], other: T): T | null {
  const value = optText(o, key, path);
  if (value === null) return null;
  return (values as readonly string[]).includes(value) ? (value as T) : other;
}

function readSetup(value: unknown, path: string): Setup {
  const o = object(value, path);
  return {
    state: choice(o, "state", path, SETUP_STATES),
    completedMb: count(o, "completed_mb", path, 0),
    totalMb: optCount(o, "total_mb", path),
    tries: count(o, "tries", path, 0),
    reason: optChoice(o, "reason", path, SETUP_FAILURES, "unknown"),
  };
}

function readService(value: unknown, path: string): ServiceView {
  const o = object(value, path);
  const health = optText(o, "health", path);
  return {
    // A health this web app does not know is no health it can tell about.
    health: health !== null && (HEALTHS as readonly string[]).includes(health) ? (health as Health) : null,
    restarts24h: count(o, "restarts_24h", path, 0),
    idleDeadline: optText(o, "idle_deadline", path),
    deadline: optText(o, "deadline", path),
    capDeadline: optText(o, "cap_deadline", path),
    setup: o.setup === undefined || o.setup === null ? null : readSetup(o.setup, `${path}.setup`),
  };
}

function readJob(value: unknown, path: string): Job {
  const o = object(value, path);
  const spec = object(o.spec, `${path}.spec`);
  const resources = object(spec.resources, `${path}.spec.resources`);
  let template: TemplateRef | null = null;
  if (spec.template !== undefined && spec.template !== null) {
    const t = object(spec.template, `${path}.spec.template`);
    const at = `${path}.spec.template`;
    template = { id: text(t, "id", at), version: count(t, "version", at), pull: optText(t, "pull", at) };
  }
  return {
    id: text(o, "id", path),
    name: optText(o, "name", path),
    status: choice(o, "status", path, JOB_STATUSES),
    kind: spec.kind === undefined ? "batch" : choice(spec, "kind", `${path}.spec`, KINDS),
    gpu: count(resources, "gpu", `${path}.spec.resources`),
    template,
    nodeId: optText(o, "node_id", path),
    reason: optText(o, "reason", path),
    error: optText(o, "error", path),
    exitCode: optCount(o, "exit_code", path),
    cancelRequested: optText(o, "cancel_requested_at", path) !== null,
    createdAt: text(o, "created_at", path),
    startedAt: optText(o, "started_at", path),
    finishedAt: optText(o, "finished_at", path),
    service: o.service === undefined || o.service === null ? null : readService(o.service, `${path}.service`),
  };
}

function readGpu(value: unknown, path: string): Gpu {
  const o = object(value, path);
  const vramMb = optCount(o, "vram_mb", path);
  return { name: text(o, "name", path), vramMb, usable: !flag(o, "mig", path) && vramMb !== null };
}

function readNode(value: unknown, path: string): Node {
  const o = object(value, path);
  const inventory = object(o.inventory, `${path}.inventory`);
  const offered = object(inventory.offered, `${path}.inventory.offered`);
  const free = object(o.free, `${path}.free`);
  return {
    id: text(o, "id", path),
    name: text(o, "name", path),
    online: choice(o, "state", path, ["online", "offline"] as const) === "online",
    draining: flag(o, "draining", path),
    paused: flag(inventory, "owner_paused", `${path}.inventory`),
    pendingApproval: optText(o, "approval", path) === "pending_approval",
    gpus: list(inventory.gpus, `${path}.inventory.gpus`).map((g, i) => readGpu(g, `${path}.inventory.gpus[${i}]`)),
    offeredGpu: count(offered, "gpu", `${path}.inventory.offered`),
    freeGpu: count(free, "gpu", `${path}.free`),
  };
}

function readParam(value: unknown, path: string): TemplateParam {
  const o = object(value, path);
  const base = { name: text(o, "name", path), label: optText(o, "label", path), target: text(o, "target", path) };
  const type = text(o, "type", path);
  switch (type) {
    case "enum":
      return {
        ...base,
        type,
        values: list(o.values, `${path}.values`).map((v, i) => textValue(v, `${path}.values[${i}]`)),
        default: optText(o, "default", path),
      };
    case "int": {
      const [min, max] = [count(o, "min", path), count(o, "max", path)];
      return { ...base, type, min, max, default: optCount(o, "default", path) };
    }
    case "bool": {
      const absent = o.default === undefined || o.default === null;
      return { ...base, type, default: absent ? null : flag(o, "default", path) };
    }
    case "blob":
      return { ...base, type, default: null };
    default:
      return fail(`${path}.type`, "an unknown value");
  }
}

function readTemplate(value: unknown, path: string): Template {
  const o = object(value, path);
  const needs = o.requirements === undefined ? {} : object(o.requirements, `${path}.requirements`);
  const at = `${path}.requirements`;
  return {
    id: text(o, "id", path),
    version: count(o, "version", path),
    title: text(o, "title", path),
    description: optText(o, "description", path) ?? "",
    kind: choice(o, "kind", path, KINDS),
    ui: optChoice(o, "ui", path, UIS, "none") ?? "none",
    singleton: flag(o, "singleton", path),
    requirements: {
      // A need this web app does not know is taken as the strictest.
      gpu: optChoice(needs, "gpu", at, GPU_NEEDS, "required") ?? "none",
      minVramMb: optCount(needs, "min_vram_mb", at),
    },
    params: list(o.params, `${path}.params`).map((p, i) => readParam(p, `${path}.params[${i}]`)),
    licenses: list(o.licenses, `${path}.licenses`).map((l, i) => textValue(l, `${path}.licenses[${i}]`)),
    downloadMb: count(o, "download_mb", path, 0),
  };
}

/** The body as JSON, read up to `limit` bytes. */
async function body(response: HttpResponse, limit: number): Promise<unknown> {
  let bytes: Uint8Array;
  try {
    bytes = await response.bytes(limit);
  } catch (error) {
    const tooLarge = error instanceof DeviceError && error.code === "too_large";
    throw tooLarge ? new HubAnswerError("the hub's answer is too large") : error;
  }
  try {
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    throw new HubAnswerError("the hub's answer is not JSON");
  }
}

/** The error the hub answered with: its code and detail when its body is a problem, else the status alone. */
async function apiError(response: HttpResponse): Promise<ApiError> {
  let code: string | null = null;
  let detail: string | null = null;
  try {
    const problem = object(await body(response, MAX_PROBLEM_BYTES), "problem");
    code = typeof problem.code === "string" ? problem.code : null;
    detail = typeof problem.detail === "string" ? problem.detail : null;
  } catch {
    // Not a problem body: the status says enough.
  }
  return new ApiError(response.status, code, detail);
}

const JSON_HEADERS: Array<[string, string]> = [["content-type", "application/json"]];

export class HubApi {
  readonly #session: Requester;

  constructor(session: Requester) {
    this.#session = session;
  }

  /** Sends `request`; the body of a 2xx answer as JSON, read up to `limit`, or the hub's error. */
  async #call(request: HttpRequest, limit: number): Promise<{ status: number; value: unknown }> {
    const response = await this.#session.request(request);
    if (response.status < 200 || response.status > 299) throw await apiError(response);
    return { status: response.status, value: await body(response, limit) };
  }

  /** A page of the jobs this device can see, newest first (§5.5 "Template view"). */
  async jobs(query: { kind?: JobKind; status?: JobStatus; limit?: number; cursor?: string }): Promise<JobPage> {
    const params = new URLSearchParams();
    if (query.kind !== undefined) params.set("kind", query.kind);
    if (query.status !== undefined) params.set("status", query.status);
    if (query.limit !== undefined) params.set("limit", String(query.limit));
    if (query.cursor !== undefined) params.set("cursor", query.cursor);
    const search = params.toString();
    const path = search === "" ? "/v1/jobs" : `/v1/jobs?${search}`;
    const { value } = await this.#call({ method: "GET", path }, MAX_LIST_BYTES);
    const page = object(value, "answer");
    return {
      items: list(page.items, "items").map((job, i) => readJob(job, `items[${i}]`)),
      next: optText(page, "next_cursor", "answer"),
    };
  }

  /**
   * The jobs of `kind` that have not ended, newest first, however many newer jobs have ended: each live state is
   * listed with the `status` filter, at most MAX_LIVE_PAGES pages of it. The states are read in the order a job moves
   * through them, so a job that moves on meanwhile is still found; a job read twice counts once.
   */
  async liveJobs(kind: JobKind): Promise<Job[]> {
    const live = new Map<string, Job>();
    for (const status of LIVE_STATUSES) {
      let cursor: string | undefined;
      for (let page = 0; page < MAX_LIVE_PAGES; page++) {
        const read = await this.jobs({ kind, status, limit: MAX_PAGE, cursor });
        for (const job of read.items) live.set(job.id, job);
        if (read.next === null) break;
        cursor = read.next;
      }
    }
    return [...live.values()].sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt));
  }

  /** One job, with its service view. */
  async job(id: string): Promise<Job> {
    if (!ID.test(id)) throw new ApiError(404, "not_found", null);
    const { value } = await this.#call({ method: "GET", path: `/v1/jobs/${id}` }, MAX_ONE_BYTES);
    return readJob(value, "job");
  }

  /** Stops a job (§7.2): a queued one at once, a running one when its PC has stopped it. */
  async cancel(id: string): Promise<Job> {
    if (!ID.test(id)) throw new ApiError(404, "not_found", null);
    const { value } = await this.#call({ method: "POST", path: `/v1/jobs/${id}/cancel` }, MAX_ONE_BYTES);
    return readJob(value, "job");
  }

  /** The PCs of the cloud (`nodes:read`). */
  async nodes(): Promise<Node[]> {
    const nodes: Node[] = [];
    let cursor: string | null = null;
    for (let page = 0; page < MAX_NODE_PAGES; page++) {
      const query: string = cursor === null ? "limit=100" : `limit=100&${new URLSearchParams({ cursor }).toString()}`;
      const { value } = await this.#call({ method: "GET", path: `/v1/nodes?${query}` }, MAX_LIST_BYTES);
      const read = object(value, "answer");
      const offset = nodes.length;
      for (const [i, node] of list(read.items, "items").entries()) nodes.push(readNode(node, `items[${offset + i}]`));
      cursor = optText(read, "next_cursor", "answer");
      if (cursor === null) break;
    }
    return nodes;
  }

  /** The templates the hub serves (§7.6). */
  async templates(): Promise<TemplateList> {
    const { value } = await this.#call({ method: "GET", path: "/v1/templates" }, MAX_LIST_BYTES);
    const o = object(value, "answer");
    return {
      bundleVersion: optCount(o, "bundle_version", "answer"),
      templates: list(o.templates, "templates").map((t, i) => readTemplate(t, `templates[${i}]`)),
      bundleError: optText(o, "bundle_error", "answer"),
    };
  }

  /** Launches a template (§7.6); `idempotencyKey` makes a repeated launch the same one. */
  async launch(templateId: string, params: Record<string, ParamValue>, idempotencyKey: string): Promise<Launched> {
    if (!TEMPLATE_ID.test(templateId)) throw new ApiError(404, "unknown_template", null);
    const request: HttpRequest = {
      method: "POST",
      path: `/v1/templates/${templateId}/launch`,
      headers: JSON_HEADERS,
      body: new TextEncoder().encode(JSON.stringify({ params, idempotency_key: idempotencyKey })),
    };
    const { status, value } = await this.#call(request, MAX_ONE_BYTES);
    return { job: readJob(value, "job"), created: status === 201 };
  }
}
