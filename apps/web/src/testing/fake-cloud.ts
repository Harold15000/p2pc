// SPDX-License-Identifier: Apache-2.0
//
// The hub's jobs, PCs and templates (H2 §7, §7.3, §7.6) for the in-memory hub of the tests, in the hub's own JSON:
// `GET /v1/jobs`, `GET /v1/jobs/{id}`, `POST /v1/jobs/{id}/cancel`, `GET /v1/nodes`, `GET /v1/templates` and
// `POST /v1/templates/{id}/launch`, as the template view of §5.5 answers them. Tests set the state (`jobs`, `nodes`,
// `templates`), move jobs along with `update`, and read what was launched and cancelled.

import type { HttpRequest, HttpResponse } from "../transport/types";
import { type FakeHub, problem, response } from "./fake-hub";

/** The time of every timestamp the fake makes. */
export const T0 = "2026-12-01T10:00:00Z";

export interface TemplateRefJson {
  id: string;
  version: number;
  pull: string | null;
}

export interface SetupJson {
  state: string;
  completed_mb: number;
  total_mb: number | null;
  tries: number;
  reason: string | null;
}

export interface ServiceJson {
  health: string | null;
  health_since: string | null;
  ports: Array<{ port: number; name: string | null }>;
  open_connections: number;
  last_activity_at: string | null;
  idle_deadline: string | null;
  deadline: string | null;
  cap_deadline: string | null;
  restarts_24h: number;
  setup: SetupJson | null;
  traffic: null;
}

export interface JobJson {
  id: string;
  project_id: string;
  name?: string;
  status: string;
  attempt: number;
  spec: {
    kind?: string;
    name?: string;
    image: string;
    command: string[];
    env: Record<string, string>;
    resources: { cpu: number; memory_mb: number; gpu: number; disk_mb?: number };
    timeout_s: number;
    template?: TemplateRefJson;
  };
  node_id: string | null;
  reason: string | null;
  cancel_requested_at: string | null;
  exit_code: number | null;
  error: string | null;
  estimated_units: number;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  service?: ServiceJson;
}

export interface NodeJson {
  id: string;
  name: string;
  hostname: string;
  state: string;
  draining: boolean;
  inventory: {
    hostname: string;
    platform: string;
    cpu: { model: string; cores: number };
    memory_mb: number;
    os: string;
    arch: string;
    gpus: Array<{ uuid: string; index: number; name: string; driver_version: string; vram_mb: number | null; mig: boolean }>;
    gpu_status: { status: string };
    offered: { cpu: number; memory_mb: number; gpu: number; disk_mb?: number };
    agent_version: string;
    owner_paused?: boolean;
  };
  free: { cpu: number; memory_mb: number; gpu: number; disk_mb?: number };
  labels: Record<string, string>;
  last_seen: string | null;
  created_at: string;
  approval?: string;
  node_phrase?: string;
}

export type ParamJson = { name: string; label?: string; default?: string | number | boolean; target: string } & (
  | { type: "enum"; values: string[] }
  | { type: "int"; min: number; max: number }
  | { type: "bool" }
  | { type: "blob" }
);

export interface TemplateJson {
  id: string;
  version: number;
  title: string;
  description: string;
  kind: string;
  ui: string;
  singleton: boolean;
  requirements: { gpu: string; min_vram_mb: number | null };
  params: ParamJson[];
  licenses: string[];
  download_mb: number;
}

/** `templates/private-chat.toml`, as `GET /v1/templates` lists it. */
export function chatTemplate(): TemplateJson {
  return {
    id: "private-chat",
    version: 1,
    title: "Private AI chat",
    description: "Chat with an open language model that runs on your own computers.",
    kind: "service",
    ui: "chat",
    singleton: true,
    requirements: { gpu: "preferred", min_vram_mb: 6144 },
    params: [
      {
        name: "model",
        label: "Model",
        type: "enum",
        values: ["qwen3:4b-instruct", "qwen3:1.7b"],
        default: "qwen3:4b-instruct",
        target: "pull",
      },
      {
        name: "idle_timeout_s",
        label: "Stop after idle seconds",
        type: "int",
        min: 900,
        max: 86400,
        default: 3600,
        target: "field:service.idle_timeout_s",
      },
    ],
    licenses: ["Ollama: MIT", "Qwen3 models (qwen3:4b-instruct, qwen3:1.7b): Apache-2.0"],
    download_mb: 7200,
  };
}

/** `templates/transcribe.toml`, as `GET /v1/templates` lists it. */
export function transcribeTemplate(): TemplateJson {
  return {
    id: "transcribe",
    version: 1,
    title: "Transcribe audio",
    description: "Turn a recording into text on your own computers.",
    kind: "batch",
    ui: "transcribe",
    singleton: false,
    requirements: { gpu: "none", min_vram_mb: null },
    params: [
      { name: "audio", type: "blob", target: "input:/inputs/audio" },
      { name: "model", type: "enum", values: ["base", "small", "medium"], default: "small", target: "env:MODEL" },
    ],
    licenses: ["whisper.cpp: MIT"],
    download_mb: 1600,
  };
}

/** A PC with one GPU, online, sharing, with its GPU free. */
export function gpuNode(overrides: Partial<NodeJson> = {}): NodeJson {
  const name = overrides.name ?? "gaming-pc";
  return {
    id: `node_${name}`,
    name,
    hostname: name,
    state: "online",
    draining: false,
    inventory: {
      hostname: name,
      platform: "wsl2",
      cpu: { model: "Example CPU", cores: 16 },
      memory_mb: 32768,
      os: "Ubuntu 24.04",
      arch: "x86_64",
      gpus: [
        {
          uuid: "GPU-00000000-0000-0000-0000-000000000001",
          index: 0,
          name: "NVIDIA GeForce RTX 4070",
          driver_version: "560.94",
          vram_mb: 12282,
          mig: false,
        },
      ],
      gpu_status: { status: "ok" },
      offered: { cpu: 8, memory_mb: 16384, gpu: 1, disk_mb: 102400 },
      agent_version: "0.2.0",
      owner_paused: false,
    },
    free: { cpu: 8, memory_mb: 16384, gpu: 1, disk_mb: 102400 },
    labels: {},
    last_seen: T0,
    created_at: T0,
    ...overrides,
  };
}

/** A PC without a GPU, online and sharing. */
export function cpuNode(overrides: Partial<NodeJson> = {}): NodeJson {
  const node = gpuNode({ name: overrides.name ?? "office-pc" });
  node.inventory.gpus = [];
  node.inventory.gpu_status = { status: "not_found" };
  node.inventory.offered = { cpu: 4, memory_mb: 8192, gpu: 0, disk_mb: 51200 };
  node.free = { cpu: 4, memory_mb: 8192, gpu: 0, disk_mb: 51200 };
  return { ...node, ...overrides };
}

/** A fresh service view: not running yet. */
export function serviceJson(overrides: Partial<ServiceJson> = {}): ServiceJson {
  return {
    health: null,
    health_since: null,
    ports: [{ port: 11434, name: "api" }],
    open_connections: 0,
    last_activity_at: null,
    idle_deadline: null,
    deadline: null,
    cap_deadline: null,
    restarts_24h: 0,
    setup: null,
    traffic: null,
    ...overrides,
  };
}

const TERMINAL = new Set(["succeeded", "failed", "timed_out", "cancelled", "lost"]);

function json(request: HttpRequest): unknown {
  return JSON.parse(new TextDecoder().decode(request.body ?? new Uint8Array()));
}

export class FakeCloud {
  /** Oldest first, as created; the API lists them newest first. */
  readonly jobs: JobJson[] = [];
  readonly nodes: NodeJson[] = [];
  templates: TemplateJson[] = [chatTemplate(), transcribeTemplate()];
  bundleError: string | null = null;
  /** Set: every launch gets this problem. */
  launchProblem: { status: number; code: string; detail?: string } | null = null;
  /** Set: `GET /v1/nodes` gets this problem, as for a device without `nodes:read`. */
  nodesProblem: { status: number; code: string } | null = null;
  /** Every launch's template and body. */
  readonly launches: Array<{ template: string; body: unknown }> = [];
  /** Every cancel's job id. */
  readonly cancels: string[] = [];
  #next = 1;

  constructor(hub: FakeHub) {
    hub.routes.push((request) => this.serve(request));
  }

  /** A job of the template view; by default a queued instance of the private chat with the default model. */
  addJob(overrides: Partial<JobJson> = {}): JobJson {
    const id = `job_${String(this.#next++).padStart(4, "0")}`;
    const job: JobJson = {
      id,
      project_id: "prj_1",
      name: "Private AI chat",
      status: "queued",
      attempt: 0,
      spec: {
        kind: "service",
        name: "Private AI chat",
        image: "docker.io/ollama/ollama@sha256:910d0d8107b538fb0894e63163eb195de0cc7aefcbc666dc62d3b18f71124592",
        command: ["/bin/ollama", "serve"],
        env: { OLLAMA_HOST: "<redacted>" },
        resources: { cpu: 4, memory_mb: 8192, gpu: 1, disk_mb: 2048 },
        timeout_s: 2592000,
        template: { id: "private-chat", version: 1, pull: "qwen3:4b-instruct" },
      },
      node_id: null,
      reason: null,
      cancel_requested_at: null,
      exit_code: null,
      error: null,
      estimated_units: 1000,
      created_at: T0,
      started_at: null,
      finished_at: null,
      service: serviceJson(),
      ...overrides,
    };
    this.jobs.push(job);
    return job;
  }

  /** A transcription job of this device. */
  addBatchJob(overrides: Partial<JobJson> = {}): JobJson {
    const job = this.addJob({ name: "Transcribe audio", ...overrides });
    job.spec = {
      name: "Transcribe audio",
      image: "ghcr.io/ggml-org/whisper.cpp@sha256:00",
      command: ["/bin/sh", "/inputs/.template/transcribe.sh"],
      env: {},
      resources: { cpu: 4, memory_mb: 4096, gpu: 0 },
      timeout_s: 3600,
      template: { id: "transcribe", version: 1, pull: null },
    };
    delete job.service;
    return job;
  }

  job(id: string): JobJson {
    const job = this.jobs.find((j) => j.id === id);
    if (job === undefined) throw new Error(`no job ${id}`);
    return job;
  }

  /** Changes a job, as the hub would as it moves along; `service` merges into the job's service view. */
  update(id: string, patch: Partial<Omit<JobJson, "service">> & { service?: Partial<ServiceJson> }): JobJson {
    const job = this.job(id);
    const { service, ...rest } = patch;
    Object.assign(job, rest);
    if (service !== undefined) job.service = { ...(job.service ?? serviceJson()), ...service };
    return job;
  }

  serve(request: HttpRequest): HttpResponse | null {
    const url = new URL(request.path, "http://hub.example.invalid");
    const path = url.pathname;
    if (request.method === "GET" && path === "/v1/jobs") return this.#list(url.searchParams);
    if (request.method === "GET" && path === "/v1/nodes") {
      if (this.nodesProblem !== null) return problem(this.nodesProblem.status, this.nodesProblem.code);
      return response(200, { items: this.nodes, next_cursor: null });
    }
    if (request.method === "GET" && path === "/v1/templates") {
      const served = this.bundleError === null;
      return response(200, {
        bundle_version: served ? 3 : null,
        templates: served ? this.templates : [],
        bundle_error: this.bundleError,
      });
    }
    const one = /^\/v1\/jobs\/([^/]+)$/.exec(path);
    if (request.method === "GET" && one !== null) {
      const job = this.jobs.find((j) => j.id === decodeURIComponent(one[1] ?? ""));
      return job === undefined ? problem(404, "not_found") : response(200, job);
    }
    const cancel = /^\/v1\/jobs\/([^/]+)\/cancel$/.exec(path);
    if (request.method === "POST" && cancel !== null) return this.#cancel(decodeURIComponent(cancel[1] ?? ""));
    const launch = /^\/v1\/templates\/([^/]+)\/launch$/.exec(path);
    if (request.method === "POST" && launch !== null) {
      return this.#launch(decodeURIComponent(launch[1] ?? ""), json(request));
    }
    return null;
  }

  #list(query: URLSearchParams): HttpResponse {
    const limit = Number(query.get("limit") ?? "50");
    if (!Number.isInteger(limit) || limit < 1 || limit > 100) return problem(422, "invalid_query");
    const kind = query.get("kind");
    const status = query.get("status");
    const matching = [...this.jobs]
      .reverse()
      .filter((j) => kind === null || (j.spec.kind ?? "batch") === kind)
      .filter((j) => status === null || j.status === status);
    const from = Number(query.get("cursor") ?? "0");
    // A list leaves out the service view and the attempts (§7).
    const items = matching.slice(from, from + limit).map(({ service: _service, ...job }) => job);
    const next = from + limit < matching.length ? String(from + limit) : null;
    return response(200, { items, next_cursor: next });
  }

  #cancel(id: string): HttpResponse {
    const job = this.jobs.find((j) => j.id === id);
    if (job === undefined) return problem(404, "not_found");
    this.cancels.push(id);
    if (job.status === "queued") {
      Object.assign(job, { status: "cancelled", reason: job.spec.kind === "service" ? "stopped" : null, finished_at: T0 });
    } else if (job.status === "assigned" || job.status === "running") {
      job.cancel_requested_at ??= T0;
    }
    return response(200, job);
  }

  #launch(id: string, body: unknown): HttpResponse {
    this.launches.push({ template: id, body });
    if (this.launchProblem !== null) {
      return problem(this.launchProblem.status, this.launchProblem.code, this.launchProblem.detail);
    }
    const template = this.templates.find((t) => t.id === id);
    if (template === undefined) return problem(404, "unknown_template");
    const params = ((body as { params?: Record<string, unknown> }).params ?? {}) as Record<string, unknown>;
    const pullParam = template.params.find((p) => p.target === "pull");
    const pull = pullParam === undefined ? null : String(params[pullParam.name] ?? pullParam.default ?? "");
    if (template.singleton) {
      const running = [...this.jobs]
        .reverse()
        .find((j) => j.spec.template?.id === id && !TERMINAL.has(j.status));
      if (running !== undefined) {
        const model = running.spec.template?.pull ?? null;
        if (pullParam !== undefined && pullParam.name in params && pull !== model) {
          return problem(
            409,
            "singleton_running",
            `The instance ${running.id} of \`${id}\` is running with the model \`${model ?? ""}\`. Stop it to launch another model.`,
          );
        }
        return response(200, running);
      }
    }
    const gpu = template.requirements.gpu === "none" ? 0 : this.nodes.some((n) => n.inventory.offered.gpu > 0) ? 1 : 0;
    const job =
      template.kind === "service"
        ? this.addJob({ name: template.title })
        : this.addBatchJob({ name: template.title });
    job.spec.resources.gpu = gpu;
    job.spec.template = { id, version: template.version, pull };
    return response(201, job);
  }
}
