// SPDX-License-Identifier: Apache-2.0

import { beforeEach, describe, expect, it } from "vitest";

import { FakeCloud, T0, cpuNode, gpuNode } from "../testing/fake-cloud";
import { FakeHub, response } from "../testing/fake-hub";
import type { HttpRequest, HttpResponse } from "../transport/types";
import { ApiError, HubAnswerError, HubApi, MAX_LIST_BYTES } from "./api";

const DEVICE = "device_1";

let hub: FakeHub;
let cloud: FakeCloud;
let api: HubApi;

beforeEach(() => {
  hub = new FakeHub();
  cloud = new FakeCloud(hub);
  // The API module needs only `request`: straight to the fake hub, as the session would send it.
  api = new HubApi({ request: async (request: HttpRequest) => hub.serve(DEVICE, request) });
});

function lastPath(): string {
  return hub.requests.at(-1)?.path ?? "";
}

/** A route that answers every request with `answer`. */
function answerWith(answer: () => HttpResponse): void {
  hub.routes.unshift(() => answer());
}

describe("jobs", () => {
  it("lists jobs newest first, with what the pages show", async () => {
    const older = cloud.addBatchJob({ status: "succeeded", finished_at: T0 });
    const chat = cloud.addJob({ status: "queued", reason: "waiting for approval on the hub PC" });
    const page = await api.jobs({ limit: 20 });
    expect(lastPath()).toBe("/v1/jobs?limit=20");
    expect(page.items.map((job) => job.id)).toEqual([chat.id, older.id]);
    expect(page.next).toBeNull();
    expect(page.items[0]).toMatchObject({
      id: chat.id,
      name: "Private AI chat",
      status: "queued",
      kind: "service",
      gpu: 1,
      template: { id: "private-chat", version: 1, pull: "qwen3:4b-instruct" },
      reason: "waiting for approval on the hub PC",
      error: null,
      nodeId: null,
      service: null,
    });
    expect(page.items[1]).toMatchObject({ kind: "batch", status: "succeeded", finishedAt: T0, gpu: 0 });
  });

  it("sends the filters and the cursor it is given, escaped", async () => {
    for (let i = 0; i < 3; i++) cloud.addJob();
    const first = await api.jobs({ kind: "service", limit: 2 });
    expect(lastPath()).toBe("/v1/jobs?kind=service&limit=2");
    expect(first.next).toBe("2");
    const second = await api.jobs({ kind: "service", limit: 2, cursor: first.next ?? "" });
    expect(lastPath()).toBe("/v1/jobs?kind=service&limit=2&cursor=2");
    expect(second.items).toHaveLength(1);
    await api.jobs({ cursor: "a&b=c" });
    expect(lastPath()).toBe("/v1/jobs?cursor=a%26b%3Dc");
  });

  it("lists the live jobs of a kind state by state, page after page, newest first", async () => {
    const running = cloud.addJob({ status: "running", created_at: "2026-11-30T08:00:00Z" });
    // 150 newer services that are waiting: more than one page of that state.
    const queued = Array.from({ length: 150 }, (_, i) =>
      cloud.addJob({ status: "queued", created_at: `2026-12-01T09:${String(Math.floor(i / 60)).padStart(2, "0")}:${String(i % 60).padStart(2, "0")}Z` }),
    );
    const assigned = cloud.addJob({ status: "assigned", created_at: "2026-12-01T09:59:00Z" });
    for (let i = 0; i < 60; i++) cloud.addJob({ status: "cancelled", reason: "stopped" });
    cloud.addBatchJob({ status: "running" });
    const live = await api.liveJobs("service");
    expect(live.map((job) => job.id)).toEqual([assigned.id, ...queued.map((job) => job.id).reverse(), running.id]);
    const asked = hub.requests.map((request) => request.path).filter((path) => path.startsWith("/v1/jobs?"));
    expect(asked).toEqual([
      "/v1/jobs?kind=service&status=queued&limit=100",
      "/v1/jobs?kind=service&status=queued&limit=100&cursor=100",
      "/v1/jobs?kind=service&status=assigned&limit=100",
      "/v1/jobs?kind=service&status=running&limit=100",
    ]);
  });

  it("reads a job's service view: its health and the hub's model download", async () => {
    const job = cloud.addJob({ status: "running", node_id: "node_gaming-pc", started_at: T0 });
    cloud.update(job.id, {
      service: {
        health: "healthy",
        restarts_24h: 2,
        idle_deadline: "2026-12-01T11:00:00Z",
        setup: { state: "pulling", completed_mb: 512, total_mb: 2290, tries: 1, reason: null },
      },
    });
    const read = await api.job(job.id);
    expect(lastPath()).toBe(`/v1/jobs/${job.id}`);
    expect(read.service).toEqual({
      health: "healthy",
      restarts24h: 2,
      idleDeadline: "2026-12-01T11:00:00Z",
      deadline: null,
      capDeadline: null,
      setup: { state: "pulling", completedMb: 512, totalMb: 2290, tries: 1, reason: null },
    });
  });

  it("reads a failed model download with its reason, and an unknown reason as unknown", async () => {
    const job = cloud.addJob({ status: "running" });
    cloud.update(job.id, {
      service: { health: "healthy", setup: { state: "failed", completed_mb: 1, total_mb: null, tries: 2, reason: "eof" } },
    });
    expect((await api.job(job.id)).service?.setup).toMatchObject({ state: "failed", reason: "eof", totalMb: null });
    cloud.update(job.id, {
      service: { setup: { state: "failed", completed_mb: 1, total_mb: null, tries: 2, reason: "from_a_newer_hub" } },
    });
    expect((await api.job(job.id)).service?.setup?.reason).toBe("unknown");
  });

  it("sends no request for an id the hub cannot have made: it is not found", async () => {
    const sent = hub.requests.length;
    for (const id of ["..", "../server", "a/b?c", "job 1", "", "x".repeat(129)]) {
      await expect(api.job(id), id).rejects.toMatchObject({ status: 404, code: "not_found" });
      await expect(api.cancel(id), id).rejects.toMatchObject({ status: 404, code: "not_found" });
    }
    await expect(api.launch("../jobs", {}, "key")).rejects.toMatchObject({ status: 404, code: "unknown_template" });
    expect(hub.requests.length).toBe(sent);
  });

  it("cancels a job and reads it back", async () => {
    const job = cloud.addJob({ status: "running" });
    const read = await api.cancel(job.id);
    expect(hub.requests.at(-1)).toMatchObject({ method: "POST", path: `/v1/jobs/${job.id}/cancel` });
    expect(read.cancelRequested).toBe(true);
    expect(cloud.cancels).toEqual([job.id]);
  });
});

describe("PCs", () => {
  it("reads each PC's name, state, sharing and GPUs", async () => {
    cloud.nodes.push(
      gpuNode({ name: "gaming-pc" }),
      cpuNode({ name: "office-pc", state: "offline" }),
      gpuNode({ name: "new-pc", approval: "pending_approval", node_phrase: "one two three four five six" }),
      gpuNode({ name: "paused-pc", draining: true }),
    );
    cloud.nodes[3]!.inventory.owner_paused = true;
    const nodes = await api.nodes();
    expect(lastPath()).toBe("/v1/nodes?limit=100");
    expect(nodes.map((n) => n.name)).toEqual(["gaming-pc", "office-pc", "new-pc", "paused-pc"]);
    expect(nodes[0]).toEqual({
      id: "node_gaming-pc",
      name: "gaming-pc",
      online: true,
      draining: false,
      paused: false,
      pendingApproval: false,
      gpus: [{ name: "NVIDIA GeForce RTX 4070", vramMb: 12282, usable: true }],
      offeredGpu: 1,
      freeGpu: 1,
    });
    expect(nodes[1]).toMatchObject({ online: false, gpus: [], offeredGpu: 0 });
    expect(nodes[2]).toMatchObject({ pendingApproval: true });
    expect(nodes[3]).toMatchObject({ draining: true, paused: true });
  });

  it("does not count a MIG GPU or one of unknown memory as usable", async () => {
    const node = gpuNode();
    node.inventory.gpus.push({ ...node.inventory.gpus[0]!, uuid: "MIG-1", mig: true });
    node.inventory.gpus.push({ ...node.inventory.gpus[0]!, uuid: "GPU-2", vram_mb: null });
    cloud.nodes.push(node);
    const [read] = await api.nodes();
    expect(read?.gpus.map((g) => g.usable)).toEqual([true, false, false]);
  });
});

describe("templates", () => {
  it("reads the templates: what to offer, the model choice, the download and the licenses", async () => {
    const list = await api.templates();
    expect(lastPath()).toBe("/v1/templates");
    expect(list.bundleError).toBeNull();
    const chat = list.templates.find((t) => t.ui === "chat");
    expect(chat).toMatchObject({
      id: "private-chat",
      title: "Private AI chat",
      kind: "service",
      singleton: true,
      downloadMb: 7200,
      requirements: { gpu: "preferred", minVramMb: 6144 },
      licenses: ["Ollama: MIT", "Qwen3 models (qwen3:4b-instruct, qwen3:1.7b): Apache-2.0"],
    });
    expect(chat?.params[0]).toEqual({
      name: "model",
      label: "Model",
      target: "pull",
      type: "enum",
      values: ["qwen3:4b-instruct", "qwen3:1.7b"],
      default: "qwen3:4b-instruct",
    });
    expect(chat?.params[1]).toMatchObject({ type: "int", min: 900, max: 86400, default: 3600 });
  });

  it("reads why the hub serves no template", async () => {
    cloud.bundleError = "the template bundle is older than the last one loaded";
    const list = await api.templates();
    expect(list.templates).toEqual([]);
    expect(list.bundleError).toBe("the template bundle is older than the last one loaded");
  });

  it("launches a template: a new job, or the running instance of a singleton", async () => {
    const first = await api.launch("private-chat", { model: "qwen3:1.7b" }, "key-1");
    expect(hub.requests.at(-1)).toMatchObject({ method: "POST", path: "/v1/templates/private-chat/launch" });
    expect(cloud.launches.at(-1)?.body).toEqual({ params: { model: "qwen3:1.7b" }, idempotency_key: "key-1" });
    expect(first.created).toBe(true);
    expect(first.job.template?.pull).toBe("qwen3:1.7b");
    const again = await api.launch("private-chat", {}, "key-2");
    expect(again).toMatchObject({ created: false, job: { id: first.job.id } });
  });

  it("gives the hub's error with its status, code and detail", async () => {
    cloud.addJob({ status: "running" });
    const refused = await api.launch("private-chat", { model: "qwen3:1.7b" }, "key-3").catch((e: unknown) => e);
    expect(refused).toBeInstanceOf(ApiError);
    expect(refused).toMatchObject({ status: 409, code: "singleton_running" });
    expect((refused as ApiError).detail).toContain("qwen3:4b-instruct");
    cloud.launchProblem = { status: 402, code: "cap_exceeded", detail: "private-chat needs 900 units; 12 are left today" };
    await expect(api.launch("private-chat", {}, "key-4")).rejects.toMatchObject({ status: 402, code: "cap_exceeded" });
  });
});

describe("answers that are not the hub's", () => {
  it("refuses a body that is not JSON, or not of the expected shape", async () => {
    const bodies: unknown[] = [
      "not json",
      [],
      { items: "x", next_cursor: null },
      { items: [{ id: 1 }], next_cursor: null },
      { items: [{ ...cloud.addJob(), status: "paused" }], next_cursor: null },
    ];
    for (const body of bodies) {
      answerWith(() =>
        typeof body === "string"
          ? { ...response(200, null), bytes: async () => new TextEncoder().encode(body) }
          : response(200, body),
      );
      await expect(api.jobs({}), JSON.stringify(body)).rejects.toBeInstanceOf(HubAnswerError);
      hub.routes.shift();
    }
  });

  it("names the field, not its value, when it refuses an answer", async () => {
    const job = cloud.addJob();
    answerWith(() => response(200, { items: [{ ...job, name: 42 }], next_cursor: null }));
    const error = await api.jobs({}).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(HubAnswerError);
    expect((error as Error).message).toContain("items[0].name");
  });

  it("reads at most a bounded body", async () => {
    answerWith(() => response(200, { items: [], next_cursor: "x".repeat(MAX_LIST_BYTES) }));
    await expect(api.jobs({})).rejects.toBeInstanceOf(HubAnswerError);
  });

  it("reads an error without a problem body as the status alone", async () => {
    answerWith(() => ({ ...response(500, null), bytes: async () => new TextEncoder().encode("<html>oops</html>") }));
    await expect(api.nodes()).rejects.toMatchObject({ status: 500, code: null, detail: null });
  });
});
