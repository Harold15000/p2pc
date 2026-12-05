// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";

import { ChatError } from "../chat/ollama";
import { ApiError, HubAnswerError, type Job, type Node } from "../cloud/api";
import { SessionBlocked } from "../hub/session";
import { DeviceError } from "../transport/types";
import {
  ago,
  chatEnded,
  chatFailed,
  downloadProgress,
  gigabytes,
  jobStateWords,
  launchRefused,
  pcGpus,
  pcSharing,
  queuedReason,
  readFailed,
  setupFailed,
} from "./messages";

function job(overrides: Partial<Job> = {}): Job {
  return {
    id: "job_1",
    name: "Private AI chat",
    status: "queued",
    kind: "service",
    gpu: 1,
    template: { id: "private-chat", version: 1, pull: "qwen3:4b-instruct" },
    nodeId: null,
    reason: null,
    error: null,
    exitCode: null,
    cancelRequested: false,
    createdAt: "2026-12-01T10:00:00Z",
    startedAt: null,
    finishedAt: null,
    service: null,
    ...overrides,
  };
}

function gpuPc(overrides: Partial<Node> = {}): Node {
  return {
    id: "node_1",
    name: "gaming-pc",
    online: true,
    draining: false,
    paused: false,
    pendingApproval: false,
    gpus: [{ name: "NVIDIA GeForce RTX 4070", vramMb: 12282, usable: true }],
    offeredGpu: 1,
    freeGpu: 1,
    ...overrides,
  };
}

function cpuPc(overrides: Partial<Node> = {}): Node {
  return gpuPc({ id: "node_2", name: "office-pc", gpus: [], offeredGpu: 0, freeGpu: 0, ...overrides });
}

describe("why a queued job waits (§9.4)", () => {
  it("says the spec's words: the GPU PC is off, the GPU is busy", () => {
    expect(queuedReason(job(), [gpuPc({ online: false }), cpuPc()])).toBe("Your GPU PC is off");
    expect(queuedReason(job(), [gpuPc({ freeGpu: 0 }), cpuPc()])).toBe("The GPU is busy");
  });

  it("says when the GPU PC waits for approval, or does not share", () => {
    expect(queuedReason(job(), [gpuPc({ pendingApproval: true })])).toBe(
      "Your GPU PC is waiting for approval on the hub PC",
    );
    expect(queuedReason(job(), [gpuPc({ paused: true })])).toBe("Your GPU PC is not sharing right now");
    expect(queuedReason(job(), [gpuPc({ draining: true })])).toBe("Your GPU PC is not sharing right now");
    expect(queuedReason(job(), [cpuPc()])).toBe("None of your PCs has a GPU it can share");
  });

  it("speaks of several GPU PCs together, and ignores a GPU that cannot be shared", () => {
    const second = gpuPc({ id: "node_3", name: "laptop" });
    expect(queuedReason(job(), [gpuPc({ online: false }), { ...second, online: false }])).toBe("Your GPU PCs are off");
    expect(queuedReason(job(), [gpuPc({ freeGpu: 0 }), { ...second, freeGpu: 0 }])).toBe("The GPUs are busy");
    const mig = gpuPc({ gpus: [{ name: "A100", vramMb: 40960, usable: false }] });
    expect(queuedReason(job(), [mig])).toBe("None of your PCs has a GPU it can share");
  });

  it("speaks of any PC for a job without a GPU", () => {
    const cpuJob = job({ gpu: 0 });
    expect(queuedReason(cpuJob, [gpuPc({ online: false }), cpuPc({ online: false })])).toBe("Your PCs are off");
    expect(queuedReason(cpuJob, [cpuPc({ online: false })])).toBe("Your PC is off");
    expect(queuedReason(cpuJob, [])).toBe("None of your PCs has joined yet");
  });

  it("gives the hub's own words when the PCs do not explain the wait", () => {
    const waiting = job({ reason: "waiting up to 15 minutes for the PC that holds the volume." });
    expect(queuedReason(waiting, [gpuPc()])).toBe("Waiting up to 15 minutes for the PC that holds the volume");
    expect(queuedReason(job(), [gpuPc()])).toBe("Waiting for a PC to take it");
  });

  it("gives the hub's own words, or a plain wait, when this device cannot see the PCs", () => {
    expect(queuedReason(job({ reason: "waiting for approval on the hub PC" }), null)).toBe(
      "Waiting for approval on the hub PC",
    );
    expect(queuedReason(job(), null)).toBe("Waiting for a PC to run it");
  });
});

describe("a job's state", () => {
  it("names each state in words, with how a service ended", () => {
    expect(jobStateWords(job())).toBe("Waiting for a PC");
    expect(jobStateWords(job({ status: "assigned" }))).toBe("Starting");
    expect(jobStateWords(job({ status: "running" }))).toBe("Running");
    expect(jobStateWords(job({ status: "running", cancelRequested: true }))).toBe("Stopping");
    const healthy = { health: "healthy" as const, restarts24h: 0, idleDeadline: null, deadline: null, capDeadline: null, setup: null };
    expect(jobStateWords(job({ status: "running", service: healthy }))).toBe("Ready");
    expect(jobStateWords(job({ status: "running", service: { ...healthy, health: "unhealthy" } }))).toBe("Not responding");
    expect(jobStateWords(job({ status: "succeeded", kind: "batch" }))).toBe("Finished");
    expect(jobStateWords(job({ status: "failed", error: "health_check_failed" }))).toBe("Did not start correctly");
    expect(jobStateWords(job({ status: "timed_out" }))).toBe("Stopped at its time limit");
    expect(jobStateWords(job({ status: "cancelled", reason: "idle_timeout" }))).toBe("Stopped after being idle");
    expect(jobStateWords(job({ status: "cancelled", reason: "cap_reached" }))).toBe(
      "Stopped: your daily limit was reached",
    );
    expect(jobStateWords(job({ status: "lost", error: "restart_limit" }))).toBe("Stopped: its PC kept going offline");
  });
});

describe("the chat's words (§9.4)", () => {
  it("says why the chat service ended, in the spec's words", () => {
    expect(chatEnded(job({ status: "timed_out" }))).toBe("The chat service ran for its 30-day limit");
    expect(chatEnded(job({ status: "cancelled", reason: "cap_reached" }))).toBe("Your daily limit was reached");
    expect(chatEnded(job({ status: "lost", error: "restart_limit" }))).toBe("Your GPU PC kept going offline");
    expect(chatEnded(job({ status: "cancelled", reason: "idle_timeout" }))).toBe(
      "The chat service stopped because nobody used it for a while",
    );
    expect(chatEnded(job({ status: "failed", error: "health_check_failed" }))).toBe(
      "The chat service did not start correctly",
    );
  });

  it("says why the model download failed", () => {
    expect(setupFailed("eof")).toBe("The model download stopped before it finished");
    expect(setupFailed("deadline")).toBe("The model download took more than 2 hours");
    expect(setupFailed("unknown")).toBe("The model download failed");
  });

  it("says why an answer did not come", () => {
    expect(chatFailed(new ChatError("refused", "service_not_ready"))).toBe(
      "The chat service is still starting: try again in a moment",
    );
    expect(chatFailed(new ChatError("refused", "node_unreachable"))).toBe("Your GPU PC cannot be reached");
    expect(chatFailed(new ChatError("refused", null))).toBe("Your hub refused the request");
    expect(chatFailed(new ChatError("service", null, "out of memory"))).toBe(
      "The chat service reported an error: out of memory",
    );
    expect(chatFailed(new ChatError("service"))).toBe("The chat service reported an error");
    expect(chatFailed(new ChatError("interrupted"))).toBe("The connection was interrupted");
    expect(chatFailed(new ChatError("unreachable"))).toBe("Your hub cannot be reached right now");
  });

  it("says how far the model download is", () => {
    const pulling = { state: "pulling" as const, completedMb: 1024, totalMb: 2290, tries: 1, reason: null };
    expect(downloadProgress(pulling)).toBe("Downloading the model: 1 GB of 2.2 GB");
    expect(downloadProgress({ ...pulling, totalMb: null })).toBe("Downloading the model: 1 GB so far");
    expect(downloadProgress({ ...pulling, completedMb: 0, totalMb: null })).toBe("Downloading the model");
  });

  it("says why a launch was refused, in the spec's words for the daily limit", () => {
    expect(launchRefused(new ApiError(402, "cap_exceeded", "needs 900 units"), "Private AI chat")).toBe(
      "Your daily limit does not allow Private AI chat",
    );
    expect(launchRefused(new ApiError(500, null, null), "Private AI chat")).toBe(
      "Private AI chat could not be started: try again",
    );
  });
});

describe("a read that failed", () => {
  it("says what went wrong in terms the user can act on", () => {
    expect(readFailed(new SessionBlocked("offline"))).toBe("Not available until your hub can be reached");
    expect(readFailed(new DeviceError("timeout"))).toBe("Your hub cannot be reached right now");
    expect(readFailed(new HubAnswerError("items[0].name is not a string"))).toBe(
      "Your hub sent an answer this app cannot read",
    );
    expect(readFailed(new ApiError(403, "forbidden", null))).toBe("This device is not allowed to see this");
    expect(readFailed(new ApiError(500, null, null))).toBe("Something went wrong: try again");
  });
});

describe("PCs", () => {
  it("says whether a PC shares, and what GPU it has", () => {
    expect(pcSharing(gpuPc())).toBe("Sharing");
    expect(pcSharing(gpuPc({ paused: true }))).toBe("Sharing paused");
    expect(pcSharing(gpuPc({ pendingApproval: true, paused: true }))).toBe("Waiting for approval on the hub PC");
    expect(pcGpus(gpuPc())).toBe("NVIDIA GeForce RTX 4070, 12 GB");
    expect(pcGpus(cpuPc())).toBe("No GPU");
    expect(pcGpus(gpuPc({ gpus: [{ name: "Old card", vramMb: null, usable: false }] }))).toBe("Old card");
  });

  it("writes sizes and times for people", () => {
    expect(gigabytes(7200)).toBe("7 GB");
    expect(gigabytes(2290)).toBe("2.2 GB");
    expect(gigabytes(12282)).toBe("12 GB");
    const now = Date.parse("2026-12-01T12:00:00Z");
    expect(ago("2026-12-01T11:59:30Z", now)).toBe("just now");
    expect(ago("2026-12-01T11:15:00Z", now)).toBe("45 min ago");
    expect(ago("2026-12-01T09:00:00Z", now)).toBe("3 h ago");
    expect(ago("2026-11-29T12:00:00Z", now)).toBe("2 days ago");
    expect(ago("not a time", now)).toBe("");
  });
});
