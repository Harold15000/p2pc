// SPDX-License-Identifier: Apache-2.0
// @vitest-environment happy-dom

import { afterEach, describe, expect, it } from "vitest";

import { type Harness, startApp } from "../testing/app-harness";
import { FakeCloud, gpuNode } from "../testing/fake-cloud";
import { page as homePage } from "./home.page";
import { page as jobsPage } from "./jobs.page";

const HOSTILE = `<img src=x onerror="globalThis.pwned=1"><script>globalThis.pwned=1</script>`;

let app: Harness | null = null;

afterEach(() => {
  app?.stop();
  app = null;
  Reflect.deleteProperty(globalThis, "pwned");
});

async function jobs(prepare: (cloud: FakeCloud) => void = () => {}): Promise<Harness> {
  app = await startApp({ path: "/jobs", pages: { home: { page: homePage }, jobs: { page: jobsPage } }, prepare });
  await app.until(() => app?.root.querySelector(".jobs, .no-jobs") !== null, "the jobs");
  return app;
}

function rows(page: Harness): string[] {
  return [...page.root.querySelectorAll(".jobs li")].map((li) => li.textContent ?? "");
}

describe("jobs (§9.2)", () => {
  it("lists the jobs this device can see, newest first, each with its state in words", async () => {
    const page = await jobs((cloud) => {
      cloud.nodes.push(gpuNode({ name: "gaming-pc", state: "offline" }));
      cloud.addBatchJob({ status: "succeeded", finished_at: "2026-12-01T09:30:00Z" });
      cloud.addJob({ status: "cancelled", reason: "idle_timeout" });
      cloud.addJob({ status: "queued" });
    });
    expect(page.root.querySelector("main h1")?.textContent).toBe("Jobs");
    const shown = rows(page);
    expect(shown).toHaveLength(3);
    expect(shown[0]).toContain("Private AI chat");
    expect(shown[0]).toContain("Waiting for a PC");
    expect(shown[0]).toContain("Your GPU PC is off");
    expect(shown[1]).toContain("Stopped after being idle");
    expect(shown[2]).toContain("Transcribe audio");
    expect(shown[2]).toContain("Finished");
    expect(shown[2]).toContain("30 min ago");
  });

  it("shows on which PC a job runs, and the chat's model", async () => {
    const page = await jobs((cloud) => {
      cloud.nodes.push(gpuNode({ name: "gaming-pc" }));
      cloud.addJob({ status: "running", node_id: "node_gaming-pc", started_at: "2026-12-01T08:00:00Z" });
    });
    const [row] = rows(page);
    expect(row).toContain("on gaming-pc");
    expect(row).toContain("qwen3:4b-instruct");
    expect(row).toContain("2 h ago");
  });

  it("shows more jobs on request", async () => {
    const page = await jobs((cloud) => {
      for (let i = 0; i < 25; i++) cloud.addBatchJob({ status: "succeeded" });
    });
    expect(rows(page)).toHaveLength(20);
    page.button("Show more").click();
    await page.until(() => rows(page).length === 25, "the next jobs");
    expect(page.root.querySelectorAll("main button")).toHaveLength(0);
  });

  it("is read-only: it offers no action on a job", async () => {
    const page = await jobs((cloud) => {
      cloud.addJob({ status: "running" });
    });
    expect(rows(page)).toHaveLength(1);
    expect(page.root.querySelectorAll("main button")).toHaveLength(0);
  });

  it("says so when there are no jobs", async () => {
    const page = await jobs();
    await page.shows("No jobs yet");
  });

  it("shows the names the hub sends as text", async () => {
    const page = await jobs((cloud) => {
      cloud.addJob({ status: "running", name: HOSTILE });
    });
    expect(rows(page)[0]).toContain("<script>");
    expect(page.root.querySelector("main script, main img")).toBeNull();
    expect((globalThis as { pwned?: unknown }).pwned).toBeUndefined();
  });

  it("follows the jobs as they change", async () => {
    const page = await jobs((cloud) => {
      cloud.addJob({ status: "queued" });
    });
    const [job] = page.cloud.jobs;
    page.cloud.update(job?.id ?? "", { status: "running" });
    page.clock.advance(15_000);
    await page.until(() => (rows(page)[0] ?? "").includes("Running"), "the job to show as running");
  });
});
