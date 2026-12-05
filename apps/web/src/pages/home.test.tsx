// SPDX-License-Identifier: Apache-2.0
// @vitest-environment happy-dom

import { afterEach, describe, expect, it } from "vitest";

import { type Harness, startApp } from "../testing/app-harness";
import { settle } from "../testing/dom-wait";
import { FakeCloud, cpuNode, gpuNode } from "../testing/fake-cloud";
import type { FakeHub } from "../testing/fake-hub";
import { page as homePage } from "./home.page";
import { page as settingsPage, scopeWords } from "./settings.page";

const HOSTILE = `<img src=x onerror="globalThis.pwned=1"><script>globalThis.pwned=1</script>`;
/** A description in the words of `templates/transcribe.toml`: timings, threads and model names. */
const TECHNICAL =
  "Turn a recording into text with Whisper. The job has a one-hour limit on 4 processor threads. Measured: 30 minutes " +
  "of audio took 286 s with the small model.";
const PAGES = { home: { page: homePage }, settings: { page: settingsPage } };

let app: Harness | null = null;

afterEach(() => {
  app?.stop();
  app = null;
  Reflect.deleteProperty(globalThis, "pwned");
});

async function home(prepare: (cloud: FakeCloud, hub: FakeHub) => void = () => {}): Promise<Harness> {
  app = await startApp({ path: "/", pages: PAGES, prepare });
  return app;
}

describe("home (§9.2)", () => {
  it("shows the hub's name and state", async () => {
    const page = await home((_cloud, hub) => {
      hub.name = "Family cloud";
    });
    expect(page.root.querySelector("main h1")?.textContent).toBe("Family cloud");
    expect(page.root.querySelector("main .hub-state")?.textContent).toBe("Online");
  });

  it("shows a hub that nobody named as \"your cloud\" (§5.3 step 3)", async () => {
    const page = await home((_cloud, hub) => {
      hub.name = "";
    });
    expect(page.root.querySelector("main h1")?.textContent).toBe("Your cloud");
    expect(page.root.querySelector(".topbar .hub-name")?.textContent).toBe("Your cloud");
  });

  it("shows each PC: whether it is online, sharing or paused, and its GPU", async () => {
    const page = await home((cloud) => {
      cloud.nodes.push(gpuNode({ name: "gaming-pc" }), cpuNode({ name: "office-pc", state: "offline" }));
      const paused = gpuNode({ name: "laptop" });
      paused.inventory.owner_paused = true;
      cloud.nodes.push(paused);
    });
    await page.shows("gaming-pc");
    const rows = [...page.root.querySelectorAll(".pcs li")].map((li) => li.textContent ?? "");
    expect(rows).toHaveLength(3);
    expect(rows[0]).toContain("Online");
    expect(rows[0]).toContain("Sharing");
    expect(rows[0]).toContain("NVIDIA GeForce RTX 4070, 12 GB");
    expect(rows[1]).toContain("office-pc");
    expect(rows[1]).toContain("Off");
    expect(rows[1]).toContain("No GPU");
    expect(rows[2]).toContain("Sharing paused");
  });

  it("says so when no PC has joined yet", async () => {
    const page = await home();
    await page.shows("No PC has joined your cloud yet");
  });

  it("says so when this device may not see the PCs", async () => {
    const page = await home((cloud) => {
      cloud.nodesProblem = { status: 403, code: "forbidden" };
    });
    await page.shows("This device is not allowed to see your PCs");
  });

  it("shows the running template services, with a way to open the chat", async () => {
    const page = await home((cloud) => {
      cloud.addJob({ status: "running", started_at: "2026-12-01T09:00:00Z" });
      cloud.addJob({ status: "cancelled", reason: "stopped" });
    });
    await page.until(() => page.root.querySelector(".running li") !== null, "the running services");
    const running = [...page.root.querySelectorAll(".running li")];
    expect(running).toHaveLength(1);
    expect(running[0]?.textContent).toContain("Private AI chat");
    expect(running[0]?.textContent).toContain("Running");
    expect(page.link("Open the chat").getAttribute("href")).toBe("#/chat");
  });

  it("shows a running service however many services ended since it started", async () => {
    const page = await home((cloud) => {
      cloud.addJob({ status: "running", started_at: "2026-12-01T09:00:00Z" });
      // An admin device sees every service of its project: 60 newer ones have ended since.
      for (let i = 0; i < 60; i++) {
        const ended = cloud.addJob({ name: `Notebook ${i}`, status: "cancelled", reason: "stopped" });
        delete ended.spec.template;
      }
    });
    await page.until(() => page.root.querySelector(".running li") !== null, "the running service");
    const running = [...page.root.querySelectorAll(".running li")];
    expect(running).toHaveLength(1);
    expect(running[0]?.textContent).toContain("Private AI chat");
  });

  it("says so when nothing is running", async () => {
    const page = await home();
    await page.shows("Nothing is running");
  });

  it("offers a shortcut to each template's page", async () => {
    const page = await home();
    await page.shows("Private AI chat");
    expect(page.link("Private AI chat").getAttribute("href")).toBe("#/chat");
    expect(page.link("Transcribe audio").getAttribute("href")).toBe("#/transcribe");
  });

  it("sums up transcription in one plain sentence, and leaves the detail to its page", async () => {
    const page = await home((cloud) => {
      const transcribe = cloud.templates.find((template) => template.ui === "transcribe");
      if (transcribe !== undefined) transcribe.description = TECHNICAL;
    });
    await page.shows("Transcribe audio");
    const card = page.link("Transcribe audio").closest("li");
    expect(card?.textContent).toBe("Transcribe audioTurn a recording into text, on your own computers.");
    expect(page.root.textContent).not.toContain("Measured");
    // Another template keeps the hub's own words.
    expect(page.link("Private AI chat").closest("li")?.textContent).toContain("Chat with an open language model");
  });

  it("says so when the hub serves no template", async () => {
    const page = await home((cloud) => {
      cloud.bundleError = "no bundle at or above the high-water mark";
    });
    await page.shows("Your hub cannot offer templates right now");
  });

  it("shows the names the hub sends as text", async () => {
    const page = await home((cloud) => {
      cloud.nodes.push(gpuNode({ name: HOSTILE }));
      cloud.addJob({ status: "running", name: HOSTILE });
    });
    await page.shows("<script>");
    expect(page.root.querySelector("main script, main img")).toBeNull();
    expect((globalThis as { pwned?: unknown }).pwned).toBeUndefined();
  });

  it("asks again after a while, and shows what changed", async () => {
    const page = await home((cloud) => {
      cloud.nodes.push(gpuNode({ name: "gaming-pc", state: "offline" }));
    });
    await page.shows("Off");
    const node = page.cloud.nodes[0];
    if (node !== undefined) node.state = "online";
    page.clock.advance(30_000);
    await page.until(
      () => (page.root.querySelector(".pcs li")?.textContent ?? "").includes("Online"),
      "the PC to show as online",
    );
  });

  it("stops asking once the page is left", async () => {
    const page = await home();
    await page.shows("Nothing is running");
    const asked = (): number => page.hub.requests.filter((r) => r.path === "/v1/templates").length;
    page.go("/settings");
    await page.until(() => page.root.querySelector("main h1")?.textContent === "Settings", "the settings page");
    // What was already on its way when the page went may still arrive.
    await settle();
    const before = asked();
    page.clock.advance(120_000);
    await settle();
    expect(asked()).toBe(before);
    expect(page.clock.pending).toBe(0);
  });
});

describe("settings: this device (§9.2)", () => {
  it("says what this device may do in plain words, with each scope as the title", async () => {
    const page = await home();
    page.go("/settings");
    const scopes = (): Element[] => [...page.root.querySelectorAll('section[aria-labelledby="this-device"] li')];
    await page.until(() => scopes().length > 0, "the scopes");
    // The fake hub pairs a phone with templates:launch and jobs:read.
    expect(scopes().map((li) => li.textContent)).toEqual(["Start apps", "See jobs"]);
    expect(scopes().map((li) => li.getAttribute("title"))).toEqual(["templates:launch", "jobs:read"]);
    expect(page.root.querySelector('section[aria-labelledby="this-device"] code')).toBeNull();
  });

  it("has plain words for every scope, and shows a scope it does not know as it is", () => {
    expect(["nodes:read", "templates:launch", "blobs:write", "nodes:invite"].map(scopeWords)).toEqual([
      "See your PCs",
      "Start apps",
      "Upload files",
      "Add PCs",
    ]);
    // Every scope of the hub (p2pc_proto::api::Scope::ALL) has words of its own.
    const all = [
      "admin",
      "jobs:write",
      "jobs:read",
      "nodes:read",
      "nodes:write",
      "services:connect",
      "templates:launch",
      "blobs:write",
      "nodes:invite",
      "nodes:join",
    ];
    const words = all.map(scopeWords);
    expect(words.filter((word, i) => word === all[i])).toEqual([]);
    expect(new Set(words).size).toBe(all.length);
    expect(scopeWords("later:scope")).toBe("later:scope");
    expect(scopeWords("constructor")).toBe("constructor");
  });
});
