// SPDX-License-Identifier: Apache-2.0
// @vitest-environment happy-dom
//
// The /transcribe page, in the whole app, against the hub of the tests (H2 §9.2, §9.4, §7.5).

import { webcrypto } from "node:crypto";

import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { HOSTILE, type Mounted, type PairedBrowser, mountApp, pairedBrowser } from "../invite/harness";
import { type TranscribeServices, browserServices, page, transcribePage } from "../pages/transcribe.page";
import type { PageDef } from "../shell/pages";
import {
  BlobHub,
  type FakeJob,
  TestFile,
  Ticks,
  bytesResponse,
  sha256Hex,
  someBytes,
  transcribeTemplate,
} from "./testing";

const PIECE = 1024;
const MIB = 1024 * 1024;

const HOME: PageDef = { path: "/", title: "Home", nav: 0, component: () => <p>The home page</p> };

let hub: BlobHub;
/** The browser of the test: it paired with `hub` on an earlier visit. */
let browser: PairedBrowser | null;
let ticks: Ticks;
let saved: Array<{ name: string; text: string; type: string }>;
let shared: Array<{ title: string; text: string }>;
let services: TranscribeServices;
let app: Mounted;

beforeEach(() => {
  hub = new BlobHub();
  browser = null;
  ticks = new Ticks();
  saved = [];
  shared = [];
  services = {
    crypto: webcrypto as unknown as Crypto,
    wait: ticks.wait,
    save: (name, bytes, type) => void saved.push({ name, text: new TextDecoder().decode(bytes), type }),
    share: async (data) => void shared.push(data),
    formatTime: (ms) => `at ${new Date(ms).toISOString()}`,
    pieceBytes: PIECE,
  };
  delete (globalThis as { pwned?: unknown }).pwned;
});

afterEach(() => {
  app?.unmount();
});

/** The device of the test's browser, as the hub names it. */
async function phone(): Promise<string> {
  browser ??= await pairedBrowser(hub);
  return browser.phone;
}

/** Another hub, and a browser that pairs with it. */
function anotherHub(): BlobHub {
  hub = new BlobHub();
  browser = null;
  return hub;
}

/** Opens the app on /transcribe in the test's browser. */
async function open(): Promise<Mounted> {
  await phone();
  app = await mountApp({
    hub,
    ...(browser === null ? {} : { browser }),
    pages: { "./transcribe.page.tsx": { page: transcribePage(services) }, "./home.page.tsx": { page: HOME } },
    route: "/transcribe",
  });
  await app.until(() => app.root.querySelector("h1")?.textContent === "Transcribe", "the page");
  return app;
}

/** Opens the page and waits for its form. */
async function openForm(): Promise<Mounted> {
  await open();
  await app.until(() => app.root.querySelector('input[type="file"]') !== null, "the form");
  return app;
}

/** What reached the hub about blobs and launches. */
function sent(): string[] {
  return hub.requests
    .filter((r) => r.path.startsWith("/v1/blobs") || r.path.startsWith("/v1/templates"))
    .map((r) => `${r.method} ${r.path}`);
}

function rows(): string[] {
  return [...app.root.querySelectorAll(".transcriptions li")].map((row) => row.textContent ?? "");
}

function openRow(index: number): void {
  const button = app.root.querySelectorAll<HTMLButtonElement>(".transcriptions li button")[index];
  if (button === undefined) throw new Error(`no row ${index} in: ${app.text()}`);
  button.click();
}

/** A file whose bytes are never read: only its size counts. */
function fileOfSize(size: number): { name: string; type: string; size: number; reads: number } & Record<string, unknown> {
  const file = {
    name: "long.wav",
    type: "audio/wav",
    size,
    reads: 0,
    async arrayBuffer(): Promise<ArrayBuffer> {
      file.reads += 1;
      throw new DOMException("not read in a test", "NotReadableError");
    },
    slice(): never {
      throw new Error("not read in a test");
    },
  };
  return file;
}

/** A gate that holds an upload at `at` bytes until it is opened. */
function holdUploadAt(at: number): { open(): void; reached: Promise<void> } {
  let open = (): void => {};
  let reach = (): void => {};
  const opened = new Promise<void>((resolve) => (open = resolve));
  const reached = new Promise<void>((resolve) => (reach = resolve));
  hub.duringUpload = async (received) => {
    if (received !== at) return;
    reach();
    await opened;
  };
  return { open, reached };
}

async function transcribe(file: unknown): Promise<void> {
  app.pick(file);
  await app.until(() => !app.button("Transcribe").disabled, "the file to be taken");
  app.button("Transcribe").click();
}

describe("/transcribe: the template", () => {
  it("shows the template's description, licenses and first download before a launch (§7.6)", async () => {
    await openForm();
    // One plain sentence first; the hub's description (timings, threads, models) under a closed "Details".
    expect(app.root.querySelector("main h1 + div > p:first-child")?.textContent).toBe(
      "Turn a recording into text, on your own computers.",
    );
    const details = app.root.querySelectorAll("main details");
    expect(details).toHaveLength(1);
    expect(details[0]?.hasAttribute("open")).toBe(false);
    expect(details[0]?.querySelector("summary")?.textContent).toBe("Details");
    expect(details[0]?.textContent).toContain("Turn a recording into text with Whisper, on your own computers.");
    expect(app.text()).toContain("1600 MiB");
    expect(app.text()).toContain("whisper.cpp: MIT");
    expect(app.text()).toContain("Whisper models: MIT");
    const field = app.root.querySelector<HTMLInputElement>('input[type="file"]');
    expect(field?.accept).toBe("audio/*");
    // No `capture`: the picker offers the files and, on a phone, the recorder.
    expect(field?.hasAttribute("capture")).toBe(false);
    expect(app.button("Transcribe").disabled).toBe(true);
  });

  it("offers the template's choices with the template's defaults, a language by its name", async () => {
    await openForm();
    const lists = [...app.root.querySelectorAll("select")];
    expect(lists).toHaveLength(2);
    const options = (list: HTMLSelectElement | undefined): string[] =>
      [...(list?.querySelectorAll("option") ?? [])].map((option) => `${option.value}=${option.textContent}`);
    expect(options(lists[0])).toEqual(["auto=Detect the language", "en=English", "es=Spanish", "fr=French"]);
    expect(options(lists[1])).toEqual(["base=base", "small=small", "medium=medium"]);
    expect(lists.map((list) => list.value)).toEqual(["auto", "small"]);
    expect(app.text()).toContain("Language");
    expect(app.text()).toContain("Model");
  });

  it("says why there is no transcription to offer, and offers no file field", async () => {
    const cases: Array<[() => void, string]> = [
      [() => void (hub.templates = [{ ...transcribeTemplate(), id: "private-chat", ui: "chat" }]), "does not offer transcription"],
      [() => void Object.assign(hub, { templates: [], bundleError: "damaged" }), "cannot offer its templates right now"],
      [() => void (hub.templates = [{ ...transcribeTemplate(), params: [] }]), "cannot use your hub's transcription template"],
      [() => void (hub.allowed = false), "not allowed to use templates"],
    ];
    for (const [arrange, words] of cases) {
      anotherHub();
      arrange();
      await open();
      await app.until(() => app.text().includes(words), words);
      expect(app.root.querySelector('input[type="file"]')).toBeNull();
      expect(app.has("Transcribe")).toBe(false);
      app.unmount();
    }
  });

  it("asks again when asked to, and shows the form once the hub answers", async () => {
    hub.refusals.set("templates", { status: 500, code: "internal" });
    await open();
    await app.until(() => app.text().includes("did not say whether it offers transcription"), "the failure");
    hub.refusals.clear();
    app.button("Try again").click();
    await app.until(() => app.root.querySelector('input[type="file"]') !== null, "the form");
  });

  it("asks again by itself when the hub comes back", async () => {
    await phone();
    hub.reachable = false;
    await open();
    await app.until(() => app.text().includes("Your hub could not be reached"), "the failure");
    expect(app.root.querySelector('input[type="file"]')).toBeNull();
    hub.reachable = true;
    // Nobody taps anything. The list is asked for again when its wait is over, the session finds the hub with that,
    // and the page asks for the template again because the session is online.
    await ticks.next();
    expect(app.root.querySelector('input[type="file"]')).toBeNull();
    ticks.tick();
    await app.until(() => app.root.querySelector('input[type="file"]') !== null, "the form");
    expect(app.text()).not.toContain("Your hub could not be reached");
  });

  it("asks again when the shell is told to try again", async () => {
    await phone();
    hub.reachable = false;
    await open();
    await app.until(() => app.text().includes("Your hub could not be reached"), "the failure");
    hub.reachable = true;
    // The shell's own "Try again" asks the hub; the page follows the session.
    app.root.querySelector<HTMLButtonElement>(".banner button")?.click();
    await app.until(() => app.root.querySelector('input[type="file"]') !== null, "the form");
  });
});

describe("/transcribe: from a file to its transcript (§9.4)", () => {
  it("hashes the file, uploads it with a progress bar, launches the template, follows the job and shows the text", async () => {
    await openForm();
    const file = new TestFile(someBytes(3 * PIECE), "interview.m4a");
    const digest = sha256Hex(file.bytes);
    const gate = holdUploadAt(2 * PIECE);

    app.pick(file);
    await app.until(() => app.text().includes("interview.m4a"), "the file's name");
    expect(app.text()).toContain("3.0 KiB");
    app.choose("Language", "es");
    app.button("Transcribe").click();

    // The upload, held while the hub takes the second of three pieces: the first is counted.
    await gate.reached;
    await app.until(() => app.root.querySelector("progress")?.value === PIECE, "the progress");
    const bar = app.root.querySelector("progress");
    expect(bar?.max).toBe(3 * PIECE);
    expect(app.text()).toContain("Uploading interview.m4a: 1.0 KiB of 3.0 KiB");
    expect(app.text()).toContain("Stay on this page");
    expect(app.has("Cancel")).toBe(true);
    gate.open();

    // The job, queued: the page follows it.
    await app.until(() => app.text().includes("Waiting for one of your PCs to take it."), "the job");
    expect(sent()).toEqual([
      "GET /v1/templates",
      `HEAD /v1/blobs/${digest}`,
      "POST /v1/blobs",
      "POST /v1/templates/transcribe/launch",
    ]);
    const job = hub.lastJob as FakeJob;
    expect(job.params).toEqual({ audio: `sha256:${digest}`, language: "es", model: "small" });
    expect(job.device).toBe(app.phone);
    expect(app.text()).toContain("interview.m4a");
    expect(app.text()).toContain("You can leave this page");

    await ticks.next();
    hub.move(job, "running");
    ticks.tick();
    await app.until(() => app.text().includes("A PC is transcribing it."), "the running job");

    await ticks.next();
    hub.succeed(job, "Hello, world.\nThis is the second line.");
    ticks.tick();
    await app.until(() => app.root.querySelector(".transcript") !== null, "the transcript");
    expect(app.root.querySelector(".transcript")?.textContent).toBe("Hello, world.\nThis is the second line.");
    expect(app.text()).toContain("The transcription is done.");
    // The job is over: the hub is asked no more.
    await ticks.settled();
    expect(ticks.waiting).toBe(0);
  });

  it("uploads nothing when the hub has the file", async () => {
    await openForm();
    const file = new TestFile(someBytes(2 * PIECE));
    const digest = hub.hold(file.bytes);
    await transcribe(file);
    await app.until(() => app.text().includes("Waiting for one of your PCs"), "the job");
    expect(sent()).toEqual(["GET /v1/templates", `HEAD /v1/blobs/${digest}`, "POST /v1/templates/transcribe/launch"]);
    expect(file.sliceReads).toEqual([]);
  });

  it("warns above 200 MiB before the upload, and not at 200 MiB (§7.5)", async () => {
    await openForm();
    app.pick(fileOfSize(200 * MIB));
    await app.until(() => app.text().includes("200.0 MiB"), "the size");
    expect(app.text()).not.toContain("This is a large file");
    expect(app.button("Transcribe").disabled).toBe(false);

    app.pick(fileOfSize(200 * MIB + 1));
    await app.until(() => app.text().includes("This is a large file"), "the warning");
    expect(app.text()).toContain("starts again from the beginning");
    // A warning, not a refusal.
    expect(app.button("Transcribe").disabled).toBe(false);
    expect(sent()).toEqual(["GET /v1/templates"]);
  });

  it("refuses a file larger than the hub's max_blob_mb, and an empty one, before it reads them", async () => {
    hub.maxBlobMb = 1;
    await openForm();
    const large = fileOfSize(MIB + 1);
    app.pick(large);
    await app.until(() => app.text().includes("larger than your hub accepts"), "the refusal");
    expect(app.text()).toContain("1.0 MiB");
    expect(app.button("Transcribe").disabled).toBe(true);

    const empty = fileOfSize(0);
    app.pick(empty);
    await app.until(() => app.text().includes("This file is empty."), "the refusal");
    expect(app.button("Transcribe").disabled).toBe(true);

    // At the limit, the file is taken.
    app.pick(fileOfSize(MIB));
    await app.until(() => !app.button("Transcribe").disabled, "the file to be taken");
    expect(large.reads + empty.reads).toBe(0);
    expect(sent()).toEqual(["GET /v1/templates"]);
  });

  it("leaves the size to the hub when the hub does not say its limit", async () => {
    hub.maxBlobMb = null;
    await openForm();
    app.pick(fileOfSize(4096 * MIB));
    await app.until(() => app.text().includes("This is a large file"), "the warning");
    expect(app.button("Transcribe").disabled).toBe(false);
  });

  it("says that the file could not be read", async () => {
    await openForm();
    await transcribe(fileOfSize(5000));
    await app.until(() => app.text().includes("This browser could not read the file"), "the failure");
    expect(app.has("Try again")).toBe(true);
    expect(sent()).toEqual(["GET /v1/templates"]);
  });

  it("stops the upload on Cancel: nothing is stored, nothing is launched", async () => {
    await openForm();
    const gate = holdUploadAt(2 * PIECE);
    await transcribe(new TestFile(someBytes(4 * PIECE)));
    await gate.reached;
    await app.until(() => app.has("Cancel"), "the upload");
    app.button("Cancel").click();
    gate.open();
    await app.until(() => app.root.querySelector('input[type="file"]') !== null, "the form again");
    await ticks.settled();
    expect(hub.blobs.size).toBe(0);
    expect(hub.jobs).toHaveLength(0);
    expect(sent().filter((line) => line.startsWith("POST"))).toEqual([]);
  });

  it("stops the upload when the page is left", async () => {
    await openForm();
    const gate = holdUploadAt(2 * PIECE);
    await transcribe(new TestFile(someBytes(4 * PIECE)));
    await gate.reached;
    app.router.navigate("/");
    await app.until(() => app.text().includes("The home page"), "the home page");
    gate.open();
    await ticks.settled();
    expect(hub.blobs.size).toBe(0);
    expect(hub.jobs).toHaveLength(0);
  });

  it("a broken upload says so, and Try again uploads the file from zero (O-11)", async () => {
    await openForm();
    const file = new TestFile(someBytes(4 * PIECE));
    hub.duringUpload = async (received) => {
      if (received === 2 * PIECE) hub.reachable = false;
    };
    await transcribe(file);
    await app.until(() => app.text().includes("The connection broke during the upload"), "the failure");
    expect(app.text()).toContain("from the beginning");
    expect(hub.jobs).toHaveLength(0);

    hub.duringUpload = null;
    hub.reachable = true;
    file.sliceReads.length = 0;
    app.button("Try again").click();
    await app.until(() => app.text().includes("Waiting for one of your PCs"), "the job");
    expect(file.sliceReads[0]).toEqual([0, PIECE]);
    expect(file.sliceReads).toHaveLength(4);
    expect(file.wholeReads).toBe(1);
    expect(hub.jobs).toHaveLength(1);
  });

  it("says which limit of the hub stopped the upload (§7.5)", async () => {
    const cases: Array<[() => void, string, boolean]> = [
      [() => void (hub.quotaBytes = 10), "There is no room for this file", true],
      [() => void (hub.uploadsElsewhere = 2), "already uploading two files", true],
      [() => void hub.refusals.set("stored", { status: 408, code: "request_timeout" }), "The upload was too slow", true],
      [() => void hub.refusals.set("upload", { status: 413, code: "too_large" }), "This file is too large", false],
      [() => void hub.refusals.set("upload", { status: 403, code: "forbidden" }), "not allowed to transcribe", false],
    ];
    for (const [arrange, words, retry] of cases) {
      anotherHub();
      arrange();
      await openForm();
      await transcribe(new TestFile(someBytes(PIECE)));
      await app.until(() => app.text().includes(words), words);
      expect(app.has("Try again"), words).toBe(retry);
      expect(app.has("Choose another file"), words).toBe(true);
      expect(hub.jobs).toHaveLength(0);
      app.unmount();
    }
  });

  it("says that the daily limit does not allow it, with the hub's words as text (§7.6)", async () => {
    const detail = `Your daily limit does not allow the template \`transcribe\`: it needs 4 units. ${HOSTILE}`;
    hub.refusals.set("launch", { status: 402, code: "cap_exceeded", detail });
    await openForm();
    await transcribe(new TestFile(someBytes(PIECE)));
    await app.until(() => app.text().includes("Your daily limit does not allow a transcription now."), "the refusal");
    expect(app.text()).toContain("it needs 4 units");
    expect(app.has("Try again")).toBe(false);
    expect((globalThis as { pwned?: unknown }).pwned).toBeUndefined();
    expect(app.root.querySelector("img, script")).toBeNull();
  });

  it("goes back to the form for another file after a failure", async () => {
    hub.quotaBytes = 10;
    await openForm();
    await transcribe(new TestFile(someBytes(PIECE)));
    await app.until(() => app.has("Choose another file"), "the failure");
    app.button("Choose another file").click();
    await app.until(() => app.root.querySelector('input[type="file"]') !== null, "the form");
    expect(app.button("Transcribe").disabled).toBe(true);
  });
});

describe("/transcribe: the job survives the tab (§9.4)", () => {
  /** The device's jobs of earlier visits: one done, one failed, one running, newest last; and another device's. */
  async function earlierJobs(): Promise<{ done: FakeJob; failed: FakeJob; running: FakeJob }> {
    let now = 1_900_000_000_000;
    hub.now = () => now;
    const device = await phone();
    const done = hub.addJob(device);
    hub.succeed(done, "Hello, world.");
    now += 60_000;
    const failed = hub.addJob(device);
    hub.move(failed, "failed", { exitCode: 1 });
    hub.succeed(hub.addJob("another device"), "Not this device's.");
    now += 60_000;
    const running = hub.addJob(device);
    hub.move(running, "running");
    return { done, failed, running };
  }

  it("on return shows the device's transcriptions and their states from GET /v1/jobs", async () => {
    await earlierJobs();
    await open();
    await app.until(() => rows().length === 3, "the list");
    expect(rows()[0]).toContain("Transcribing");
    expect(rows()[1]).toContain("Failed");
    expect(rows()[2]).toContain("Done");
    expect(rows()[0]).toContain("at 2030-03-17T17:48:40.000Z");
    const times = [...app.root.querySelectorAll(".transcriptions time")].map((time) => time.getAttribute("datetime"));
    expect(times).toEqual(["2030-03-17T17:48:40.000Z", "2030-03-17T17:47:40.000Z", "2030-03-17T17:46:40.000Z"]);
    // Each row's button says which transcription it opens, for whoever does not see the row around it.
    const labels = [...app.root.querySelectorAll(".transcriptions li button")].map((button) =>
      button.getAttribute("aria-label"),
    );
    expect(labels[2]).toBe("Open the transcription from at 2030-03-17T17:46:40.000Z");
    expect(new Set(labels).size).toBe(3);
    expect(hub.requests.some((r) => r.path === "/v1/jobs?kind=batch&limit=100")).toBe(true);
    expect(app.text()).not.toContain("Not this device's.");
  });

  it("does not let the list take the page away from an upload", async () => {
    await earlierJobs();
    await openForm();
    await app.until(() => rows().length === 3, "the list");
    const gate = holdUploadAt(2 * PIECE);
    await transcribe(new TestFile(someBytes(4 * PIECE)));
    await gate.reached;
    await app.until(() => app.root.querySelector("progress") !== null, "the upload");
    const buttons = [...app.root.querySelectorAll<HTMLButtonElement>(".transcriptions li button")];
    expect(buttons.map((button) => button.disabled)).toEqual([true, true, true]);
    openRow(2);
    gate.open();
    // The upload went on to its job, which is now the newest of four.
    await app.until(() => rows().length === 4, "the new job");
    expect(app.text()).toContain("Waiting for one of your PCs");
    expect(
      [...app.root.querySelectorAll<HTMLButtonElement>(".transcriptions li button")].some((b) => b.disabled),
    ).toBe(false);
  });

  it("keeps showing a finished job that the hub's list holds no more", async () => {
    const { running } = await earlierJobs();
    hub.addJob(await phone());
    await open();
    await app.until(() => rows().length === 4, "the list");
    // Opened while it runs; it ends while it is open.
    openRow(1);
    await app.until(() => app.text().includes("A PC is transcribing it."), "the job");
    await ticks.next();
    hub.succeed(running, "The end.");
    ticks.tick();
    await app.until(() => app.root.querySelector(".transcript")?.textContent === "The end.", "the transcript");

    // The hub does not answer about the job that still waits; the list is asked for again, and holds nothing by then.
    await ticks.next();
    hub.refusals.set("job", { status: 500, code: "internal" });
    ticks.tick();
    await app.until(() => app.root.querySelector(".jobs-problem") !== null, "the problem");
    hub.refusals.clear();
    hub.instead.set("jobs", () => bytesResponse(200, new TextEncoder().encode(JSON.stringify({ items: [] }))));
    app.root.querySelector<HTMLButtonElement>(".jobs-problem button")?.click();
    await app.until(() => rows().length === 0, "the empty list");
    expect(app.root.querySelector(".transcript")?.textContent).toBe("The end.");
    expect(app.text()).toContain("The transcription is done.");
  });

  it("says when the hub no longer shows a transcription that had not ended", async () => {
    await earlierJobs();
    await open();
    await app.until(() => rows().length === 3, "the list");
    openRow(0);
    await app.until(() => app.text().includes("A PC is transcribing it."), "the job");
    await ticks.next();
    hub.refusals.set("job", { status: 404, code: "not_found" });
    ticks.tick();
    await app.until(() => rows().length === 2, "the job to go");
    expect(app.text()).toContain("Your hub no longer lists this transcription.");
    expect(app.text()).not.toContain("A PC is transcribing it.");
    expect(app.text()).not.toContain("You can leave this page");
    app.button("Transcribe another file").click();
    await app.until(() => app.root.querySelector('input[type="file"]') !== null, "the form");
  });

  it("keeps the list up to date while a job runs, without a click", async () => {
    const { running } = await earlierJobs();
    await open();
    await app.until(() => rows().length === 3, "the list");
    await ticks.next();
    hub.succeed(running, "The end.");
    ticks.tick();
    await app.until(() => rows()[0]?.includes("Done") === true, "the end of the job");
    await ticks.settled();
    expect(ticks.waiting).toBe(0);
  });

  it("says that there are none yet", async () => {
    await openForm();
    await app.until(() => app.text().includes("No transcriptions yet."), "the empty list");
    expect(rows()).toEqual([]);
  });

  it("opens a finished one: the text, the three files to download, and the share sheet", async () => {
    await earlierJobs();
    await open();
    await app.until(() => rows().length === 3, "the list");
    openRow(2);
    await app.until(() => app.root.querySelector(".transcript") !== null, "the transcript");
    expect(app.root.querySelector(".transcript")?.textContent).toBe("Hello, world.");
    expect(app.text()).toContain("The transcription is done.");

    app.button("Download text").click();
    await app.until(() => saved.length === 1, "the text file");
    app.button("Download subtitles (SRT)").click();
    await app.until(() => saved.length === 2, "the SRT file");
    app.button("Download subtitles (VTT)").click();
    await app.until(() => saved.length === 3, "the VTT file");
    expect(saved.map((file) => [file.name, file.type])).toEqual([
      ["transcript.txt", "text/plain;charset=utf-8"],
      ["transcript.srt", "application/x-subrip"],
      ["transcript.vtt", "text/vtt"],
    ]);
    expect(saved[0]?.text).toBe("Hello, world.");
    expect(saved[1]?.text).toContain("00:00:00,000 --> 00:00:02,000");
    expect(saved[2]?.text).toContain("WEBVTT");

    app.button("Share").click();
    await app.until(() => shared.length === 1, "the share sheet");
    expect(shared).toEqual([{ title: "Transcript", text: "Hello, world." }]);
  });

  it("hands no file to the browser once the page is left", async () => {
    await earlierJobs();
    await open();
    await app.until(() => rows().length === 3, "the list");
    openRow(2);
    await app.until(() => app.root.querySelector(".transcript") !== null, "the transcript");
    // The body of the file arrives only after the page is left.
    let arrive = (): void => {};
    const arrived = new Promise<void>((resolve) => {
      arrive = resolve;
    });
    let asked = false;
    hub.instead.set("output", () => {
      const answer = bytesResponse(200, new TextEncoder().encode("1\n"));
      asked = true;
      return {
        ...answer,
        bytes: async (limit: number) => {
          await arrived;
          return answer.bytes(limit);
        },
      };
    });
    app.button("Download subtitles (SRT)").click();
    await app.until(() => asked, "the request for the file");
    app.router.navigate("/");
    await app.until(() => app.text().includes("The home page"), "the home page");
    arrive();
    await ticks.settled();
    expect(saved).toEqual([]);
  });

  it("offers no Share where the browser has no share sheet", async () => {
    services.share = null;
    await earlierJobs();
    await open();
    await app.until(() => rows().length === 3, "the list");
    openRow(2);
    await app.until(() => app.root.querySelector(".transcript") !== null, "the transcript");
    expect(app.has("Share")).toBe(false);
    expect(app.has("Download text")).toBe(true);
  });

  it("says nothing when the share sheet is dismissed, and says when it cannot be opened", async () => {
    let failure = new DOMException("dismissed", "AbortError");
    services.share = async () => {
      throw failure;
    };
    await earlierJobs();
    await open();
    await app.until(() => rows().length === 3, "the list");
    openRow(2);
    await app.until(() => app.has("Share"), "the transcript");
    app.button("Share").click();
    await ticks.settled();
    expect(app.root.querySelector(".error")).toBeNull();

    failure = new DOMException("refused", "NotAllowedError");
    app.button("Share").click();
    await app.until(() => app.text().includes("could not be opened"), "the failure");
  });

  it("says what happened to a job that did not end well, with the hub's words as text", async () => {
    const device = await phone();
    const cases: Array<[Parameters<BlobHub["move"]>[1], Partial<FakeJob>, string[]]> = [
      ["failed", { exitCode: 2 }, ["The transcription failed (exit code 2)", "may not be a recording"]],
      ["failed", { error: "disk_limit" }, ["The transcription failed.", "Your hub says: disk_limit"]],
      ["timed_out", {}, ["stopped at its time limit"]],
      ["cancelled", {}, ["The transcription was cancelled."]],
      ["lost", {}, ["went offline before it ended"]],
      ["queued", { reason: "waiting for approval on the hub PC" }, ["Your hub says: waiting for approval on the hub PC"]],
    ];
    for (const [status, change] of cases) hub.move(hub.addJob(device), status, change);
    await open();
    await app.until(() => rows().length === cases.length, "the list");
    // Newest first: the last case is the first row.
    for (const [index, [, , words]] of cases.entries()) {
      openRow(cases.length - 1 - index);
      for (const sentence of words) await app.until(() => app.text().includes(sentence), sentence);
      expect(app.root.querySelector(".transcript")).toBeNull();
      expect(app.has("Download text")).toBe(false);
    }
  });

  it("says when the hub has deleted the transcript, and when a file is not there", async () => {
    const { done } = await earlierJobs();
    done.expired.add("transcript.txt");
    done.outputs.delete("transcript.srt");
    await open();
    await app.until(() => rows().length === 3, "the list");
    openRow(2);
    await app.until(() => app.text().includes("Your hub has deleted this transcript"), "the expiry");
    expect(app.root.querySelector(".transcript")).toBeNull();
    // The other files are still asked for when wanted.
    app.button("Download subtitles (SRT)").click();
    await app.until(() => app.text().includes("left no such file"), "the missing file");
    app.button("Download subtitles (VTT)").click();
    await app.until(() => saved.length === 1, "the VTT file");
    expect(saved[0]?.name).toBe("transcript.vtt");
  });

  it("does not show a transcript that is too long for the page, and still downloads it", async () => {
    const { done } = await earlierJobs();
    const long = "word ".repeat(500_000);
    done.outputs.set("transcript.txt", new TextEncoder().encode(long));
    await open();
    await app.until(() => rows().length === 3, "the list");
    openRow(2);
    await app.until(() => app.text().includes("too long to show here"), "the notice");
    expect(app.root.querySelector(".transcript")).toBeNull();
    app.button("Download text").click();
    await app.until(() => saved.length === 1, "the text file");
    expect(saved[0]?.text.length).toBe(long.length);
  });

  it("fetches the transcript again when asked to, after the hub could not be reached", async () => {
    await earlierJobs();
    await open();
    await app.until(() => rows().length === 3, "the list");
    hub.refusals.set("output", { status: 500, code: "internal" });
    openRow(2);
    await app.until(() => app.text().includes("did not send the transcript"), "the failure");
    hub.refusals.clear();
    app.button("Try again").click();
    await app.until(() => app.root.querySelector(".transcript") !== null, "the transcript");
  });

  it("returns from a transcription to the form", async () => {
    await earlierJobs();
    await open();
    await app.until(() => rows().length === 3, "the list");
    openRow(2);
    await app.until(() => app.root.querySelector(".transcript") !== null, "the transcript");
    expect(app.root.querySelector('input[type="file"]')).toBeNull();
    app.button("Transcribe another file").click();
    await app.until(() => app.root.querySelector('input[type="file"]') !== null, "the form");
    expect(app.root.querySelector(".transcript")).toBeNull();
  });

  it("says why there is no list, and asks again when asked to", async () => {
    await earlierJobs();
    hub.refusals.set("jobs", { status: 500, code: "internal" });
    await open();
    await app.until(() => app.text().includes("did not list your transcriptions"), "the failure");
    expect(rows()).toEqual([]);
    hub.refusals.clear();
    const again = [...app.root.querySelectorAll<HTMLButtonElement>(".jobs-problem button")];
    expect(again).toHaveLength(1);
    again[0]?.click();
    await app.until(() => rows().length === 3, "the list");
  });
});

describe("/transcribe: what the hub and the file say is text (§9.5)", () => {
  it("shows hostile markup as text, wherever it comes from", async () => {
    hub.templates = [
      {
        ...transcribeTemplate(),
        description: `About ${HOSTILE}`,
        licenses: [`License ${HOSTILE}`],
        params: [
          { name: "audio", type: "blob", target: "input:/inputs/audio" },
          { name: "model", label: `Label ${HOSTILE}`, type: "enum", values: ["small", HOSTILE], default: "small" },
        ],
      },
    ];
    const device = await phone();
    const job = hub.addJob(device, { reason: `Reason ${HOSTILE}` });
    const done = hub.addJob(device);
    hub.succeed(done, `Transcript ${HOSTILE}`);
    await openForm();
    await app.until(() => rows().length === 2, "the list");

    app.pick(new TestFile(someBytes(PIECE), `Name ${HOSTILE}.mp3`));
    await app.until(() => app.text().includes("Name <img"), "the file's name");
    for (const words of ["About <img", "License <img", "Label <img"]) expect(app.text()).toContain(words);

    openRow(0);
    await app.until(() => app.root.querySelector(".transcript") !== null, "the transcript");
    expect(app.root.querySelector(".transcript")?.textContent).toBe(`Transcript ${HOSTILE}`);
    openRow(1);
    await app.until(() => app.text().includes("Reason <img"), "the hub's words");
    expect(job.status).toBe("queued");

    await ticks.settled();
    expect((globalThis as { pwned?: unknown }).pwned).toBeUndefined();
    expect(app.root.querySelector("img, script, iframe, a[href^='javascript']")).toBeNull();
  });
});

describe("/transcribe: the page and the browser", () => {
  it("is a page of the navigation bar, for paired devices only", async () => {
    // Its place in the bar is checked where all the pages are known (shell/page-modules.test.ts).
    expect(page).toMatchObject({ path: "/transcribe", title: "Transcribe" });
    expect(page.nav).toBeTypeOf("number");
    expect(page.unpaired).toBeUndefined();
    app = await mountApp({
      hub,
      paired: false,
      pages: { "./transcribe.page.tsx": { page: transcribePage(services) }, "./home.page.tsx": { page: HOME } },
      route: "/transcribe",
    });
    await app.until(() => app.router.route === "/pair", "the pairing page");
    expect(app.root.querySelector('input[type="file"]')).toBeNull();
    expect(hub.requests).toEqual([]);
  });

  it("hands a file to the browser as a download, and frees the address of the one before", async () => {
    const made: Blob[] = [];
    const freed: string[] = [];
    const clicked: Array<{ href: string | null; download: string; attached: boolean }> = [];
    const original = { create: URL.createObjectURL, revoke: URL.revokeObjectURL, click: HTMLAnchorElement.prototype.click };
    URL.createObjectURL = (blob: Blob) => `blob:test/${made.push(blob)}`;
    URL.revokeObjectURL = (address: string) => void freed.push(address);
    HTMLAnchorElement.prototype.click = function click(this: HTMLAnchorElement): void {
      clicked.push({ href: this.getAttribute("href"), download: this.download, attached: this.isConnected });
    };
    try {
      const own = browserServices();
      own.save("transcript.txt", new TextEncoder().encode("Hello."), "text/plain;charset=utf-8");
      expect(clicked).toEqual([{ href: "blob:test/1", download: "transcript.txt", attached: true }]);
      expect(made[0]?.size).toBe(6);
      expect(made[0]?.type).toBe("text/plain;charset=utf-8");
      expect(freed).toEqual([]);
      // The link does not stay in the page.
      expect(document.querySelector("a[download]")).toBeNull();

      own.save("transcript.vtt", new TextEncoder().encode("WEBVTT"), "text/vtt");
      expect(clicked[1]).toEqual({ href: "blob:test/2", download: "transcript.vtt", attached: true });
      expect(freed).toEqual(["blob:test/1"]);
    } finally {
      URL.createObjectURL = original.create;
      URL.revokeObjectURL = original.revoke;
      HTMLAnchorElement.prototype.click = original.click;
    }
  });

  it("stops waiting at once when it is told to", async () => {
    const own = browserServices();
    const abort = new AbortController();
    const hour = own.wait(3_600_000, abort.signal);
    abort.abort();
    await hour;
    await own.wait(3_600_000, abort.signal);
    await own.wait(0, new AbortController().signal);
  });

  it("offers the share sheet only where the browser has one", async () => {
    expect(browserServices().share).toBeNull();
    const asked: unknown[] = [];
    Object.defineProperty(navigator, "share", { configurable: true, value: async (data: unknown) => void asked.push(data) });
    try {
      await browserServices().share?.({ title: "Transcript", text: "Hello." });
      expect(asked).toEqual([{ title: "Transcript", text: "Hello." }]);
    } finally {
      delete (navigator as { share?: unknown }).share;
    }
    expect(browserServices().crypto).toBe(globalThis.crypto);
    expect(browserServices().formatTime(1_900_000_000_000)).not.toBe("");
  });

  it("reports a share sheet that throws as one that could not be opened", async () => {
    const refuse = (): never => {
      throw new TypeError("not now");
    };
    Object.defineProperty(navigator, "share", { configurable: true, value: refuse });
    try {
      const share = browserServices().share;
      expect(share).not.toBeNull();
      const outcome = share?.({ title: "Transcript", text: "Hello." });
      await expect(outcome).rejects.toThrow("not now");
    } finally {
      delete (navigator as { share?: unknown }).share;
    }
  });
});
