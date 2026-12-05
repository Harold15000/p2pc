// SPDX-License-Identifier: Apache-2.0

import { beforeEach, describe, expect, it } from "vitest";

import type { HubSession } from "../hub/session";
import { BlobHub, Ticks, bytesResponse, sessionWith, turnsUntil } from "./testing";
import { type Transcription, readTranscription } from "./transcribe";
import { JobWatch, POLL_MS, type WatchState } from "./watch";

let hub: BlobHub;
let session: HubSession;
let phone: string;
let ticks: Ticks;
let states: WatchState[];
let watch: JobWatch;

beforeEach(async () => {
  hub = new BlobHub();
  ({ session, phone } = await sessionWith(hub));
  ticks = new Ticks();
  states = [];
  watch = new JobWatch({ hub: session, wait: ticks.wait }, (state) => void states.push(state));
});

/** How often the hub was asked for the list. */
function asked(): number {
  return hub.requests.filter((r) => r.path.startsWith("/v1/jobs?")).length;
}

const statuses = (): string[] => watch.state.jobs.map((job) => job.status);

async function view(id: string): Promise<Transcription> {
  const read = await readTranscription(session, id);
  if (!read.ok) throw new Error(read.problem);
  return read.job;
}

describe("JobWatch (H2 §9.4: the job survives the tab)", () => {
  it("shows the jobs from GET /v1/jobs, and asks no more when every one of them is over", async () => {
    expect(watch.state).toEqual({ jobs: [], loaded: false, problem: null });
    hub.succeed(hub.addJob(phone), "Hello.");
    hub.move(hub.addJob(phone), "failed", { exitCode: 1 });
    watch.start();
    await turnsUntil(() => watch.state.loaded, "the list");
    expect(statuses()).toEqual(["failed", "succeeded"]);
    expect(watch.state.problem).toBeNull();
    await ticks.settled();
    expect(ticks.waiting).toBe(0);
    expect(asked()).toBe(1);
    expect(states.at(-1)).toBe(watch.state);
  });

  it("asks again every few seconds while a job is not over, and stops when it is", async () => {
    const job = hub.addJob(phone);
    watch.start();
    await ticks.next();
    expect(statuses()).toEqual(["queued"]);
    expect(ticks.lastMs).toBe(POLL_MS);

    hub.move(job, "running");
    ticks.tick();
    await ticks.next();
    expect(statuses()).toEqual(["running"]);

    hub.succeed(job, "Hello.");
    ticks.tick();
    await turnsUntil(() => statuses()[0] === "succeeded", "the end of the job");
    await ticks.settled();
    expect(ticks.waiting).toBe(0);
  });

  it("follows the jobs that are not over by their IDs, and asks for the list once (a phone's data)", async () => {
    hub.succeed(hub.addJob(phone), "Hello.");
    const first = hub.addJob(phone);
    const second = hub.addJob(phone);
    hub.move(second, "running");
    watch.start();
    await ticks.next();
    expect(statuses()).toEqual(["running", "queued", "succeeded"]);
    const before = hub.requests.length;

    hub.move(first, "running");
    ticks.tick();
    await ticks.next();
    expect(statuses()).toEqual(["running", "running", "succeeded"]);
    // One small request for each job that is not over, and none for the list or for the job that is.
    const paths = hub.requests.slice(before).map((request) => request.path);
    expect(paths.sort()).toEqual([`/v1/jobs/${first.id}`, `/v1/jobs/${second.id}`].sort());
    expect(asked()).toBe(1);
  });

  it("drops a listed job that the hub no longer shows", async () => {
    hub.addJob(phone);
    watch.start();
    await ticks.next();
    hub.refusals.set("job", { status: 404, code: "not_found" });
    ticks.tick();
    await turnsUntil(() => watch.state.jobs.length === 0, "the job to go");
    await ticks.settled();
    expect(ticks.waiting).toBe(0);
    expect(watch.state).toMatchObject({ loaded: true, problem: null });
  });

  it("says when the hub does not answer about a job, and asks for the list when it is told to", async () => {
    const job = hub.addJob(phone);
    watch.start();
    await ticks.next();
    hub.refusals.set("job", { status: 500, code: "internal" });
    ticks.tick();
    await turnsUntil(() => watch.state.problem !== null, "the failure");
    expect(watch.state).toMatchObject({ loaded: true, problem: "failed" });
    expect(statuses()).toEqual(["queued"]);
    await ticks.settled();
    expect(ticks.waiting).toBe(0);

    hub.refusals.clear();
    hub.move(job, "running");
    watch.refresh();
    await ticks.next();
    expect(watch.state.problem).toBeNull();
    expect(statuses()).toEqual(["running"]);
    expect(asked()).toBe(2);
  });

  it("keeps a job that is launched while the hub is being asked", async () => {
    const first = hub.addJob(phone);
    const second = hub.addJob(phone);
    const third = hub.addJob(phone);
    const launched = [await view(second.id), await view(third.id)];
    const ids = (): string[] => watch.state.jobs.map((job) => job.id).sort();
    /** Launches the next job while the hub answers about the first. */
    const launchDuringNextLook = (): void => {
      hub.afterServe = (request) => {
        if (request.path !== `/v1/jobs/${first.id}`) return;
        hub.afterServe = null;
        const next = launched.shift();
        if (next !== undefined) watch.follow(next);
      };
    };
    // The list's first page holds none of them.
    hub.instead.set("jobs", () => bytesResponse(200, new TextEncoder().encode(JSON.stringify({ items: [] }))));
    const followed = await view(first.id);

    // While the list is asked for.
    launchDuringNextLook();
    watch.follow(followed);
    await ticks.next();
    expect(ids()).toEqual([first.id, second.id].sort());

    // While the jobs are followed by their IDs.
    launchDuringNextLook();
    ticks.tick();
    await ticks.next();
    expect(ids()).toEqual([first.id, second.id, third.id].sort());
    expect(asked()).toBe(1);
  });

  it("follows a job that is launched just as the asking ends", async () => {
    // The launch's answer comes right behind the last job's: after the watch saw that nothing is open, and before
    // its asking has ended. However many turns behind it comes, the launched job is asked about.
    for (const turns of [1, 2, 3, 4, 5, 6]) {
      const first = hub.addJob(phone);
      const second = hub.addJob(phone);
      const launched = await view(second.id);
      // The list holds only the first: the second is the one this visit launches.
      const list = JSON.stringify({ items: [hub.jobJson(first)] });
      hub.instead.set("jobs", () => bytesResponse(200, new TextEncoder().encode(list)));
      let launch = true;
      const racing: JobWatch = new JobWatch({ hub: session, wait: ticks.wait }, (state) => {
        if (!launch || state.jobs.find((job) => job.id === first.id)?.status !== "succeeded") return;
        launch = false;
        void (async () => {
          for (let turn = 1; turn < turns; turn++) await null;
          racing.follow(launched);
        })();
      });
      racing.start();
      await ticks.next();

      hub.succeed(first, "Hello.");
      ticks.tick();
      await turnsUntil(() => racing.state.jobs.length === 2, "the launched job in the list");
      await turnsUntil(() => ticks.waiting === 1, `the next asking, for a job launched ${turns} turns behind the answer`);
      hub.move(second, "running");
      ticks.tick();
      await turnsUntil(() => racing.state.jobs.some((job) => job.status === "running"), "the launched job's state");
      racing.stop();
      expect(ticks.waiting).toBe(0);
    }
  });

  it("lists a job that was just launched at once, and follows it even when the hub's list does not hold it", async () => {
    watch.start();
    await turnsUntil(() => watch.state.loaded, "the list");
    await ticks.settled();
    expect(ticks.waiting).toBe(0);

    // The list's first page holds other jobs only.
    const job = hub.addJob(phone);
    hub.instead.set("jobs", () => bytesResponse(200, new TextEncoder().encode(JSON.stringify({ items: [] }))));
    watch.follow(await view(job.id));
    expect(statuses()).toEqual(["queued"]);

    await ticks.next();
    hub.move(job, "running");
    ticks.tick();
    await ticks.next();
    expect(statuses()).toEqual(["running"]);
    expect(hub.requests.at(-1)?.path).toBe(`/v1/jobs/${job.id}`);

    hub.succeed(job, "Hello.");
    ticks.tick();
    await turnsUntil(() => statuses()[0] === "succeeded", "the end of the job");
    await ticks.settled();
    expect(ticks.waiting).toBe(0);
  });

  it("lists a followed job once, with the hub's state of it", async () => {
    const job = hub.addJob(phone);
    const launched = await view(job.id);
    hub.move(job, "running");
    watch.follow(launched);
    expect(statuses()).toEqual(["queued"]);
    await ticks.next();
    expect(watch.state.jobs.map((j) => [j.id, j.status])).toEqual([[job.id, "running"]]);
    // Following it again changes nothing, and does not go back to an older state.
    watch.follow(launched);
    expect(watch.state.jobs.map((j) => [j.id, j.status])).toEqual([[job.id, "running"]]);
  });

  it("drops a followed job that the hub no longer shows", async () => {
    const job = hub.addJob(phone);
    hub.instead.set("jobs", () => bytesResponse(200, new TextEncoder().encode(JSON.stringify({ items: [] }))));
    watch.follow(await view(job.id));
    await ticks.next();
    expect(statuses()).toEqual(["queued"]);
    hub.refusals.set("job", { status: 404, code: "not_found" });
    ticks.tick();
    await turnsUntil(() => watch.state.jobs.length === 0, "the job to go");
    await ticks.settled();
    expect(ticks.waiting).toBe(0);
  });

  it("keeps what it has, and asks again, while the hub cannot be reached", async () => {
    const job = hub.addJob(phone);
    hub.move(job, "running");
    watch.start();
    await ticks.next();

    hub.reachable = false;
    ticks.tick();
    await ticks.next();
    expect(watch.state).toMatchObject({ loaded: true, problem: "hub_unreachable" });
    expect(statuses()).toEqual(["running"]);

    hub.reachable = true;
    hub.succeed(job, "Hello.");
    ticks.tick();
    await turnsUntil(() => watch.state.problem === null, "the hub to answer");
    expect(statuses()).toEqual(["succeeded"]);
    // After a problem, the whole list is asked for again.
    expect(asked()).toBe(2);
  });

  it("asks again by itself before the first answer too", async () => {
    hub.reachable = false;
    watch.start();
    await ticks.next();
    expect(watch.state).toEqual({ jobs: [], loaded: false, problem: "hub_unreachable" });
    hub.reachable = true;
    ticks.tick();
    await turnsUntil(() => watch.state.loaded, "the list");
    expect(watch.state.problem).toBeNull();
  });

  it("does not repeat an asking that the same answer would follow, until it is told to", async () => {
    hub.addJob(phone);
    hub.refusals.set("jobs", { status: 403, code: "forbidden" });
    watch.start();
    await turnsUntil(() => watch.state.problem !== null, "the refusal");
    expect(watch.state).toEqual({ jobs: [], loaded: false, problem: "not_allowed" });
    await ticks.settled();
    expect(ticks.waiting).toBe(0);
    expect(asked()).toBe(1);

    hub.refusals.clear();
    watch.refresh();
    await ticks.next();
    expect(watch.state).toMatchObject({ loaded: true, problem: null });
    expect(statuses()).toEqual(["queued"]);
  });

  it("asks once however often it is started", async () => {
    hub.addJob(phone);
    watch.start();
    watch.start();
    await ticks.next();
    watch.start();
    await ticks.settled();
    expect(asked()).toBe(1);
    expect(ticks.waiting).toBe(1);
  });

  it("says nothing more once it is stopped, and leaves no wait behind", async () => {
    const job = hub.addJob(phone);
    watch.start();
    await ticks.next();
    const before = states.length;
    watch.stop();
    hub.move(job, "running");
    await ticks.settled();
    expect(ticks.waiting).toBe(0);
    expect(states).toHaveLength(before);
    expect(asked()).toBe(1);

    // Stopped while the hub is asked: its answer is not shown.
    watch.start();
    watch.stop();
    await ticks.settled();
    expect(states).toHaveLength(before);
    expect(statuses()).toEqual(["queued"]);
  });
});
