// SPDX-License-Identifier: Apache-2.0
//
// The device's transcribe jobs, kept up to date from the hub (H2 §9.4): "The job survives the tab: on return the page
// shows its state from `GET /v1/jobs`". The watch asks for the list, and asks again every few seconds while a job in
// it is not over. A job that was launched in this visit is listed at once and followed by its ID too, for the case
// that the list's first page does not hold it.

import {
  type HubApi,
  type ListProblem,
  type Transcription,
  isOver,
  listTranscriptions,
  readTranscription,
} from "./transcribe";

/** How long the watch waits before it asks again, while a job is not over. */
export const POLL_MS = 3000;

export interface WatchEnv {
  hub: HubApi;
  /** Resolves after `ms` milliseconds, or at once when `signal` aborts. */
  wait(ms: number, signal: AbortSignal): Promise<void>;
}

export interface WatchState {
  /** The transcribe jobs, newest first. */
  jobs: Transcription[];
  /** The hub has answered at least once. */
  loaded: boolean;
  /** Why the last asking brought no list; `null` when it brought one. */
  problem: ListProblem | null;
}

function newestFirst(a: Transcription, b: Transcription): number {
  if (a.createdAt !== b.createdAt) return b.createdAt - a.createdAt;
  return a.id < b.id ? 1 : -1;
}

export class JobWatch {
  readonly #env: WatchEnv;
  readonly #onState: (state: WatchState) => void;
  #state: WatchState = { jobs: [], loaded: false, problem: null };
  /** The asking that runs, if one does. */
  #asking: AbortController | null = null;
  /** The jobs launched in this visit, by ID, as they were last seen. */
  readonly #followed = new Map<string, Transcription>();

  constructor(env: WatchEnv, onState: (state: WatchState) => void) {
    this.#env = env;
    this.#onState = onState;
  }

  get state(): WatchState {
    return this.#state;
  }

  #set(state: WatchState): void {
    this.#state = state;
    this.#onState(state);
  }

  /** Asks the hub for the jobs, and keeps asking while one of them is not over. */
  start(): void {
    if (this.#asking !== null) return;
    const asking = new AbortController();
    this.#asking = asking;
    void this.#run(asking.signal).finally(() => {
      if (this.#asking === asking) this.#asking = null;
    });
  }

  /** Stops asking. What is known stays. */
  stop(): void {
    this.#asking?.abort();
    this.#asking = null;
  }

  /** Asks now, whatever the last answer was. */
  refresh(): void {
    this.stop();
    this.start();
  }

  /** Lists a job that was just launched, and follows it. */
  follow(job: Transcription): void {
    if (!this.#followed.has(job.id)) this.#followed.set(job.id, job);
    if (!this.#state.jobs.some((other) => other.id === job.id)) {
      this.#set({ ...this.#state, jobs: [...this.#state.jobs, job].sort(newestFirst) });
    }
    this.start();
  }

  async #run(signal: AbortSignal): Promise<void> {
    for (;;) {
      const again = await this.#ask(signal);
      if (signal.aborted || !again) return;
      await this.#env.wait(POLL_MS, signal);
      if (signal.aborted) return;
    }
  }

  /** Asks once. Resolves with whether to ask again. */
  async #ask(signal: AbortSignal): Promise<boolean> {
    const listed = await listTranscriptions(this.#env.hub);
    if (signal.aborted) return false;
    if (!listed.ok) {
      this.#set({ ...this.#state, problem: listed.problem });
      // Only a hub that could not be reached may answer differently when it is asked again.
      return listed.problem === "hub_unreachable";
    }
    const jobs = [...listed.jobs];
    for (const [id, last] of [...this.#followed]) {
      const found = jobs.find((job) => job.id === id);
      if (found !== undefined) {
        this.#followed.set(id, found);
        continue;
      }
      const read = await readTranscription(this.#env.hub, id);
      if (signal.aborted) return false;
      if (read.ok) {
        this.#followed.set(id, read.job);
        jobs.push(read.job);
      } else if (read.problem === "gone") {
        this.#followed.delete(id);
      } else {
        // Not known now: it stays as it was last seen.
        jobs.push(last);
      }
    }
    jobs.sort(newestFirst);
    this.#set({ jobs, loaded: true, problem: null });
    return jobs.some((job) => !isOver(job.status));
  }
}
