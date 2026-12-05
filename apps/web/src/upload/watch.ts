// SPDX-License-Identifier: Apache-2.0
//
// The device's transcribe jobs, kept up to date from the hub (H2 §9.4): "The job survives the tab: on return the page
// shows its state from `GET /v1/jobs`". The watch asks for the list once, and then follows each job that is not over
// by its ID, every few seconds: one small answer for each, where the list would send every job again, on a phone's
// data. It asks for the list again after a problem, and when it is told to. A job that was launched in this visit is
// listed at once, and stays listed when the list's first page does not hold it.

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
  /** Why the last asking brought no answer; `null` when it brought one. */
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
  /** The next asking is for the whole list: the first one, the one after a problem, and one that was asked for. */
  #listNext = true;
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
    void this.#run(asking);
  }

  /** Stops asking. What is known stays. */
  stop(): void {
    this.#asking?.abort();
    this.#asking = null;
  }

  /** Asks for the whole list now, whatever the last answer was. */
  refresh(): void {
    this.stop();
    this.#listNext = true;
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

  async #run(asking: AbortController): Promise<void> {
    const { signal } = asking;
    try {
      for (;;) {
        if (this.#listNext) await this.#list(signal);
        else await this.#look(signal);
        // Decided in the turn in which the asking ends, with the jobs as they are then: `follow` starts no asking
        // while one runs, so a job that is followed just behind the last answer must be seen here.
        if (signal.aborted || !this.#goesOn()) return;
        await this.#env.wait(POLL_MS, signal);
        if (signal.aborted) return;
      }
    } finally {
      if (this.#asking === asking) this.#asking = null;
    }
  }

  /**
   * Whether to ask again: while a job is not over, and after a problem only when the hub could not be reached (no
   * other asking would be answered differently).
   */
  #goesOn(): boolean {
    const { jobs, problem } = this.#state;
    if (problem !== null) return problem === "hub_unreachable";
    return jobs.some((job) => !isOver(job.status));
  }

  /** The asking brought `problem`: the next one is for the whole list. */
  #failed(problem: ListProblem): void {
    this.#listNext = true;
    this.#set({ ...this.#state, problem });
  }

  /** Asks for the list. */
  async #list(signal: AbortSignal): Promise<void> {
    const listed = await listTranscriptions(this.#env.hub);
    if (signal.aborted) return;
    if (!listed.ok) return this.#failed(listed.problem);
    const jobs = [...listed.jobs];
    for (const [id, last] of [...this.#followed]) {
      const found = jobs.find((job) => job.id === id);
      if (found !== undefined) {
        this.#followed.set(id, found);
        continue;
      }
      const read = await readTranscription(this.#env.hub, id);
      if (signal.aborted) return;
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
    // A job that was launched while the hub was asked is in neither answer.
    for (const [id, last] of this.#followed) {
      if (!jobs.some((job) => job.id === id)) jobs.push(last);
    }
    jobs.sort(newestFirst);
    this.#listNext = false;
    this.#set({ jobs, loaded: true, problem: null });
  }

  /** Asks about each job that is not over, by its ID. */
  async #look(signal: AbortSignal): Promise<void> {
    const open = this.#state.jobs.filter((job) => !isOver(job.status)).map((job) => job.id);
    for (const id of open) {
      const read = await readTranscription(this.#env.hub, id);
      if (signal.aborted) return;
      if (read.ok) {
        if (this.#followed.has(id)) this.#followed.set(id, read.job);
        // Into the list as it is now: a job may have been launched meanwhile.
        this.#set({ ...this.#state, jobs: this.#state.jobs.map((job) => (job.id === id ? read.job : job)) });
      } else if (read.problem === "gone") {
        this.#followed.delete(id);
        this.#set({ ...this.#state, jobs: this.#state.jobs.filter((job) => job.id !== id) });
      } else {
        // What is listed stays as it was last seen.
        return this.#failed(read.problem);
      }
    }
  }
}
