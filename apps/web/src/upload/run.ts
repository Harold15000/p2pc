// SPDX-License-Identifier: Apache-2.0
//
// One transcription, from the file the user picked to its job (H2 §9.4): hash the file, make sure the hub has its
// blob, launch the template with it. The page shows the states; the job is then followed from the hub's job list
// (watch.ts), so it does not depend on this page staying open.
//
// Trying again goes on from the step that failed: the file is hashed once (again only if it changed or could not be
// read), an upload always starts from zero (O-11), and the launch keeps its idempotency key, so a launch whose
// answer was lost is not made twice.

import { type BlobHubApi, type BlobSource, type UploadProblem, digestOf, uploadBlob } from "./blob";
import { type LaunchProblem, type TranscribeTemplate, type Transcription, launchTranscription } from "./transcribe";

export interface RunEnv {
  hub: BlobHubApi;
  subtle: Pick<SubtleCrypto, "digest">;
  /** A new idempotency key for a launch: 1-255 printable ASCII characters, not guessable from another. */
  newKey(): string;
  /** The size of a piece of the upload; tests use small ones. */
  pieceBytes?: number;
}

export type RunProblem =
  /** The file has no bytes. */
  | "empty"
  | Exclude<UploadProblem, "cancelled">
  | Exclude<LaunchProblem, "unknown_blob">;

export type RunState =
  /** Reading the file for its hash. */
  | { kind: "reading" }
  /** Asking the hub whether it has the blob. */
  | { kind: "asking" }
  | { kind: "uploading"; sent: number; total: number }
  | { kind: "launching" }
  | { kind: "launched"; job: Transcription }
  /** `retry`: `run()` may be called again. `detail`: the hub's own sentence about a daily limit. */
  | { kind: "failed"; problem: RunProblem; retry: boolean; detail: string | null }
  | { kind: "cancelled" };

/** The problems after which the same run can succeed: the others need another file, another device or the owner. */
const RETRY: ReadonlySet<RunProblem> = new Set<RunProblem>([
  "unreadable",
  "changed",
  "quota",
  "too_many_uploads",
  "too_slow",
  "broken",
  "hub_unreachable",
  "unavailable",
  "failed",
]);

export class TranscribeRun {
  readonly #env: RunEnv;
  readonly #template: TranscribeTemplate;
  readonly #file: BlobSource;
  readonly #choices: Readonly<Record<string, string>>;
  readonly #onState: (state: RunState) => void;
  readonly #abort = new AbortController();
  #state: RunState = { kind: "reading" };
  #running = false;
  /** The file's digest, once it is hashed. */
  #sha256: string | null = null;
  /** The hub said that it has the blob. */
  #stored = false;
  /** The launch's idempotency key, made when the launch is first sent. */
  #key: string | null = null;

  constructor(
    env: RunEnv,
    template: TranscribeTemplate,
    file: BlobSource,
    choices: Readonly<Record<string, string>>,
    onState: (state: RunState) => void,
  ) {
    this.#env = env;
    this.#template = template;
    this.#file = file;
    this.#choices = { ...choices };
    this.#onState = onState;
  }

  get state(): RunState {
    return this.#state;
  }

  #set(state: RunState): RunState {
    // A run that was given up says nothing more.
    if (this.#state.kind === "cancelled") return this.#state;
    this.#state = state;
    this.#onState(state);
    return state;
  }

  #fail(problem: RunProblem, detail: string | null = null): RunState {
    return this.#set({ kind: "failed", problem, retry: RETRY.has(problem), detail });
  }

  /** Starts the run, or tries again after a failure that allows it. Resolves with the state it ends in. */
  async run(): Promise<RunState> {
    const { kind } = this.#state;
    if (this.#running || kind === "launched" || kind === "cancelled") return this.#state;
    if (this.#state.kind === "failed" && !this.#state.retry) return this.#state;
    this.#running = true;
    try {
      return await this.#steps();
    } finally {
      this.#running = false;
    }
  }

  /**
   * Gives the run up: an upload under way stops. A launch that is already on its way may still create its job, which
   * the hub's job list then shows.
   */
  cancel(): void {
    this.#abort.abort();
    if (this.#state.kind !== "launched") this.#set({ kind: "cancelled" });
  }

  async #steps(): Promise<RunState> {
    const { signal } = this.#abort;
    if (this.#file.size === 0) return this.#fail("empty");
    if (this.#sha256 === null) {
      this.#set({ kind: "reading" });
      const hashed = await digestOf(this.#file, this.#env.subtle);
      if (signal.aborted) return this.#state;
      if (!hashed.ok) return this.#fail(hashed.problem);
      this.#sha256 = hashed.sha256;
    }
    const sha256 = this.#sha256;
    // Twice at most: once more when the hub's blob went between its answer and the launch.
    for (let round = 0; ; round++) {
      if (!this.#stored) {
        this.#set({ kind: "asking" });
        const uploaded = await uploadBlob(this.#env.hub, this.#file, sha256, {
          signal,
          ...(this.#env.pieceBytes === undefined ? {} : { pieceBytes: this.#env.pieceBytes }),
          onProgress: (sent, total) => void this.#set({ kind: "uploading", sent, total }),
        });
        if (signal.aborted) return this.#state;
        if (!uploaded.ok) {
          if (uploaded.problem === "cancelled") return this.#state;
          // What the hub read, or what could be read, is not what was hashed: the next try hashes what is there.
          if (uploaded.problem === "changed" || uploaded.problem === "unreadable") this.#sha256 = null;
          return this.#fail(uploaded.problem);
        }
        this.#stored = true;
      }
      this.#set({ kind: "launching" });
      this.#key ??= this.#env.newKey();
      const launched = await launchTranscription(this.#env.hub, this.#template, {
        sha256,
        choices: this.#choices,
        key: this.#key,
      });
      if (signal.aborted) return this.#state;
      if (launched.ok) return this.#set({ kind: "launched", job: launched.job });
      if (launched.problem !== "unknown_blob") return this.#fail(launched.problem, launched.detail);
      // A blob that no job uses goes after 24 hours (§7.5), and the hub may have had it only until now.
      this.#stored = false;
      if (round > 0) return this.#fail("failed");
    }
  }
}
