// SPDX-License-Identifier: Apache-2.0
//
// `/transcribe` (H2 §9.2, §9.4): upload, launch, follow, read the transcript. The user picks an audio file; the page
// hashes it, asks the hub for its blob, uploads it if the hub does not have it (a progress bar, and a warning above
// 200 MiB, §7.5), launches the `transcribe` template and follows the job. The job survives the tab: the page lists
// the device's transcribe jobs from `GET /v1/jobs` whenever it is opened. A finished job's transcript comes from the
// H1 outputs endpoint, and the page shows the text and offers download and the system share sheet.
//
// Everything the hub and the file say (the template's description, a job's reason, the transcript, a file's name) is
// text on this page, never markup. An upload belongs to the page: leaving it gives the upload up, and the page says
// so while it uploads. Nothing of a transcription is kept in this browser.

import type { JSX } from "preact";
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "preact/hooks";

import { SessionBlocked } from "../hub/session";
import type { PageDef, PageProps } from "../shell/pages";
import { type BlobHubApi, type BlobSource, isLargeUpload, maxBlobBytes } from "../upload/blob";
import {
  JOB_SURVIVES,
  LARGE_UPLOAD_WARNING,
  STAY_ON_PAGE,
  choiceLabel,
  formatBytes,
  listMessage,
  outputMessage,
  runMessage,
  statusSentence,
  statusWord,
  templateMessage,
} from "../upload/messages";
import { type RunProblem, type RunState, TranscribeRun } from "../upload/run";
import {
  type OutputName,
  type OutputProblem,
  type TemplateOutcome,
  type TemplateProblem,
  type TranscribeTemplate,
  type Transcription,
  isOver,
  loadTemplate,
  readOutput,
} from "../upload/transcribe";
import { JobWatch, type WatchState } from "../upload/watch";

/**
 * What transcription does, in one plain sentence: the home page's card and the top of this page. The template's own
 * description (the model, its timings, the time limit) is for those who want it, under "Details" on this page.
 */
export const TRANSCRIBE_IN_A_SENTENCE = "Turn a recording into text, on your own computers.";

/** What the page needs of the browser. Tests give their own. */
export interface TranscribeServices {
  /** WebCrypto: the file's SHA-256 (§9.4) and the launch's idempotency key. */
  crypto: Pick<Crypto, "getRandomValues" | "subtle">;
  /** Resolves after `ms` milliseconds, or at once when `signal` aborts. */
  wait(ms: number, signal: AbortSignal): Promise<void>;
  /** Hands a file to the browser as a download. */
  save(name: string, bytes: Uint8Array, type: string): void;
  /** The system share sheet; `null` where the browser has none. */
  share: ((data: { title: string; text: string }) => Promise<void>) | null;
  /** How a time reads, from milliseconds since the epoch. */
  formatTime(ms: number): string;
  /** The size of a piece of the upload; tests use small ones. */
  pieceBytes?: number;
}

/** The most of a transcript that the page shows: a recording of many hours stays far below it. */
const SHOWN_LIMIT = 2 * 1024 * 1024;
/** The most of a file that the page hands to the browser as a download. */
const DOWNLOAD_LIMIT = 64 * 1024 * 1024;

const FILE_TYPES: Record<OutputName, string> = {
  "transcript.txt": "text/plain;charset=utf-8",
  "transcript.srt": "application/x-subrip",
  "transcript.vtt": "text/vtt",
};

/** After these, the session's own state may have changed: the shell asks the hub again and says what it finds. */
const SESSION_PROBLEMS: ReadonlySet<RunProblem> = new Set<RunProblem>(["hub_unreachable", "blocked", "broken", "failed"]);
/** The template problems that asking the hub again can end. */
const TEMPLATE_RETRY: ReadonlySet<TemplateProblem> = new Set<TemplateProblem>(["hub_unreachable", "no_bundle", "failed"]);
/** The same, by itself, as soon as the hub is there again. */
const TEMPLATE_WAITS: ReadonlySet<TemplateProblem> = new Set<TemplateProblem>(["hub_unreachable", "blocked"]);
const OUTPUT_RETRY: ReadonlySet<OutputProblem> = new Set<OutputProblem>(["hub_unreachable", "failed"]);

/** The file the user picked; a `File` is one. */
interface PickedFile extends BlobSource {
  readonly name: string;
}

interface Loaded {
  template: TemplateOutcome;
  /** The hub's `max_blob_mb` in bytes; `null` when the hub does not say. */
  maxBytes: number | null;
}

type Step =
  | { kind: "form" }
  /** A file on its way to its job. */
  | { kind: "running"; name: string; state: RunState }
  /** One job, opened. */
  | { kind: "job"; id: string };

function newKey(crypto: Pick<Crypto, "getRandomValues">): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function TranscribePage({ app, services }: PageProps & { services: TranscribeServices }): JSX.Element {
  const latest = useRef(app);
  latest.current = app;
  const hub = useMemo<BlobHubApi>(() => {
    const session = (): NonNullable<PageProps["app"]["session"]> => {
      const current = latest.current.session;
      if (current === null) {
        // A paired device whose session could not start shows as offline; asking again starts it.
        void latest.current.refresh();
        throw new SessionBlocked("offline");
      }
      return current;
    };
    return {
      request: async (request) => session().request(request),
      upload: async (request) => session().upload(request),
    };
  }, []);

  const [loaded, setLoaded] = useState<Loaded | null>(null);
  const [step, setStep] = useState<Step>({ kind: "form" });
  const [list, setList] = useState<WatchState>({ jobs: [], loaded: false, problem: null });
  const watch = useMemo(() => new JobWatch({ hub, wait: services.wait }, setList), []);
  const run = useRef<TranscribeRun | null>(null);
  /** The names of the files whose jobs were launched in this visit, by job: the hub does not know them. */
  const names = useRef(new Map<string, string>());
  /** The opened job as the list showed it last: it may leave the list. */
  const opened = useRef<Transcription | null>(null);
  const loads = useRef(0);
  const shown = useRef(true);
  const known = useRef<Loaded | null>(null);
  known.current = loaded;

  /** Asks the hub for its template and for the largest file it takes. */
  const load = (): void => {
    const mine = ++loads.current;
    setLoaded(null);
    void Promise.all([loadTemplate(hub), maxBlobBytes(hub)]).then(([outcome, maxBytes]) => {
      // Only the answer to the last asking counts.
      if (shown.current && loads.current === mine) setLoaded({ template: outcome, maxBytes });
    });
  };

  /** Ends the run that is under way, if any: its upload stops. */
  const giveUp = (): void => {
    const current = run.current;
    run.current = null;
    current?.cancel();
  };

  useEffect(() => {
    load();
    watch.start();
  }, []);

  // Leaving the page ends its upload at once: a layout effect's cleanup runs as the page goes, where a passive
  // effect's would run only after the next page is painted.
  useLayoutEffect(
    () => () => {
      shown.current = false;
      watch.stop();
      giveUp();
    },
    [],
  );

  // The hub is there again: what could not be asked before is asked now.
  const online = app.state?.kind === "online";
  useEffect(() => {
    if (!online) return;
    const answer = known.current?.template;
    if (answer !== undefined && !answer.ok && TEMPLATE_WAITS.has(answer.problem)) load();
    if (watch.state.problem !== null) watch.refresh();
  }, [online]);

  const begin = (using: TranscribeTemplate, file: PickedFile, choices: Readonly<Record<string, string>>): void => {
    const started: TranscribeRun = new TranscribeRun(
      {
        hub,
        subtle: services.crypto.subtle,
        newKey: () => newKey(services.crypto),
        ...(services.pieceBytes === undefined ? {} : { pieceBytes: services.pieceBytes }),
      },
      using,
      file,
      choices,
      (state) => {
        // A run that was given up says nothing more.
        if (run.current !== started || state.kind === "cancelled") return;
        if (state.kind === "launched") {
          run.current = null;
          names.current.set(state.job.id, file.name);
          opened.current = state.job;
          watch.follow(state.job);
          setStep({ kind: "job", id: state.job.id });
          return;
        }
        setStep({ kind: "running", name: file.name, state });
        if (state.kind === "failed" && SESSION_PROBLEMS.has(state.problem)) void latest.current.refresh();
      },
    );
    run.current = started;
    setStep({ kind: "running", name: file.name, state: started.state });
    void started.run();
  };

  const toForm = (): void => {
    giveUp();
    setStep({ kind: "form" });
  };

  let top: JSX.Element;
  if (step.kind === "running") {
    top = (
      <Running name={step.name} state={step.state} onCancel={toForm} onRetry={() => void run.current?.run()} />
    );
  } else if (step.kind === "job") {
    const listed = list.jobs.find((candidate) => candidate.id === step.id);
    if (listed !== undefined) opened.current = listed;
    const job = opened.current?.id === step.id ? opened.current : undefined;
    // A job that has left the list is shown as it ended: its transcript is still its own. One that had not ended
    // is gone from the hub, and what the page knew of it is no longer so.
    top =
      job === undefined || (listed === undefined && !isOver(job.status)) ? (
        <Gone onAnother={toForm} />
      ) : (
        <JobDetail
          key={job.id}
          job={job}
          name={names.current.get(job.id) ?? null}
          hub={hub}
          services={services}
          onAnother={toForm}
        />
      );
  } else if (loaded === null) {
    top = (
      <p class="muted" role="status">
        Asking your hub...
      </p>
    );
  } else if (!loaded.template.ok) {
    top = (
      <div>
        <p class="error" role="alert">
          {templateMessage(loaded.template.problem)}
        </p>
        {TEMPLATE_RETRY.has(loaded.template.problem) && (
          <button type="button" onClick={load}>
            Try again
          </button>
        )}
      </div>
    );
  } else {
    const using = loaded.template.template;
    top = <Form template={using} maxBytes={loaded.maxBytes} onStart={(file, choices) => begin(using, file, choices)} />;
  }

  return (
    <section>
      <h1>Transcribe</h1>
      {top}
      <JobList
        list={list}
        opened={step.kind === "job" ? step.id : null}
        // Not while a file is on its way: opening a job would take the page away from the upload.
        canOpen={step.kind !== "running" || step.state.kind === "failed"}
        formatTime={services.formatTime}
        onOpen={(job) => {
          giveUp();
          setStep({ kind: "job", id: job.id });
        }}
        onRetry={() => watch.refresh()}
      />
    </section>
  );
}

function Form(props: {
  template: TranscribeTemplate;
  maxBytes: number | null;
  onStart(file: PickedFile, choices: Readonly<Record<string, string>>): void;
}): JSX.Element {
  const { template, maxBytes } = props;
  const [file, setFile] = useState<PickedFile | null>(null);
  const [choices, setChoices] = useState<Record<string, string>>(() =>
    Object.fromEntries(template.choices.map((choice) => [choice.name, choice.initial])),
  );
  // What the handlers read: the values as they are now, also between an input and the next rendering.
  const now = useRef({ file, choices });
  now.current = { file, choices };
  const empty = file !== null && file.size === 0;
  // Refused here, before the file is read: the hub would refuse it before it reads the body (§7.5).
  const tooLarge = (picked: PickedFile): boolean => maxBytes !== null && picked.size > maxBytes;
  const usable = (picked: PickedFile | null): picked is PickedFile =>
    picked !== null && picked.size > 0 && !tooLarge(picked);
  const pick = (picked: PickedFile | null): void => {
    now.current = { ...now.current, file: picked };
    setFile(picked);
  };
  const choose = (name: string, value: string): void => {
    const chosen = { ...now.current.choices, [name]: value };
    now.current = { ...now.current, choices: chosen };
    setChoices(chosen);
  };
  const start = (): void => {
    const { file: picked, choices: chosen } = now.current;
    if (usable(picked)) props.onStart(picked, chosen);
  };
  return (
    <div>
      <p>{TRANSCRIBE_IN_A_SENTENCE}</p>
      {template.description !== "" && (
        <details>
          <summary>Details</summary>
          <p>{template.description}</p>
        </details>
      )}
      <div class="field">
        <label for="transcribe-file">Audio file</label>
        <input
          id="transcribe-file"
          type="file"
          accept="audio/*"
          onChange={(event) => pick(event.currentTarget.files?.[0] ?? null)}
        />
      </div>
      {file !== null && (
        <p class="muted">
          {file.name} ({formatBytes(file.size)})
        </p>
      )}
      {empty && (
        <p class="error" role="alert">
          This file is empty.
        </p>
      )}
      {file !== null && tooLarge(file) && maxBytes !== null && (
        <p class="error" role="alert">
          This file is larger than your hub accepts ({formatBytes(maxBytes)}).
        </p>
      )}
      {usable(file) && isLargeUpload(file.size) && <p class="warning">{LARGE_UPLOAD_WARNING}</p>}
      {template.choices.map((choice, index) => (
        <div class="field" key={choice.name}>
          <label for={`transcribe-choice-${index}`}>{choice.label}</label>
          <select
            id={`transcribe-choice-${index}`}
            value={choices[choice.name]}
            onChange={(event) => choose(choice.name, event.currentTarget.value)}
          >
            {choice.values.map((value) => (
              <option key={value} value={value}>
                {choiceLabel(choice.name, value)}
              </option>
            ))}
          </select>
        </div>
      ))}
      <div class="row">
        <button type="button" class="primary" disabled={!usable(file)} onClick={start}>
          Transcribe
        </button>
      </div>
      {template.downloadMb > 0 && (
        <p class="muted">
          The first transcription on a PC first downloads about {template.downloadMb} MiB to that PC.
        </p>
      )}
      {template.licenses.length > 0 && (
        <div class="muted">
          <p>Licenses of what it runs:</p>
          <ul>
            {template.licenses.map((license, index) => (
              <li key={index}>{license}</li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

function Running(props: { name: string; state: RunState; onCancel(): void; onRetry(): void }): JSX.Element | null {
  const { state } = props;
  const cancel = (
    <button type="button" onClick={props.onCancel}>
      Cancel
    </button>
  );
  switch (state.kind) {
    case "reading":
      return (
        <div>
          <p class="muted" role="status">
            Reading {props.name}...
          </p>
          {cancel}
        </div>
      );
    case "asking":
      return (
        <div>
          <p class="muted" role="status">
            Asking your hub whether it has this file...
          </p>
          {cancel}
        </div>
      );
    case "uploading":
      return (
        <div>
          <p>
            Uploading {props.name}: {formatBytes(state.sent)} of {formatBytes(state.total)}
          </p>
          <progress aria-label="Upload" max={state.total} value={state.sent} />
          <p class="muted">{STAY_ON_PAGE}</p>
          {cancel}
        </div>
      );
    case "launching":
      return (
        <p class="muted" role="status">
          Starting the transcription...
        </p>
      );
    case "failed":
      return (
        <div>
          <p class="error" role="alert">
            {runMessage(state.problem)}
          </p>
          {state.detail !== null && <p class="muted">Your hub says: {state.detail}</p>}
          <div class="row">
            {state.retry && (
              <button type="button" class="primary" onClick={props.onRetry}>
                Try again
              </button>
            )}
            <button type="button" onClick={props.onCancel}>
              Choose another file
            </button>
          </div>
        </div>
      );
    case "launched":
    case "cancelled":
      // The page has moved on.
      return null;
  }
}

function Gone({ onAnother }: { onAnother(): void }): JSX.Element {
  return (
    <div>
      <p class="muted" role="status">
        Your hub no longer lists this transcription.
      </p>
      <div class="row">
        <button type="button" onClick={onAnother}>
          Transcribe another file
        </button>
      </div>
    </div>
  );
}

type Transcript =
  | { kind: "none" }
  | { kind: "loading" }
  | { kind: "text"; bytes: Uint8Array; text: string }
  | { kind: "problem"; problem: OutputProblem };

function JobDetail(props: {
  job: Transcription;
  /** The name of the file, when the job was launched in this visit. */
  name: string | null;
  hub: BlobHubApi;
  services: TranscribeServices;
  onAnother(): void;
}): JSX.Element {
  const { job, hub, services } = props;
  const [transcript, setTranscript] = useState<Transcript>({ kind: "none" });
  /** The file that is being fetched for a download. */
  const [fetching, setFetching] = useState<OutputName | null>(null);
  const [note, setNote] = useState<string | null>(null);
  const shown = useRef(true);
  const done = job.status === "succeeded";

  const fetchText = (): void => {
    setTranscript({ kind: "loading" });
    void readOutput(hub, job.id, "transcript.txt", SHOWN_LIMIT).then((read) => {
      if (!shown.current) return;
      setTranscript(
        read.ok
          ? { kind: "text", bytes: read.bytes, text: new TextDecoder().decode(read.bytes) }
          : { kind: "problem", problem: read.problem },
      );
    });
  };

  // As the page goes, not after the next one is painted: a file that arrives later is not handed to the browser.
  useLayoutEffect(
    () => () => {
      shown.current = false;
    },
    [],
  );

  useEffect(() => {
    if (done) fetchText();
  }, [done]);

  const download = (name: OutputName): void => {
    setNote(null);
    if (name === "transcript.txt" && transcript.kind === "text") {
      services.save(name, transcript.bytes, FILE_TYPES[name]);
      return;
    }
    setFetching(name);
    void readOutput(hub, job.id, name, DOWNLOAD_LIMIT).then((read) => {
      if (!shown.current) return;
      setFetching(null);
      if (read.ok) services.save(name, read.bytes, FILE_TYPES[name]);
      else setNote(read.problem === "too_long" ? "This file is too large to download here." : outputMessage(read.problem));
    });
  };

  const share = (): void => {
    if (services.share === null || transcript.kind !== "text") return;
    setNote(null);
    services.share({ title: "Transcript", text: transcript.text }).catch((error: unknown) => {
      // Closing the share sheet is not a failure.
      if ((error as { name?: unknown } | null)?.name === "AbortError") return;
      if (shown.current) setNote("The share sheet could not be opened.");
    });
  };

  return (
    <div>
      <h2>
        {props.name === null
          ? `Transcription from ${services.formatTime(job.createdAt)}`
          : `Transcription of ${props.name}`}
      </h2>
      <p role="status">{statusSentence(job)}</p>
      {job.reason !== null && <p class="muted">Your hub says: {job.reason}</p>}
      {job.error !== null && <p class="muted">Your hub says: {job.error}</p>}
      {!isOver(job.status) && <p class="muted">{JOB_SURVIVES}</p>}
      {done && transcript.kind === "loading" && (
        <p class="muted" role="status">
          Fetching the transcript...
        </p>
      )}
      {done && transcript.kind === "text" && <pre class="transcript">{transcript.text}</pre>}
      {done && transcript.kind === "problem" && (
        <div>
          <p class="error" role="alert">
            {outputMessage(transcript.problem)}
          </p>
          {OUTPUT_RETRY.has(transcript.problem) && (
            <button type="button" onClick={fetchText}>
              Try again
            </button>
          )}
        </div>
      )}
      {done && (transcript.kind === "text" || transcript.kind === "problem") && (
        <div class="row">
          <button type="button" disabled={fetching !== null} onClick={() => download("transcript.txt")}>
            Download text
          </button>
          <button type="button" disabled={fetching !== null} onClick={() => download("transcript.srt")}>
            Download subtitles (SRT)
          </button>
          <button type="button" disabled={fetching !== null} onClick={() => download("transcript.vtt")}>
            Download subtitles (VTT)
          </button>
          {services.share !== null && transcript.kind === "text" && (
            <button type="button" onClick={share}>
              Share
            </button>
          )}
        </div>
      )}
      {note !== null && (
        <p class="error" role="alert">
          {note}
        </p>
      )}
      <div class="row">
        <button type="button" onClick={props.onAnother}>
          Transcribe another file
        </button>
      </div>
    </div>
  );
}

function JobList(props: {
  list: WatchState;
  /** The job that is open, if one is. */
  opened: string | null;
  canOpen: boolean;
  formatTime(ms: number): string;
  onOpen(job: Transcription): void;
  onRetry(): void;
}): JSX.Element {
  const { list } = props;
  return (
    <div>
      <h2>Your transcriptions</h2>
      {list.problem !== null && (
        <div class="jobs-problem">
          <p class="muted" role="status">
            {listMessage(list.problem)}
          </p>
          {list.problem === "failed" && (
            <button type="button" onClick={props.onRetry}>
              Try again
            </button>
          )}
        </div>
      )}
      {!list.loaded && list.problem === null && (
        <p class="muted" role="status">
          Asking your hub...
        </p>
      )}
      {list.loaded && list.jobs.length === 0 && <p class="muted">No transcriptions yet.</p>}
      {list.jobs.length > 0 && (
        <ul class="transcriptions">
          {list.jobs.map((job) => (
            <li key={job.id} aria-current={job.id === props.opened ? "true" : undefined}>
              <time dateTime={new Date(job.createdAt).toISOString()}>{props.formatTime(job.createdAt)}</time>
              <span class="job-state">{statusWord(job.status)}</span>
              <button
                type="button"
                aria-label={`Open the transcription from ${props.formatTime(job.createdAt)}`}
                disabled={!props.canOpen}
                onClick={() => props.onOpen(job)}
              >
                Open
              </button>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

/** The browser's own services. Made when the page is first shown: importing this module touches no browser API. */
export function browserServices(): TranscribeServices {
  let lastDownload: string | null = null;
  // One for the page: every row of the list is formatted with it, at every look.
  const times = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });
  return {
    crypto: globalThis.crypto,
    wait: (ms, signal) =>
      new Promise((resolve) => {
        if (signal.aborted) {
          resolve();
          return;
        }
        const done = (): void => {
          clearTimeout(timer);
          signal.removeEventListener("abort", done);
          resolve();
        };
        const timer = setTimeout(done, ms);
        signal.addEventListener("abort", done);
      }),
    save(name, bytes, type) {
      // The address of the download before this one is freed now, and this one's with the next or with the page: the
      // browser reads a download after the click, so its address is not freed at once.
      if (lastDownload !== null) URL.revokeObjectURL(lastDownload);
      const address = URL.createObjectURL(new Blob([bytes.slice().buffer], { type }));
      lastDownload = address;
      const link = document.createElement("a");
      link.href = address;
      link.download = name;
      link.hidden = true;
      document.body.append(link);
      link.click();
      link.remove();
    },
    // An async function: a share sheet that throws is one that rejects.
    share: typeof navigator.share === "function" ? async (data) => navigator.share(data) : null,
    formatTime: (ms) => times.format(ms),
  };
}

/** The page, with the browser services it uses. */
export function transcribePage(services?: TranscribeServices): PageDef {
  let used = services ?? null;
  const component = (props: PageProps): JSX.Element => {
    used ??= browserServices();
    return <TranscribePage app={props.app} services={used} />;
  };
  // Between the chat (10) and the jobs (30), as in the table of H2 §9.2.
  return { path: "/transcribe", title: "Transcribe", nav: 20, component };
}

export const page: PageDef = transcribePage();
