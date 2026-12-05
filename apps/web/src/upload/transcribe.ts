// SPDX-License-Identifier: Apache-2.0
//
// The hub's API as the transcribe page uses it (H2 §9.4): the `transcribe` template of `GET /v1/templates` and its
// launch (§7.6), the device's transcribe jobs from `GET /v1/jobs` (with the default profile, the template view of
// §5.5: the ones this device launched), and the transcript from the H1 outputs endpoint.
//
// Everything the hub answers is data. An answer is read up to a limit; an entry whose shape is not the API's is left
// out; an ID or a file name goes into a path only when it is exactly one.

import { DeviceError, type HttpRequest, type HttpResponse } from "../transport/types";
import { type Json, type Unanswered, isObject, problemOf, readJson, unanswered } from "./api";

/** The template this page launches (H2 §7.6 "Templates shipped with the beta"). */
export const TRANSCRIBE = "transcribe";

/** What these calls need of the hub session (`HubSession`). */
export interface HubApi {
  request(request: HttpRequest): Promise<HttpResponse>;
}

const TEMPLATES_LIMIT = 1024 * 1024;
const JOB_LIMIT = 1024 * 1024;
/** A page of 100 jobs with their specs. */
const JOBS_LIMIT = 8 * 1024 * 1024;
const TEXT_LIMIT = 500;
const DESCRIPTION_LIMIT = 2000;
/**
 * How large a template this page takes: several times what the checker of the hub's bundle allows
 * (scripts/templates-bundle: 16 parameters, 32 values, words of 64 bytes, 8 licenses), and little enough to show.
 */
const MAX_PARAMS = 64;
const MAX_VALUES = 256;
/** The length of a parameter's name and of a value of a choice: both go back to the hub as they are. */
const MAX_WORD = 128;
const MAX_LICENSES = 32;

const DIGEST = /^[0-9a-f]{64}$/;
/** `job_` and a canonical ULID (p2pc-proto `ids`). */
const JOB_ID = /^job_[0-9A-HJKMNP-TV-Z]{26}$/;
/** H1 §7 `idempotency_key`: 1-255 printable ASCII characters without spaces. */
const KEY = /^[\x21-\x7e]{1,255}$/;

/** A parameter of the template that the user chooses: one of its `enum` parameters. */
export interface Choice {
  name: string;
  label: string;
  values: string[];
  /** The template's default, or its first value. */
  initial: string;
}

/** The `transcribe` template, as far as the page shows it and launches it. */
export interface TranscribeTemplate {
  description: string;
  /** The image and model licenses, shown in the UI (§7.6). */
  licenses: string[];
  /** The estimate of the first-run download in MiB, shown before launch (§7.6); 0 when the hub gives none. */
  downloadMb: number;
  /** The name of its `blob` parameter: the recording. */
  audio: string;
  choices: Choice[];
}

export type TemplateProblem =
  /** The hub may serve no template bundle now (`bundle_error`, §7.6 "What it serves"). */
  | "no_bundle"
  /** The hub's bundle has no `transcribe` template. */
  | "no_template"
  /** The hub's `transcribe` template is not one this copy of the web app can launch. */
  | "unsupported"
  /** This device may not list templates (`403`: it has neither `templates:launch` nor `jobs:read`). */
  | "not_allowed"
  | Unanswered;

export type TemplateOutcome = { ok: true; template: TranscribeTemplate } | { ok: false; problem: TemplateProblem };

function words(value: unknown): string | null {
  return typeof value === "string" && value.trim() !== "" ? value : null;
}

/** Words that are shown, cut to what a page holds. */
function shortText(value: unknown): string | null {
  return words(value)?.slice(0, TEXT_LIMIT) ?? null;
}

/** Words that are used as they are, or not at all. */
function word(value: unknown): string | null {
  const text = words(value);
  return text !== null && text.length <= MAX_WORD ? text : null;
}

/** The template in an entry of the list, or `null` when this page could not launch it. */
function templateOf(entry: Json): TranscribeTemplate | null {
  if (entry.ui !== "transcribe" || !Array.isArray(entry.params) || entry.params.length > MAX_PARAMS) return null;
  let audio: string | null = null;
  const choices: Choice[] = [];
  const names = new Set<string>();
  for (const param of entry.params as unknown[]) {
    if (!isObject(param)) return null;
    const name = word(param.name);
    if (name === null || names.has(name)) return null;
    names.add(name);
    if (param.type === "blob") {
      // One recording per transcription.
      if (audio !== null) return null;
      audio = name;
    } else if (param.type === "enum") {
      const values = param.values;
      if (!Array.isArray(values) || values.length === 0 || values.length > MAX_VALUES) return null;
      const listed: string[] = [];
      for (const value of values as unknown[]) {
        const one = word(value);
        if (one === null) return null;
        listed.push(one);
      }
      const initial = typeof param.default === "string" && listed.includes(param.default) ? param.default : listed[0];
      choices.push({ name, label: shortText(param.label) ?? name, values: listed, initial: initial ?? "" });
    } else if (param.default === undefined || param.default === null) {
      // A parameter this page has no field for: the hub uses its default, and without one no launch can be made.
      return null;
    }
  }
  if (audio === null) return null;
  const licenses = Array.isArray(entry.licenses) ? (entry.licenses as unknown[]).slice(0, MAX_LICENSES) : [];
  const download = entry.download_mb;
  return {
    description: words(entry.description)?.slice(0, DESCRIPTION_LIMIT) ?? "",
    licenses: licenses.flatMap((license) => shortText(license) ?? []),
    downloadMb: typeof download === "number" && Number.isSafeInteger(download) && download > 0 ? download : 0,
    audio,
    choices,
  };
}

/** The hub's `transcribe` template (`GET /v1/templates`). */
export async function loadTemplate(hub: HubApi): Promise<TemplateOutcome> {
  const fail = (problem: TemplateProblem): TemplateOutcome => ({ ok: false, problem });
  let body: Json | null;
  try {
    const response = await hub.request({ method: "GET", path: "/v1/templates" });
    if (response.status === 403) return fail("not_allowed");
    if (response.status !== 200) return fail("failed");
    body = await readJson(response, TEMPLATES_LIMIT);
  } catch (error) {
    return fail(unanswered(error));
  }
  const templates = body?.templates;
  if (!Array.isArray(templates)) return fail("failed");
  const entry = (templates as unknown[]).find((candidate) => isObject(candidate) && candidate.id === TRANSCRIBE);
  if (!isObject(entry)) {
    return fail(templates.length === 0 && words(body?.bundle_error) !== null ? "no_bundle" : "no_template");
  }
  const template = templateOf(entry);
  return template === null ? fail("unsupported") : { ok: true, template };
}

export type JobStatus =
  | "queued"
  | "assigned"
  | "running"
  | "succeeded"
  | "failed"
  | "timed_out"
  | "cancelled"
  | "lost";

const OVER: ReadonlySet<string> = new Set<JobStatus>(["succeeded", "failed", "timed_out", "cancelled", "lost"]);
const STATUSES: ReadonlySet<string> = new Set<JobStatus>(["queued", "assigned", "running", ...(OVER as Set<JobStatus>)]);

/** Whether a job in this state changes no more. */
export function isOver(status: JobStatus): boolean {
  return OVER.has(status);
}

/** A transcribe job, as far as the page shows it. */
export interface Transcription {
  id: string;
  status: JobStatus;
  /** The hub's words about the job's state, such as why it waits; data, shown as text. */
  reason: string | null;
  /** The short error code of a job that failed without an exit code, such as `disk_limit`. */
  error: string | null;
  exitCode: number | null;
  /** In milliseconds since the epoch, as the two below. */
  createdAt: number;
  finishedAt: number | null;
}

const RFC3339 = /^(\d{4})-(\d\d)-(\d\d)[Tt](\d\d):(\d\d):(\d\d)(?:\.(\d{1,9}))?(?:[Zz]|([+-])(\d\d):(\d\d))$/;

/**
 * The time of an RFC 3339 timestamp in milliseconds since the epoch, or `null`. The hub writes up to nine digits of
 * a second, which `Date.parse` need not take, so the fields are read here.
 */
function timeOf(value: unknown): number | null {
  if (typeof value !== "string") return null;
  const match = RFC3339.exec(value);
  if (match === null) return null;
  const [year, month, day, hour, minute, second] = match.slice(1, 7).map(Number);
  const milliseconds = Number((match[7] ?? "").padEnd(3, "0").slice(0, 3));
  const offset = match[8] === undefined ? 0 : (match[8] === "+" ? 1 : -1) * (Number(match[9]) * 60 + Number(match[10]));
  const time =
    Date.UTC(year ?? 0, (month ?? 1) - 1, day ?? 1, hour ?? 0, minute ?? 0, second ?? 0, milliseconds) - offset * 60_000;
  return Number.isFinite(time) ? time : null;
}

/** The transcribe job in a `Job` of the API, or `null` when it is not one. */
function jobOf(value: unknown): Transcription | null {
  if (!isObject(value)) return null;
  const { id, status, spec, exit_code: exitCode } = value;
  if (typeof id !== "string" || !JOB_ID.test(id)) return null;
  if (typeof status !== "string" || !STATUSES.has(status)) return null;
  if (!isObject(spec) || !isObject(spec.template) || spec.template.id !== TRANSCRIBE) return null;
  const createdAt = timeOf(value.created_at);
  if (createdAt === null) return null;
  return {
    id,
    status: status as JobStatus,
    reason: shortText(value.reason),
    error: shortText(value.error),
    exitCode: typeof exitCode === "number" && Number.isSafeInteger(exitCode) ? exitCode : null,
    createdAt,
    finishedAt: timeOf(value.finished_at),
  };
}

export interface Launch {
  /** The digest of the recording's blob, in lowercase hex. */
  sha256: string;
  /** The values the user chose, by the name of the choice; one that is left out takes the template's. */
  choices: Readonly<Record<string, string>>;
  /** The launch's idempotency key: sending the same launch again creates no second job. */
  key: string;
}

export type LaunchProblem =
  /** The account does not hold the blob (`422 unknown_blob`): a blob no job uses goes after 24 hours (§7.5). */
  | "unknown_blob"
  /** The device's daily limit does not allow the template (`402 cap_exceeded`); the hub's `detail` says by how much. */
  | "cap"
  /** This device may not launch it (`403`). */
  | "not_allowed"
  /** The hub serves no such template now (`503 templates_unavailable`, `404 unknown_template`). */
  | "unavailable"
  /** The recording is larger than the job's disk (`422 inputs_exceed_disk`). */
  | "too_large"
  /** The hub does not accept this launch: the template changed, or the key was used for another launch. */
  | "refused"
  | Unanswered;

export type LaunchOutcome =
  | { ok: true; job: Transcription }
  /** `detail`: the hub's own sentence, for `cap`. */
  | { ok: false; problem: LaunchProblem; detail: string | null };

/** `POST /v1/templates/transcribe/launch` (§7.6). */
export async function launchTranscription(
  hub: HubApi,
  template: TranscribeTemplate,
  launch: Launch,
): Promise<LaunchOutcome> {
  const fail = (problem: LaunchProblem, detail: string | null = null): LaunchOutcome => ({ ok: false, problem, detail });
  if (!DIGEST.test(launch.sha256) || !KEY.test(launch.key)) return fail("failed");
  // By the template's own names only. A list of pairs, so that no name is taken for a property of the object.
  const params: Array<[string, string]> = [[template.audio, `sha256:${launch.sha256}`]];
  for (const choice of template.choices) {
    const chosen = Object.hasOwn(launch.choices, choice.name) ? launch.choices[choice.name] : undefined;
    params.push([choice.name, typeof chosen === "string" ? chosen : choice.initial]);
  }
  const body = JSON.stringify({ params: Object.fromEntries(params), idempotency_key: launch.key });
  let response: HttpResponse;
  try {
    response = await hub.request({
      method: "POST",
      path: `/v1/templates/${TRANSCRIBE}/launch`,
      headers: [["content-type", "application/json"]],
      body: new TextEncoder().encode(body),
    });
  } catch (error) {
    return fail(unanswered(error));
  }
  if (response.status === 200 || response.status === 201) {
    try {
      const job = jobOf(await readJson(response, JOB_LIMIT));
      return job === null ? fail("failed") : { ok: true, job };
    } catch {
      return fail("failed");
    }
  }
  const problem = await problemOf(response);
  switch (response.status) {
    case 402:
      return fail("cap", shortText(problem.detail));
    case 403:
      return fail("not_allowed");
    case 404:
    case 503:
      return fail("unavailable");
    case 409:
      return fail("refused");
    case 422:
      if (problem.code === "unknown_blob") return fail("unknown_blob");
      return fail(problem.code === "inputs_exceed_disk" ? "too_large" : "refused");
    default:
      return fail("failed");
  }
}

export type ListProblem =
  /** This device may not list jobs (`403`). */
  | "not_allowed"
  | Unanswered;

export type ListOutcome = { ok: true; jobs: Transcription[] } | { ok: false; problem: ListProblem };

/** The most jobs the API gives at once: the list is asked for that many, and no more are taken of its answer. */
const PAGE = 100;
/** The path of the list: batch jobs only. */
const JOBS_PATH = `/v1/jobs?kind=batch&limit=${PAGE}`;

function newestFirst(a: Transcription, b: Transcription): number {
  if (a.createdAt !== b.createdAt) return b.createdAt - a.createdAt;
  return a.id < b.id ? 1 : -1;
}

/** The transcribe jobs among the newest jobs this device sees (`GET /v1/jobs`), newest first. */
export async function listTranscriptions(hub: HubApi): Promise<ListOutcome> {
  const fail = (problem: ListProblem): ListOutcome => ({ ok: false, problem });
  let body: Json | null;
  try {
    const response = await hub.request({ method: "GET", path: JOBS_PATH });
    if (response.status === 403) return fail("not_allowed");
    if (response.status !== 200) return fail("failed");
    body = await readJson(response, JOBS_LIMIT);
  } catch (error) {
    return fail(unanswered(error));
  }
  const items = body?.items;
  if (!Array.isArray(items)) return fail("failed");
  const jobs = new Map<string, Transcription>();
  // What the answer holds beyond the jobs it was asked for is not read: a hub decides what the list says, not how
  // much work the page does with it.
  for (const item of (items as unknown[]).slice(0, PAGE)) {
    const job = jobOf(item);
    if (job !== null && !jobs.has(job.id)) jobs.set(job.id, job);
  }
  return { ok: true, jobs: [...jobs.values()].sort(newestFirst) };
}

export type JobOutcome =
  | { ok: true; job: Transcription }
  /** `gone`: the hub shows this device no such job (`404`). */
  | { ok: false; problem: "gone" | Unanswered };

/** One transcribe job (`GET /v1/jobs/{id}`). */
export async function readTranscription(hub: HubApi, id: string): Promise<JobOutcome> {
  const fail = (problem: "gone" | Unanswered): JobOutcome => ({ ok: false, problem });
  // The ID goes into a path.
  if (!JOB_ID.test(id)) return fail("failed");
  try {
    const response = await hub.request({ method: "GET", path: `/v1/jobs/${id}` });
    if (response.status === 404) return fail("gone");
    if (response.status !== 200) return fail("failed");
    const job = jobOf(await readJson(response, JOB_LIMIT));
    // An answer about another job is no answer.
    return job === null || job.id !== id ? fail("failed") : { ok: true, job };
  } catch (error) {
    return fail(unanswered(error));
  }
}

/** The files the template's script writes to `/outputs` (§7.6): the text, and subtitles in two formats. */
export const OUTPUT_NAMES = ["transcript.txt", "transcript.srt", "transcript.vtt"] as const;
export type OutputName = (typeof OUTPUT_NAMES)[number];

export type OutputProblem =
  /** The hub deleted the file after its retention period (`410 expired`). */
  | "expired"
  /** The job has no such file (`404`). */
  | "missing"
  /** The file is longer than `limit`. */
  | "too_long"
  | Unanswered;

export type OutputOutcome = { ok: true; bytes: Uint8Array } | { ok: false; problem: OutputProblem };

/** A file of the transcript, of at most `limit` bytes (`GET /v1/jobs/{id}/outputs/{path}`, H1). */
export async function readOutput(hub: HubApi, id: string, name: OutputName, limit: number): Promise<OutputOutcome> {
  const fail = (problem: OutputProblem): OutputOutcome => ({ ok: false, problem });
  // Both go into a path: a job's ID, and one of the template's own file names.
  if (!JOB_ID.test(id) || !OUTPUT_NAMES.includes(name)) return fail("failed");
  try {
    const response = await hub.request({ method: "GET", path: `/v1/jobs/${id}/outputs/${name}` });
    if (response.status === 410) return fail("expired");
    if (response.status === 404) return fail("missing");
    if (response.status !== 200) return fail("failed");
    return { ok: true, bytes: await response.bytes(limit) };
  } catch (error) {
    return fail(error instanceof DeviceError && error.code === "too_large" ? "too_long" : unanswered(error));
  }
}
