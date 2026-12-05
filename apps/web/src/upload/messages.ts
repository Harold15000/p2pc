// SPDX-License-Identifier: Apache-2.0
//
// What the transcribe page tells the user (H2 §9.4, §7.5), in one place. The hub's own words about a job, and the
// template's about itself, are shown next to these as text; nothing here repeats them.

import type { RunProblem } from "./run";
import type { JobStatus, ListProblem, OutputProblem, TemplateProblem, Transcription } from "./transcribe";

const UNITS = ["KiB", "MiB", "GiB", "TiB"] as const;

/** A size in the binary units of the spec, such as `200.0 MiB`. */
export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 1024) return `${Number.isFinite(bytes) ? Math.max(0, Math.trunc(bytes)) : 0} B`;
  let value = bytes / 1024;
  let unit = 0;
  // By the rounded value, so that 1023.99 KiB reads 1.0 MiB and not 1024.0 KiB.
  while (unit < UNITS.length - 1 && Math.round(value * 10) / 10 >= 1024) {
    value /= 1024;
    unit += 1;
  }
  return `${value.toFixed(1)} ${UNITS[unit]}`;
}

/** §7.5, §9.4: shown before an upload of more than 200 MiB. */
export const LARGE_UPLOAD_WARNING =
  "This is a large file. If your hub does not have it yet, uploading it can take a long time: 2 GiB take about half an hour at 9 Mbit/s. An upload that breaks starts again from the beginning.";

/** Shown while the upload runs: leaving the page gives it up. */
export const STAY_ON_PAGE =
  "Stay on this page and keep the screen on until the upload ends: leaving the page stops it. Once the transcription has started, you can leave.";

/** Shown while the job runs. */
export const JOB_SURVIVES =
  "You can leave this page or close the app: the transcription goes on, and you find it here when you come back.";

/** The names of languages, made at the first use and kept: every value of the list is named at every render. */
let languages: Intl.DisplayNames | null | undefined;

function languageNames(): Intl.DisplayNames | null {
  if (languages === undefined) {
    try {
      languages = new Intl.DisplayNames(["en"], { type: "language", fallback: "none" });
    } catch {
      // A browser without them shows the codes.
      languages = null;
    }
  }
  return languages;
}

/**
 * How a value of a choice reads. A language is named (`es`: Spanish), with `auto` as the template has it for
 * "let the model detect it"; any other value is shown as the template lists it.
 */
export function choiceLabel(choice: string, value: string): string {
  if (choice !== "language") return value;
  if (value === "auto") return "Detect the language";
  try {
    return languageNames()?.of(value) ?? value;
  } catch {
    // Not a language code.
    return value;
  }
}

/** Why a file did not become a transcription, for the person who can do something about it. */
export function runMessage(problem: RunProblem): string {
  switch (problem) {
    case "empty":
      return "This file is empty.";
    case "unreadable":
      return "This browser could not read the file. It may have been moved or deleted, or it is too large for this device's memory: the whole file is read once before it is uploaded.";
    case "changed":
      return "The file changed while it was being uploaded, so your hub did not keep it. Try again.";
    case "too_large":
      return "This file is too large: your hub does not accept it for a transcription.";
    case "quota":
      return "There is no room for this file: the space your cloud keeps for uploads, or this device's share of it, is full. Uploads that no job uses are removed after 24 hours.";
    case "too_many_uploads":
      return "This device is already uploading two files. Wait until one of them has ended, then try again.";
    case "too_slow":
      return "The upload was too slow, and your hub stopped it. Try again on a faster connection.";
    case "not_allowed":
      return "This device is not allowed to transcribe: it may not upload files or launch templates. Its permissions were set when it was paired, on your hub PC.";
    case "broken":
      return "The connection broke during the upload. Trying again uploads the file from the beginning.";
    case "hub_unreachable":
      return "Your hub could not be reached. Check that your hub PC is on, then try again.";
    case "blocked":
      return "A file cannot be transcribed right now: see the notice at the top of this page.";
    case "cap":
      return "Your daily limit does not allow a transcription now.";
    case "unavailable":
      return "Your hub cannot start a transcription right now: it serves no template for it. Check for updates in the P2PC app on your hub PC.";
    case "refused":
      return "Your hub did not accept this transcription: its template may have changed. Reload the page, then try again.";
    case "failed":
      return "The transcription could not be started. Try again.";
  }
}

/** Why the page has no transcription to offer. */
export function templateMessage(problem: TemplateProblem): string {
  switch (problem) {
    case "no_bundle":
      return "Your hub cannot offer its templates right now. Check for updates in the P2PC app on your hub PC.";
    case "no_template":
      return "Your hub does not offer transcription.";
    case "unsupported":
      return "This copy of the web app cannot use your hub's transcription template. Reload the page to update it.";
    case "not_allowed":
      return "This device is not allowed to use templates. Its permissions were set when it was paired, on your hub PC.";
    case "hub_unreachable":
      return "Your hub could not be reached. Check that your hub PC is on, then try again.";
    case "blocked":
      return "Transcription is not available right now: see the notice at the top of this page.";
    case "failed":
      return "Your hub did not say whether it offers transcription. Try again.";
  }
}

/** Why the page has no list of the device's transcriptions. */
export function listMessage(problem: ListProblem): string {
  switch (problem) {
    case "not_allowed":
      return "This device is not allowed to see its jobs.";
    case "hub_unreachable":
      return "Your hub cannot be reached right now, so this list may be out of date. It is asked again by itself.";
    case "blocked":
      return "Your transcriptions cannot be listed right now: see the notice at the top of this page.";
    case "failed":
      return "Your hub did not list your transcriptions.";
  }
}

/** A job's state, in a word or two, for the list. */
export function statusWord(status: JobStatus): string {
  switch (status) {
    case "queued":
      return "Waiting for a PC";
    case "assigned":
      return "Starting";
    case "running":
      return "Transcribing";
    case "succeeded":
      return "Done";
    case "failed":
      return "Failed";
    case "timed_out":
      return "Stopped at its time limit";
    case "cancelled":
      return "Cancelled";
    case "lost":
      return "Interrupted";
  }
}

/** A job's state, in a sentence. */
export function statusSentence(job: Transcription): string {
  switch (job.status) {
    case "queued":
      return "Waiting for one of your PCs to take it.";
    case "assigned":
      return "A PC is getting ready to transcribe it.";
    case "running":
      return "A PC is transcribing it.";
    case "succeeded":
      return "The transcription is done.";
    case "failed":
      return job.exitCode === null
        ? "The transcription failed."
        : `The transcription failed (exit code ${job.exitCode}). The file may not be a recording that it can read.`;
    case "timed_out":
      return "The transcription was stopped at its time limit. Try a shorter recording, or a smaller model.";
    case "cancelled":
      return "The transcription was cancelled.";
    case "lost":
      return "The PC that ran the transcription went offline before it ended. Transcribe the file again.";
  }
}

/** Why a file of the transcript cannot be shown or downloaded. */
export function outputMessage(problem: OutputProblem): string {
  switch (problem) {
    case "expired":
      return "Your hub has deleted this transcript: it keeps the files of a job for a limited time.";
    case "missing":
      return "This transcription left no such file.";
    case "too_long":
      return "The transcript is too long to show here. Download it instead.";
    case "hub_unreachable":
      return "Your hub could not be reached. Check that your hub PC is on, then try again.";
    case "blocked":
      return "The transcript cannot be fetched right now: see the notice at the top of this page.";
    case "failed":
      return "Your hub did not send the transcript. Try again.";
  }
}
