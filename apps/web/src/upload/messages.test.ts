// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";

import {
  choiceLabel,
  formatBytes,
  listMessage,
  outputMessage,
  runMessage,
  statusSentence,
  statusWord,
  templateMessage,
} from "./messages";
import type { RunProblem } from "./run";
import type { JobStatus, ListProblem, OutputProblem, TemplateProblem, Transcription } from "./transcribe";

const MIB = 1024 * 1024;

function job(change: Partial<Transcription>): Transcription {
  return {
    id: "job_01ARZ3NDEKTSV4RRFFQ69G0001",
    status: "queued",
    reason: null,
    error: null,
    exitCode: null,
    createdAt: 0,
    finishedAt: null,
    ...change,
  };
}

describe("formatBytes", () => {
  it("writes a size in the binary units of the spec", () => {
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(1023)).toBe("1023 B");
    expect(formatBytes(1024)).toBe("1.0 KiB");
    expect(formatBytes(1536)).toBe("1.5 KiB");
    expect(formatBytes(200 * MIB)).toBe("200.0 MiB");
    expect(formatBytes(200 * MIB + 1)).toBe("200.0 MiB");
    expect(formatBytes(2048 * MIB)).toBe("2.0 GiB");
    expect(formatBytes(20_480 * MIB)).toBe("20.0 GiB");
  });

  it("never rounds a size up into the next unit's thousand", () => {
    expect(formatBytes(MIB - 1)).toBe("1.0 MiB");
    expect(formatBytes(1024 * MIB - 1)).toBe("1.0 GiB");
  });
});

describe("choiceLabel", () => {
  it("names a language, and leaves every other value as the template has it", () => {
    expect(choiceLabel("language", "auto")).toBe("Detect the language");
    expect(choiceLabel("language", "es")).toBe("Spanish");
    expect(choiceLabel("language", "zh")).toBe("Chinese");
    expect(choiceLabel("model", "small")).toBe("small");
    expect(choiceLabel("model", "es")).toBe("es");
  });

  it("shows a value that is no language code as it is", () => {
    for (const value of ["", "x", "not a code", "zz-", "<b>", "en_US"]) {
      expect(choiceLabel("language", value), value).toBe(value);
    }
  });
});

describe("the page's words", () => {
  it("has a sentence for every problem of a run, and says that a broken upload starts again from zero (O-11)", () => {
    const problems: RunProblem[] = [
      "empty",
      "unreadable",
      "changed",
      "too_large",
      "quota",
      "too_many_uploads",
      "too_slow",
      "not_allowed",
      "broken",
      "hub_unreachable",
      "blocked",
      "cap",
      "unavailable",
      "refused",
      "failed",
    ];
    const sentences = problems.map(runMessage);
    for (const sentence of sentences) expect(sentence.length).toBeGreaterThan(10);
    expect(new Set(sentences).size).toBe(problems.length);
    expect(runMessage("broken")).toContain("from the beginning");
    expect(runMessage("quota")).toContain("24 hours");
    expect(runMessage("too_many_uploads")).toContain("two");
  });

  it("has a sentence for every other problem", () => {
    const template: TemplateProblem[] = [
      "no_bundle",
      "no_template",
      "unsupported",
      "not_allowed",
      "hub_unreachable",
      "blocked",
      "failed",
    ];
    const list: ListProblem[] = ["not_allowed", "hub_unreachable", "blocked", "failed"];
    const output: OutputProblem[] = ["expired", "missing", "too_long", "hub_unreachable", "blocked", "failed"];
    for (const sentence of [...template.map(templateMessage), ...list.map(listMessage), ...output.map(outputMessage)]) {
      expect(sentence.length).toBeGreaterThan(10);
    }
    expect(new Set(template.map(templateMessage)).size).toBe(template.length);
    expect(new Set(output.map(outputMessage)).size).toBe(output.length);
  });

  it("says a job's state in words", () => {
    const statuses: JobStatus[] = [
      "queued",
      "assigned",
      "running",
      "succeeded",
      "failed",
      "timed_out",
      "cancelled",
      "lost",
    ];
    expect(new Set(statuses.map(statusWord)).size).toBe(statuses.length);
    expect(new Set(statuses.map((status) => statusSentence(job({ status })))).size).toBe(statuses.length);
    expect(statusWord("succeeded")).toBe("Done");
    expect(statusSentence(job({ status: "failed", exitCode: 1 }))).toContain("exit code 1");
    expect(statusSentence(job({ status: "failed" }))).not.toContain("exit code");
    expect(statusSentence(job({ status: "timed_out" }))).toContain("time limit");
  });
});
