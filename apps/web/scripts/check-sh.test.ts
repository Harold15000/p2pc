// SPDX-License-Identifier: Apache-2.0
//
// apps/web/check.sh, run with a stand-in `npm` first on PATH that records each call and answers as told: what the
// script asks of npm, in which order, and that it stops when the advisory check fails (H2 §15.2 "npm supply chain",
// R-21). No network and no real install.

import { spawnSync } from "node:child_process";
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { afterEach, describe, expect, it } from "vitest";

const CHECK = fileURLToPath(new URL("../check.sh", import.meta.url));
const dirs: string[] = [];

/** Logs its arguments after `--prefix <dir>` (check.sh passes apps/web), one call per line; `audit` exits with
 * FAKE_NPM_AUDIT_STATUS, every other call with 0. */
const FAKE_NPM = `#!/bin/sh
if [ "$1" = --prefix ]; then shift 2; fi
printf '%s\\n' "$*" >>"$FAKE_NPM_LOG"
if [ "$1" = audit ]; then exit "\${FAKE_NPM_AUDIT_STATUS:-0}"; fi
exit 0
`;

/** Runs check.sh with the stand-in npm; `auditStatus` is what `npm audit` exits with. */
function runCheck(auditStatus: number) {
  const dir = mkdtempSync(join(tmpdir(), "p2pc-web-check-"));
  dirs.push(dir);
  const npm = join(dir, "npm");
  writeFileSync(npm, FAKE_NPM);
  chmodSync(npm, 0o755);
  const log = join(dir, "npm.log");
  writeFileSync(log, "");
  const result = spawnSync("bash", [CHECK], {
    encoding: "utf8",
    timeout: 30_000,
    env: {
      PATH: `${dir}:${process.env.PATH ?? ""}`,
      TMPDIR: dir,
      FAKE_NPM_LOG: log,
      FAKE_NPM_AUDIT_STATUS: String(auditStatus),
    },
  });
  const calls = readFileSync(log, "utf8").split("\n").filter((line) => line !== "");
  return { ...result, calls };
}

afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe("apps/web/check.sh", () => {
  it("checks the lockfile's run-time packages for high and critical advisories, in a step of its own", () => {
    const result = runCheck(0);
    expect(result.status, result.stderr).toBe(0);
    expect(result.stdout).toContain("apps/web: all checks passed");
    const audits = result.calls.filter((call) => call.startsWith("audit"));
    expect(audits).toEqual(["audit --audit-level=high --omit=dev"]);
    // The install stays as it was: from the lockfile, without install scripts, and without its own audit.
    const installs = result.calls.filter((call) => /^(ci|install|i)\b/.test(call));
    expect(installs).toEqual(["ci --ignore-scripts --no-audit --no-fund"]);
    expect(result.calls.indexOf(audits[0] ?? "")).toBeGreaterThan(result.calls.indexOf(installs[0] ?? ""));
  });

  it("fails when the audit finds a high or critical advisory, or cannot read the advisories", () => {
    const result = runCheck(1);
    expect(result.status).not.toBe(0);
    expect(result.stdout).not.toContain("all checks passed");
    expect(result.calls.filter((call) => call.startsWith("audit"))).toHaveLength(1);
  });
});
