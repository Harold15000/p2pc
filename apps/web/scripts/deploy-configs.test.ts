// SPDX-License-Identifier: Apache-2.0

import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { afterEach, describe, expect, it } from "vitest";

import { DEFAULT_WEB_RELAYS } from "../build/csp";
import { hostConfigs } from "../build/hosts";

const SCRIPT = fileURLToPath(new URL("./deploy-configs.ts", import.meta.url));
const dirs: string[] = [];

function scratch(): string {
  const dir = mkdtempSync(join(tmpdir(), "p2pc-deploy-configs-"));
  dirs.push(dir);
  return dir;
}

/** Runs the script as `npm run deploy-configs` does, with only the variables given. */
function run(args: string[], env: Record<string, string> = {}) {
  return spawnSync(process.execPath, ["--experimental-strip-types", SCRIPT, ...args], {
    encoding: "utf8",
    env: { PATH: process.env.PATH ?? "", ...env },
  });
}

afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe("scripts/deploy-configs.ts", () => {
  it("writes each host's config for the relay list of P2PC_WEB_RELAYS", () => {
    const dir = scratch();
    const result = run([dir], { P2PC_WEB_RELAYS: "https://relay.example.com" });
    expect(result.status, result.stderr).toBe(0);
    const configs = hostConfigs(["https://relay.example.com"]);
    expect(readdirSync(dir).sort()).toEqual(configs.map(([name]) => name).sort());
    for (const [name, text] of configs) expect(readFileSync(join(dir, name), "utf8"), name).toBe(text);
  });

  it("reads a relative directory from where npm was run (INIT_CWD), not from apps/web", () => {
    const dir = scratch();
    const result = run(["out"], { INIT_CWD: dir });
    expect(result.status, result.stderr).toBe(0);
    const vercel = new Map(hostConfigs(DEFAULT_WEB_RELAYS)).get("vercel.json");
    expect(readFileSync(join(dir, "out", "vercel.json"), "utf8")).toBe(vercel);
  });

  it("writes nothing for a relay list that is not one, and says why", () => {
    const dir = scratch();
    const result = run([dir], { P2PC_WEB_RELAYS: "http://relay.example.com" });
    expect(result.status).toBe(1);
    expect(result.stderr).toContain('P2PC_WEB_RELAYS: "http://relay.example.com" is not a relay origin');
    expect(readdirSync(dir)).toEqual([]);
  });

  it("names its usage when the directory is missing", () => {
    const result = run([]);
    expect(result.status).toBe(2);
    expect(result.stderr).toContain("usage: npm --prefix apps/web run deploy-configs -- <dir>");
  });
});
