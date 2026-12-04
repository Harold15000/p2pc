// SPDX-License-Identifier: Apache-2.0

import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import { checkLockfile, isAllowed, parseAllowList } from "./check-licenses.mjs";

const DENY_TOML = readFileSync(new URL("../../../deny.toml", import.meta.url), "utf8");
const LOCKFILE = JSON.parse(readFileSync(new URL("../package-lock.json", import.meta.url), "utf8")) as unknown;
const ALLOW = ["MIT", "Apache-2.0", "Apache-2.0 WITH LLVM-exception", "BSD-3-Clause"];

function entry(license: unknown, overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    version: "1.0.0",
    resolved: "https://registry.npmjs.org/x/-/x-1.0.0.tgz",
    integrity: "sha512-AAAA",
    license,
    ...overrides,
  };
}

describe("parseAllowList", () => {
  it("reads the allow list of deny.toml's [licenses]", () => {
    const toml = '[advisories]\nallow = ["no"]\n\n[licenses]\n# Permissive.\nallow = [\n  "MIT", # yes\n  "ISC",\n]\n\n[bans]\n';
    expect(parseAllowList(toml)).toEqual(["MIT", "ISC"]);
  });

  it("reads the repository's deny.toml", () => {
    const allow = parseAllowList(DENY_TOML);
    expect(allow).toContain("MIT");
    expect(allow).toContain("Apache-2.0 WITH LLVM-exception");
  });

  it("refuses a file without the list", () => {
    expect(() => parseAllowList("[bans]\n")).toThrow("deny.toml");
  });
});

describe("isAllowed", () => {
  it("reads SPDX expressions", () => {
    expect(isAllowed("MIT", ALLOW)).toBe(true);
    expect(isAllowed("mit", ALLOW)).toBe(true);
    expect(isAllowed("(MIT OR GPL-3.0-only)", ALLOW)).toBe(true);
    expect(isAllowed("MIT AND GPL-3.0-only", ALLOW)).toBe(false);
    expect(isAllowed("GPL-3.0-only OR (BSD-3-Clause AND MIT)", ALLOW)).toBe(true);
    expect(isAllowed("Apache-2.0 WITH LLVM-exception", ALLOW)).toBe(true);
    expect(isAllowed("GPL-2.0-only WITH Classpath-exception-2.0", ALLOW)).toBe(false);
  });

  it("refuses what is not an allowed license", () => {
    for (const text of ["", "UNLICENSED", "SEE LICENSE IN LICENSE.md", "MIT OR", "(MIT", "MIT+"]) {
      expect(isAllowed(text, ALLOW), text).toBe(false);
    }
  });
});

describe("checkLockfile", () => {
  it("names every package whose license, source or integrity is not allowed", () => {
    const lock = {
      lockfileVersion: 3,
      packages: {
        "": { name: "p2pc-web", license: "Apache-2.0" },
        "node_modules/good": entry("MIT"),
        "node_modules/either": entry("(MIT OR GPL-3.0-only)"),
        "node_modules/legacy": entry({ type: "BSD-3-Clause" }),
        "node_modules/gpl": entry("GPL-3.0-only"),
        "node_modules/none": entry(undefined),
        "node_modules/elsewhere": entry("MIT", { resolved: "https://registry.example.com/x.tgz" }),
        "node_modules/unhashed": entry("MIT", { integrity: undefined }),
      },
    };
    expect(checkLockfile(lock, ALLOW)).toEqual([
      'node_modules/gpl@1.0.0: license "GPL-3.0-only" is not allowed by deny.toml',
      "node_modules/none@1.0.0: no license",
      "node_modules/elsewhere@1.0.0: not from https://registry.npmjs.org/",
      "node_modules/unhashed@1.0.0: no sha512 integrity",
    ]);
  });

  it("refuses a lockfile it cannot read", () => {
    expect(checkLockfile({ lockfileVersion: 1 }, ALLOW)).toEqual(["package-lock.json: lockfileVersion 3 expected"]);
  });

  it("passes the web app's own lockfile", () => {
    expect(checkLockfile(LOCKFILE, parseAllowList(DENY_TOML))).toEqual([]);
  });
});
