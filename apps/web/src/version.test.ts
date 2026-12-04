// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";

import { checkCompat, compareVersions, parseVersion } from "./version";

const BUILD = { webVersion: "0.2.0", minHubVersion: "0.2.0" };

describe("parseVersion", () => {
  it("reads major, minor, patch and pre-release, and drops build metadata", () => {
    expect(parseVersion("1.2.3")).toEqual({ major: 1, minor: 2, patch: 3, prerelease: [] });
    expect(parseVersion("0.2.0-beta.1+git.abc")).toEqual({
      major: 0,
      minor: 2,
      patch: 0,
      prerelease: ["beta", 1],
    });
  });

  it("refuses anything that is not semver 2.0.0", () => {
    for (const text of ["", "1", "1.2", "v1.2.3", "01.2.3", "1.02.3", "1.2.3-", "1.2.3-01", "1.2.3+", " 1.2.3", "1.2.3 "]) {
      expect(parseVersion(text), text).toBeNull();
    }
  });

  it("refuses numbers beyond what compares exactly", () => {
    expect(parseVersion("9007199254740993.0.0")).toBeNull();
  });
});

describe("compareVersions", () => {
  it("orders by semver precedence", () => {
    // semver.org §11, in increasing order.
    const ordered = [
      "0.1.0",
      "0.2.0-0",
      "0.2.0-alpha",
      "0.2.0-alpha.1",
      "0.2.0-alpha.beta",
      "0.2.0-beta",
      "0.2.0-beta.2",
      "0.2.0-beta.11",
      "0.2.0-rc.1",
      "0.2.0",
      "0.2.1",
      "0.10.0",
      "1.0.0",
    ];
    for (let i = 0; i + 1 < ordered.length; i++) {
      const [a, b] = [ordered[i] as string, ordered[i + 1] as string];
      expect(compareVersions(a, b), `${a} < ${b}`).toBe(-1);
      expect(compareVersions(b, a), `${b} > ${a}`).toBe(1);
    }
  });

  it("ignores build metadata", () => {
    expect(compareVersions("0.2.0+a", "0.2.0+b")).toBe(0);
  });

  it("has no answer for a text that is not a version", () => {
    expect(compareVersions("0.2.0", "latest")).toBeNull();
  });
});

describe("checkCompat (H2 §14.3, web app ↔ hub)", () => {
  it("accepts a hub at or above the build's min_hub_version", () => {
    expect(checkCompat({ version: "0.2.0" }, BUILD)).toEqual({ kind: "ok" });
    expect(checkCompat({ version: "0.3.1" }, BUILD)).toEqual({ kind: "ok" });
  });

  it("says the hub is too old below the build's min_hub_version", () => {
    expect(checkCompat({ version: "0.1.9" }, BUILD)).toEqual({
      kind: "hub_too_old",
      hubVersion: "0.1.9",
      minHubVersion: "0.2.0",
    });
    // A pre-release of the minimum is below it.
    expect(checkCompat({ version: "0.2.0-beta.1" }, BUILD).kind).toBe("hub_too_old");
  });

  it("treats a hub version it cannot read as too old", () => {
    expect(checkCompat({ version: "garbage" }, BUILD).kind).toBe("hub_too_old");
  });

  it("says this build is too old when the hub's min_web_version is above it", () => {
    expect(checkCompat({ version: "0.2.0", min_web_version: "0.2.1" }, BUILD)).toEqual({
      kind: "web_too_old",
      webVersion: "0.2.0",
      minWebVersion: "0.2.1",
    });
  });

  it("accepts this build at the hub's min_web_version, and without one", () => {
    expect(checkCompat({ version: "0.2.0", min_web_version: "0.2.0" }, BUILD).kind).toBe("ok");
    expect(checkCompat({ version: "0.2.0", min_web_version: null }, BUILD).kind).toBe("ok");
  });

  it("treats a min_web_version it cannot read as a refusal of this build", () => {
    expect(checkCompat({ version: "0.2.0", min_web_version: "two" }, BUILD).kind).toBe("web_too_old");
  });

  it("reports this build too old before the hub too old, since a reload may cure it", () => {
    expect(checkCompat({ version: "0.1.0", min_web_version: "9.0.0" }, BUILD).kind).toBe("web_too_old");
  });
});
