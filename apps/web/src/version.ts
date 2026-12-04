// SPDX-License-Identifier: Apache-2.0
//
// Version skew between this web build and the hub (H2 spec §14.3). The hub's `GET /v1/server` gives its `version` and
// `min_web_version`; this build carries `min_hub_version`, the oldest hub it works with. Versions are semver 2.0.0
// (https://semver.org), compared by precedence.

/** A parsed semver 2.0.0 version. Build metadata is dropped: it has no precedence. */
export interface Version {
  major: number;
  minor: number;
  patch: number;
  /** Pre-release identifiers, numeric ones as numbers. Empty for a release. */
  prerelease: Array<string | number>;
}

/** A hub's version text is untrusted input: anything longer is refused before it reaches the regular expression. */
const MAX_VERSION_LEN = 256;

// semver.org's suggested regular expression, anchored, without the named groups.
const SEMVER =
  /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?(?:\+[0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*)?$/;

const NUMERIC = /^\d+$/;

function exactNumber(digits: string): number | null {
  const value = Number(digits);
  return Number.isSafeInteger(value) ? value : null;
}

/** Parses a semver 2.0.0 version, or returns `null` for anything else (a leading `v` or spaces included). */
export function parseVersion(text: string): Version | null {
  if (text.length > MAX_VERSION_LEN) return null;
  const match = SEMVER.exec(text);
  if (match === null) return null;
  const [major, minor, patch] = [match[1], match[2], match[3]].map((part) => exactNumber(part ?? ""));
  if (major == null || minor == null || patch == null) return null;
  const prerelease: Array<string | number> = [];
  for (const id of match[4] === undefined ? [] : match[4].split(".")) {
    if (NUMERIC.test(id)) {
      const value = exactNumber(id);
      if (value === null) return null;
      prerelease.push(value);
    } else {
      prerelease.push(id);
    }
  }
  return { major, minor, patch, prerelease };
}

function sign(n: number): -1 | 0 | 1 {
  return n < 0 ? -1 : n > 0 ? 1 : 0;
}

function compareIdentifiers(a: string | number, b: string | number): -1 | 0 | 1 {
  if (typeof a === "number" && typeof b === "number") return sign(a - b);
  // Numeric identifiers have lower precedence than alphanumeric ones.
  if (typeof a === "number") return -1;
  if (typeof b === "number") return 1;
  // ASCII order, as semver says (not the locale's).
  return a < b ? -1 : a > b ? 1 : 0;
}

function compareParsed(a: Version, b: Version): -1 | 0 | 1 {
  const core = sign(a.major - b.major) || sign(a.minor - b.minor) || sign(a.patch - b.patch);
  if (core !== 0) return core;
  // A pre-release has lower precedence than the release.
  if (a.prerelease.length === 0 || b.prerelease.length === 0) {
    return sign(b.prerelease.length - a.prerelease.length);
  }
  const shared = Math.min(a.prerelease.length, b.prerelease.length);
  for (let i = 0; i < shared; i++) {
    const order = compareIdentifiers(a.prerelease[i] as string | number, b.prerelease[i] as string | number);
    if (order !== 0) return order;
  }
  // With equal leading identifiers, the longer list has higher precedence.
  return sign(a.prerelease.length - b.prerelease.length);
}

/** Semver precedence of `a` against `b`: -1, 0 or 1; `null` when either is not a version. */
export function compareVersions(a: string, b: string): -1 | 0 | 1 | null {
  const [left, right] = [parseVersion(a), parseVersion(b)];
  if (left === null || right === null) return null;
  return compareParsed(left, right);
}

/** What this web build knows about itself (set at build time). */
export interface BuildVersions {
  /** This build's `web_version`. */
  webVersion: string;
  /** The oldest hub this build works with (§9.6 `web-manifest.json`, §14.3). */
  minHubVersion: string;
}

/** The fields of the hub's `GET /v1/server` answer that the check reads. */
export interface ServerVersions {
  version: string;
  min_web_version?: string | null;
}

export type Compat =
  | { kind: "ok" }
  /** This build is older than the hub accepts: reloading the page fetches the deployed, newer build. */
  | { kind: "web_too_old"; webVersion: string; minWebVersion: string }
  /** The hub is older than this build supports: the web app sends nothing but `GET /v1/server`. */
  | { kind: "hub_too_old"; hubVersion: string; minHubVersion: string };

/**
 * Checks the hub's versions against this build (§14.3). A version that does not parse is never taken as new enough:
 * an unreadable hub version counts as a hub too old, an unreadable `min_web_version` as a refusal of this build.
 * When both sides are too old, the web app's own age is reported first, since reloading may be all it takes.
 */
export function checkCompat(server: ServerVersions, build: BuildVersions): Compat {
  const minWeb = server.min_web_version;
  if (minWeb != null) {
    const webOrder = compareVersions(build.webVersion, minWeb);
    if (webOrder === null || webOrder < 0) {
      return { kind: "web_too_old", webVersion: build.webVersion, minWebVersion: minWeb };
    }
  }
  const hubOrder = compareVersions(server.version, build.minHubVersion);
  if (hubOrder === null || hubOrder < 0) {
    return { kind: "hub_too_old", hubVersion: server.version, minHubVersion: build.minHubVersion };
  }
  return { kind: "ok" };
}
