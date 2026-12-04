// SPDX-License-Identifier: Apache-2.0
//
// THIRD-PARTY-NOTICES.txt, which the build writes into dist/: the npm packages the app bundles (the packages of
// package-lock.json that are not dev tools), and the Rust crates its WebAssembly module is built from (`cargo metadata`
// for p2pc-device-wasm on wasm32-unknown-unknown, which scripts/build-web.sh writes to wasm-pkg/cargo-metadata.json).
// Each notice gives the package's name, version and SPDX license, then the license files it ships. A package that
// ships none gets the standard text of each license of its expression (build/licenses/, from the SPDX License List
// 3.27.0) and the authors it names. A package without a license, or without a text to give, fails the build.

import { readFileSync, readdirSync } from "node:fs";
import { basename, dirname, join } from "node:path";

export interface Notice {
  name: string;
  version: string;
  /** The SPDX license expression. */
  license: string;
  /** For a package that ships no license file: the authors it names, without their addresses. */
  authors: readonly string[];
  /** The license files it ships, or the standard texts of its licenses. */
  texts: ReadonlyArray<{ title: string; text: string }>;
}

/** What the notices read from the disk. */
export interface Disk {
  /** The names of the files in `dir`; throws if there is no such directory. */
  list(dir: string): string[];
  read(path: string): string;
}

/** A notice that cannot be written: the build fails. */
export class NoticeError extends Error {
  override name = "NoticeError";
}

/** The files a package ships its license in: LICENSE, LICENSE-MIT, COPYING, UNLICENSE, NOTICE and the like. */
const LICENSE_FILE = /^(?:LICEN[CS]E|COPYING|COPYRIGHT|UNLICENSE|NOTICE)/i;
const OPERATORS = new Set(["AND", "OR", "WITH"]);
const RULE = "=".repeat(78);
const LINE = "-".repeat(78);

/** A text as the notices give it: no byte order mark, LF line ends, one line end at the end. */
function clean(text: string): string {
  return `${text.replace(/^﻿/, "").replace(/\r\n?/g, "\n").trimEnd()}\n`;
}

/** The SPDX expression of a package's license; Cargo's legacy `MIT/Apache-2.0` means `MIT OR Apache-2.0`. */
function spdx(license: unknown): string | null {
  const text =
    typeof license === "object" && license !== null ? (license as { type?: unknown }).type : (license as unknown);
  if (typeof text !== "string" || text.trim() === "") return null;
  return text.trim().replace(/\s*\/\s*/g, " OR ");
}

/** The license and exception IDs of an SPDX expression. */
function licenseIds(expression: string): string[] {
  const tokens = expression.replace(/[()]/g, " ").split(/\s+/);
  return [...new Set(tokens.filter((token) => token !== "" && !OPERATORS.has(token.toUpperCase())))];
}

function byName(notices: Notice[]): Notice[] {
  const order = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
  return notices.sort((a, b) => order(a.name, b.name) || order(a.version, b.version));
}

interface Package {
  name: string;
  version: string;
  license: unknown;
  authors: readonly string[];
  /** Where its files are. */
  dir: string;
}

function noticeOf(pkg: Package, disk: Disk, standard: ReadonlyMap<string, string>): Notice {
  const what = `${pkg.name} ${pkg.version}`;
  const license = spdx(pkg.license);
  if (license === null) throw new NoticeError(`${what} has no SPDX license`);
  let names: string[];
  try {
    names = disk.list(pkg.dir).filter((name) => LICENSE_FILE.test(name));
  } catch {
    throw new NoticeError(`${what}: its files cannot be read`);
  }
  const texts = names.sort().map((name) => ({ title: name, text: clean(disk.read(join(pkg.dir, name))) }));
  if (texts.length > 0) return { name: pkg.name, version: pkg.version, license, authors: [], texts };
  const standardTexts = licenseIds(license).map((id) => {
    const text = standard.get(id);
    if (text === undefined) {
      throw new NoticeError(`${what} ships no license file, and build/licenses/ has no standard text of ${id}`);
    }
    return { title: `the standard text of ${id} (the package ships no license file)`, text: clean(text) };
  });
  const authors = pkg.authors.map((author) => author.replace(/<[^>]*>/g, "").trim()).filter((author) => author !== "");
  return { name: pkg.name, version: pkg.version, license, authors, texts: standardTexts };
}

/** The npm packages the app ships: every package of package-lock.json but the app itself and the dev tools. */
export function npmNotices(lock: unknown, app: string, disk: Disk, standard: ReadonlyMap<string, string>): Notice[] {
  const packages = typeof lock === "object" && lock !== null ? (lock as { packages?: unknown }).packages : undefined;
  if (typeof packages !== "object" || packages === null) throw new NoticeError("package-lock.json lists no packages");
  const notices: Notice[] = [];
  for (const [path, entry] of Object.entries(packages as Record<string, Record<string, unknown>>)) {
    if (path === "" || entry.dev === true || entry.link === true) continue;
    const name =
      typeof entry.name === "string" ? entry.name : path.slice(path.lastIndexOf("node_modules/") + "node_modules/".length);
    const pkg = { name, version: String(entry.version), license: entry.license, authors: [], dir: join(app, path) };
    notices.push(noticeOf(pkg, disk, standard));
  }
  return byName(notices);
}

interface CargoPackage {
  id: string;
  name: string;
  version: string;
  license: string | null;
  authors?: string[];
  /** `null` for the workspace's own crates. */
  source: string | null;
  manifest_path: string;
}

interface CargoNode {
  id: string;
  deps: Array<{ pkg: string; dep_kinds: Array<{ kind: string | null }> }>;
}

/**
 * The crates `root` is built from, by `cargo metadata --filter-platform`: its normal dependencies all the way down
 * (build scripts and dev dependencies do not reach the module), but for the workspace's own crates.
 */
export function cargoNotices(
  metadata: unknown,
  root: string,
  disk: Disk,
  standard: ReadonlyMap<string, string>,
): Notice[] {
  const meta = metadata as { packages?: CargoPackage[]; resolve?: { nodes?: CargoNode[] } | null } | null;
  const packages = new Map((meta?.packages ?? []).map((crate) => [crate.id, crate]));
  const nodes = new Map((meta?.resolve?.nodes ?? []).map((node) => [node.id, node]));
  const start = [...packages.values()].find((crate) => crate.name === root);
  if (start === undefined || nodes.size === 0) throw new NoticeError(`cargo metadata has no dependencies of ${root}`);
  const seen = new Set<string>();
  const stack = [start.id];
  for (let id = stack.pop(); id !== undefined; id = stack.pop()) {
    if (seen.has(id)) continue;
    seen.add(id);
    for (const dep of nodes.get(id)?.deps ?? []) {
      if (dep.dep_kinds.some((kind) => kind.kind === null)) stack.push(dep.pkg);
    }
  }
  const notices: Notice[] = [];
  for (const id of seen) {
    const crate = packages.get(id);
    if (crate === undefined) throw new NoticeError(`cargo metadata has no package ${id}`);
    if (crate.source === null) continue;
    const pkg = {
      name: crate.name,
      version: crate.version,
      license: crate.license,
      authors: crate.authors ?? [],
      dir: dirname(crate.manifest_path),
    };
    notices.push(noticeOf(pkg, disk, standard));
  }
  return byName(notices);
}

/** THIRD-PARTY-NOTICES.txt: the npm packages, then the crates of the WebAssembly module (`null`: none). */
export function noticesText(notices: { npm: readonly Notice[]; cargo: readonly Notice[] | null }): string {
  const out = [
    "THIRD-PARTY NOTICES",
    "",
    "The P2PC web app ships the code of the packages below: the npm packages it bundles (from",
    "apps/web/package-lock.json), and the Rust crates its WebAssembly module is built from (cargo metadata for",
    "crates/p2pc-device-wasm on wasm32-unknown-unknown). Each notice gives the package's name, version and SPDX",
    "license, then its license texts.",
    "",
  ];
  const section = (title: string, list: readonly Notice[]): void => {
    out.push(RULE, `${title} (${list.length})`, RULE, "");
    for (const notice of list) {
      out.push(LINE, `${notice.name} ${notice.version}`, `License: ${notice.license}`);
      if (notice.authors.length > 0) out.push(`Authors: ${notice.authors.join(", ")}`);
      out.push(LINE, "");
      for (const { title, text } of notice.texts) out.push(`--- ${title} ---`, "", text);
    }
  };
  section("npm packages", notices.npm);
  if (notices.cargo === null) out.push(RULE, "Rust crates", RULE, "", "This build has no WebAssembly module.");
  else section("Rust crates", notices.cargo);
  return `${out.join("\n").trimEnd()}\n`;
}

/** The standard license texts in `dir` (build/licenses/), by SPDX ID: `<id>.txt`. */
export function standardTexts(dir: string): Map<string, string> {
  const names = readdirSync(dir).filter((name) => name.endsWith(".txt"));
  return new Map(names.map((name) => [basename(name, ".txt"), readFileSync(join(dir, name), "utf8")]));
}

const DISK: Disk = {
  list: (dir) =>
    readdirSync(dir, { withFileTypes: true })
      .filter((entry) => entry.isFile())
      .map((entry) => entry.name),
  read: (path) => readFileSync(path, "utf8"),
};

/**
 * THIRD-PARTY-NOTICES.txt of the build of `app` (apps/web), with the crates of its WebAssembly module when
 * `cargoMetadata` is the file scripts/build-web.sh writes for it.
 */
export function thirdPartyNotices(app: string, cargoMetadata: string | null): string {
  const standard = standardTexts(join(app, "build", "licenses"));
  const lock: unknown = JSON.parse(readFileSync(join(app, "package-lock.json"), "utf8"));
  const npm = npmNotices(lock, app, DISK, standard);
  if (cargoMetadata === null) return noticesText({ npm, cargo: null });
  let metadata: unknown;
  try {
    metadata = JSON.parse(readFileSync(cargoMetadata, "utf8"));
  } catch {
    throw new NoticeError("apps/web/wasm-pkg/cargo-metadata.json cannot be read: build with scripts/build-web.sh");
  }
  return noticesText({ npm, cargo: cargoNotices(metadata, "p2pc-device-wasm", DISK, standard) });
}
