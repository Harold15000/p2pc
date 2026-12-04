// SPDX-License-Identifier: Apache-2.0
//
// The npm side of `cargo deny check`: every package in package-lock.json, including the dev tools and the optional
// platform binaries, must carry a license that deny.toml's `[licenses] allow` list allows (read from deny.toml itself,
// so the two cannot drift), come from registry.npmjs.org (as `[sources]` allows only crates.io), and have a sha512
// integrity.
//
// Usage: node scripts/check-licenses.mjs   (from apps/web)

import { readFileSync, realpathSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const REGISTRY = "https://registry.npmjs.org/";

/**
 * The `allow` list of the `[licenses]` table of deny.toml.
 * @param {string} toml
 * @returns {string[]}
 */
export function parseAllowList(toml) {
  const section = /^\[licenses\][ \t]*$([\s\S]*?)(?=^\[|(?![\s\S]))/m.exec(toml)?.[1];
  const list = section === undefined ? undefined : /^allow\s*=\s*\[([\s\S]*?)\]/m.exec(section)?.[1];
  if (list === undefined) throw new Error("deny.toml has no [licenses] allow list");
  const withoutComments = list.replace(/#.*$/gm, "");
  return [...withoutComments.matchAll(/"([^"]+)"/g)].map((match) => match[1] ?? "");
}

/** @param {string} text */
function tokenize(text) {
  return text.replace(/([()])/g, " $1 ").trim().split(/\s+/).filter((token) => token !== "");
}

/**
 * Whether the SPDX expression `text` allows use under the `allow` list: `OR` needs one side, `AND` both, and
 * `X WITH Y` must be listed as such.
 * @param {string} text
 * @param {readonly string[]} allow
 */
export function isAllowed(text, allow) {
  const allowed = new Set(allow.map((id) => id.toLowerCase()));
  const tokens = tokenize(text);
  let at = 0;
  const peek = () => tokens[at]?.toUpperCase();

  /** @returns {boolean} */
  const atom = () => {
    const token = tokens[at++];
    if (token === undefined || token === ")" || ["AND", "OR", "WITH"].includes(token.toUpperCase())) {
      throw new Error("malformed");
    }
    if (token === "(") {
      const value = or();
      if (tokens[at++] !== ")") throw new Error("malformed");
      return value;
    }
    if (peek() === "WITH") {
      at++;
      const exception = tokens[at++];
      if (exception === undefined || exception === "(" || exception === ")") throw new Error("malformed");
      return allowed.has(`${token} with ${exception}`.toLowerCase());
    }
    return allowed.has(token.toLowerCase());
  };
  /** @returns {boolean} */
  const and = () => {
    let value = atom();
    while (peek() === "AND") {
      at++;
      value = atom() && value;
    }
    return value;
  };
  /** @returns {boolean} */
  const or = () => {
    let value = and();
    while (peek() === "OR") {
      at++;
      value = and() || value;
    }
    return value;
  };

  try {
    const value = or();
    return at === tokens.length && value;
  } catch {
    return false;
  }
}

/** @param {unknown} license */
function licenseText(license) {
  if (typeof license === "string") return license;
  if (typeof license === "object" && license !== null && typeof (/** @type {{type?: unknown}} */ (license).type) === "string") {
    return /** @type {{type: string}} */ (license).type;
  }
  return null;
}

/**
 * The problems of a package-lock.json (version 3), one line each.
 * @param {unknown} lock
 * @param {readonly string[]} allow
 * @returns {string[]}
 */
export function checkLockfile(lock, allow) {
  const file = /** @type {{ lockfileVersion?: unknown; packages?: Record<string, Record<string, unknown>> }} */ (lock);
  if (file?.lockfileVersion !== 3 || typeof file.packages !== "object" || file.packages === null) {
    return ["package-lock.json: lockfileVersion 3 expected"];
  }
  /** @type {string[]} */
  const problems = [];
  for (const [path, entry] of Object.entries(file.packages)) {
    if (path === "" || entry.link === true) continue; // the app itself
    const name = `${path}@${String(entry.version)}`;
    const license = licenseText(entry.license);
    if (license === null) problems.push(`${name}: no license`);
    else if (!isAllowed(license, allow)) problems.push(`${name}: license "${license}" is not allowed by deny.toml`);
    if (typeof entry.resolved !== "string" || !entry.resolved.startsWith(REGISTRY)) {
      problems.push(`${name}: not from ${REGISTRY}`);
    }
    if (typeof entry.integrity !== "string" || !entry.integrity.startsWith("sha512-")) {
      problems.push(`${name}: no sha512 integrity`);
    }
  }
  return problems;
}

function main() {
  const app = resolve(dirname(fileURLToPath(import.meta.url)), "..");
  const allow = parseAllowList(readFileSync(resolve(app, "../../deny.toml"), "utf8"));
  const lock = JSON.parse(readFileSync(resolve(app, "package-lock.json"), "utf8"));
  const problems = checkLockfile(lock, allow);
  for (const problem of problems) console.error(problem);
  if (problems.length > 0) process.exit(1);
  const count = Object.keys(lock.packages).length - 1;
  console.log(`licenses: ${count} npm packages, all from ${REGISTRY} under licenses deny.toml allows`);
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href) main();
