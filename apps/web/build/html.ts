// SPDX-License-Identifier: Apache-2.0
//
// Subresource Integrity for the built index.html (H2 §9.5): every script and stylesheet it loads gets the SHA-384 of
// the file this build wrote. It guards against a cache or an edge that alters a bundle, not against a host that also
// alters index.html (§9.6). The page is the build's own output, so a tag that does not fit (an inline script, a file
// of another origin) is an error of the build, not something to skip.

import { createHash } from "node:crypto";

import { contentSecurityPolicy } from "./csp.ts";

export class HtmlError extends Error {
  override name = "HtmlError";
}

const CHARSET = /<meta\s+charset=["']?utf-8["']?\s*\/?>/gi;
const CSP_META = /<meta\s[^>]*http-equiv=["']?content-security-policy/i;

function escapeAttribute(value: string): string {
  return value.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;");
}

/**
 * `html` with the CSP of `relays` in a <meta> tag right after `<meta charset>` (§9.5), so that it comes before every
 * script, stylesheet and link it governs. Without `frame-ancestors`, which works only as a header.
 */
export function withCspMeta(html: string, relays: readonly string[]): string {
  if (CSP_META.test(html)) throw new HtmlError("index.html has a CSP of its own; the build writes it");
  const charsets = [...html.matchAll(CHARSET)];
  const charset = charsets[0];
  if (charsets.length !== 1 || charset === undefined) {
    throw new HtmlError('index.html needs exactly one <meta charset="utf-8">, first in <head>');
  }
  const end = charset.index + charset[0].length;
  const lineStart = html.lastIndexOf("\n", charset.index) + 1;
  const indent = html.slice(lineStart, charset.index);
  const csp = escapeAttribute(contentSecurityPolicy(relays, { meta: true }));
  const meta = `<meta http-equiv="Content-Security-Policy" content="${csp}" />`;
  return `${html.slice(0, end)}\n${/^[ \t]*$/.test(indent) ? indent : ""}${meta}${html.slice(end)}`;
}

export function integrityOf(bytes: Uint8Array): string {
  return `sha384-${createHash("sha384").update(bytes).digest("base64")}`;
}

const TAG = /<(script|link)\b([^>]*)>/gi;
const ATTRIBUTE = /([^\s=/>]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;

function attributes(text: string): Map<string, string> {
  const found = new Map<string, string>();
  for (const match of text.matchAll(ATTRIBUTE)) {
    const name = match[1];
    if (name !== undefined) found.set(name.toLowerCase(), match[2] ?? match[3] ?? match[4] ?? "");
  }
  return found;
}

/** The build's file that a URL of the page names (`/assets/x.js` → `assets/x.js`); `null` for another origin. */
function fileOf(url: string): string | null {
  if (!url.startsWith("/") || url.startsWith("//")) return null;
  return url.slice(1).split(/[?#]/, 1)[0] ?? null;
}

/** `html` with an `integrity` attribute on every script and stylesheet, from the build's `files` (path → bytes). */
export function addIntegrity(html: string, files: ReadonlyMap<string, Uint8Array>): string {
  return html.replace(TAG, (tag: string, name: string, rest: string) => {
    const attrs = attributes(rest);
    let url: string | undefined;
    if (name.toLowerCase() === "script") {
      url = attrs.get("src");
      if (url === undefined) throw new HtmlError("index.html has an inline script, which the CSP blocks");
    } else {
      const rel = (attrs.get("rel") ?? "").toLowerCase().split(/\s+/);
      if (!rel.includes("stylesheet") && !rel.includes("modulepreload")) return tag;
      url = attrs.get("href");
      if (url === undefined) throw new HtmlError("index.html has a stylesheet link without href");
    }
    if (attrs.has("integrity")) throw new HtmlError(`${url} already has an integrity attribute`);
    const file = fileOf(url);
    const bytes = file === null ? undefined : files.get(file);
    if (bytes === undefined) throw new HtmlError(`${url} is not a file of this build`);
    const end = tag.endsWith("/>") ? tag.length - 2 : tag.length - 1;
    return `${tag.slice(0, end).trimEnd()} integrity="${integrityOf(bytes)}"${tag.slice(end)}`;
  });
}
