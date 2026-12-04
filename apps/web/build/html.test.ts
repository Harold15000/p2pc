// SPDX-License-Identifier: Apache-2.0

import { createHash } from "node:crypto";

import { describe, expect, it } from "vitest";

import { contentSecurityPolicy } from "./csp";
import { HtmlError, addIntegrity, integrityOf, withCspMeta } from "./html";

const JS = new TextEncoder().encode("console.log(1)");
const CSS = new TextEncoder().encode("body{margin:0}");
const FILES = new Map([
  ["assets/index-abc.js", JS],
  ["assets/index-def.css", CSS],
]);

function sha384(bytes: Uint8Array): string {
  return `sha384-${createHash("sha384").update(bytes).digest("base64")}`;
}

describe("integrityOf", () => {
  it("is the SHA-384 of the bytes, in SRI form", () => {
    expect(integrityOf(JS)).toBe(sha384(JS));
  });
});

describe("addIntegrity (H2 §9.5: SRI on every script and stylesheet)", () => {
  it("adds the integrity of every script and stylesheet that index.html loads", () => {
    const html =
      '<head><script type="module" crossorigin src="/assets/index-abc.js"></script>\n' +
      '<link rel="stylesheet" crossorigin href="/assets/index-def.css">\n' +
      '<link rel="manifest" href="/manifest.webmanifest">\n' +
      '<link rel="icon" href="/icons/icon-192.png" type="image/png"></head>';
    expect(addIntegrity(html, FILES)).toBe(
      `<head><script type="module" crossorigin src="/assets/index-abc.js" integrity="${sha384(JS)}"></script>\n` +
        `<link rel="stylesheet" crossorigin href="/assets/index-def.css" integrity="${sha384(CSS)}">\n` +
        '<link rel="manifest" href="/manifest.webmanifest">\n' +
        '<link rel="icon" href="/icons/icon-192.png" type="image/png"></head>',
    );
  });

  it("refuses an inline script, which the CSP would block anyway", () => {
    expect(() => addIntegrity("<script>alert(1)</script>", FILES)).toThrow(HtmlError);
  });

  it("refuses a script or a stylesheet that is not one of the build's files", () => {
    expect(() => addIntegrity('<script type="module" src="https://cdn.example.com/x.js"></script>', FILES)).toThrow(
      "not a file of this build",
    );
    expect(() => addIntegrity('<link rel="stylesheet" href="/assets/other.css">', FILES)).toThrow(
      "not a file of this build",
    );
    expect(() => addIntegrity('<link rel="modulepreload" href="/assets/other.js">', FILES)).toThrow(
      "not a file of this build",
    );
  });

  it("refuses a tag that already names an integrity, rather than keep two", () => {
    expect(() => addIntegrity('<script src="/assets/index-abc.js" integrity="sha384-x"></script>', FILES)).toThrow(
      HtmlError,
    );
  });
});

describe("withCspMeta (H2 §9.5: index.html repeats the CSP)", () => {
  const RELAYS = ["https://relay.example.com", "https://*.relay.example.net"];

  it("puts the CSP right after the charset, before anything it governs", () => {
    const html = '<head>\n    <meta charset="utf-8" />\n    <link rel="manifest" href="/manifest.webmanifest" />';
    expect(withCspMeta(html, RELAYS)).toBe(
      '<head>\n    <meta charset="utf-8" />\n' +
        `    <meta http-equiv="Content-Security-Policy" content="${contentSecurityPolicy(RELAYS, { meta: true })}" />\n` +
        '    <link rel="manifest" href="/manifest.webmanifest" />',
    );
  });

  it("refuses a page without exactly one charset, or with a CSP of its own", () => {
    expect(() => withCspMeta("<head><title>x</title></head>", RELAYS)).toThrow(HtmlError);
    expect(() => withCspMeta('<meta charset="utf-8" /><meta charset="utf-8" />', RELAYS)).toThrow(HtmlError);
    expect(() =>
      withCspMeta('<meta charset="utf-8" /><meta http-equiv="content-security-policy" content="x" />', RELAYS),
    ).toThrow(HtmlError);
  });
});
