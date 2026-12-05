// SPDX-License-Identifier: Apache-2.0
//
// The configs of the static hosts (deploy/web/, H2 §9.5): each one sends the headers of §9.5 on every path (SI-H2-12:
// a test parses the deployed header files), and the files in deploy/web/ are what build/hosts.ts makes for the default
// relay list, so the headers and the CSP cannot drift.

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import { DEFAULT_WEB_RELAYS } from "./csp";
import {
  ASSET_CACHE_CONTROL,
  HostConfigError,
  cloudflareHeaders,
  hostConfigs,
  nginxConfig,
  parseCloudflareHeaders,
  vercelConfig,
} from "./hosts";
import { NAVIGATIONS, PAGE_FILES } from "./pages";

const DEPLOY = fileURLToPath(new URL("../../../deploy/web/", import.meta.url));
const RELAYS = ["https://relay.example.com"];
const CONNECT = "https://relay.example.com wss://relay.example.com";
const DEFAULT_CONNECT = "https://*.relay.n0.iroh.link wss://*.relay.n0.iroh.link";

/** The headers of H2 §9.5, with these `connect-src` sources. */
function specHeaders(connect: string): Record<string, string> {
  return {
    "Content-Security-Policy":
      "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data: blob:; " +
      `media-src 'self' blob:; font-src 'self'; manifest-src 'self'; worker-src 'self'; connect-src 'self' ${connect}; ` +
      "frame-ancestors 'none'; base-uri 'none'; form-action 'none'; require-trusted-types-for 'script'; " +
      "trusted-types 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(self), microphone=(self), geolocation=(), payment=(), usb=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Strict-Transport-Security": "max-age=31536000",
  };
}

/** Enough relays to make the CSP longer than a line of Cloudflare's `_headers` may be. */
function manyRelays(): string[] {
  return Array.from({ length: 40 }, (_, i) => `https://relay-${i}.some-long-relay-domain.example.com`);
}

interface Vercel {
  headers: Array<{ source: string; headers: Array<{ key: string; value: string }> }>;
}

function vercelRules(text: string): Record<string, Record<string, string>> {
  const config = JSON.parse(text) as Vercel;
  return Object.fromEntries(
    config.headers.map((rule) => [rule.source, Object.fromEntries(rule.headers.map((h) => [h.key, h.value]))]),
  );
}

/** A directive of an nginx config: its name, its arguments, and its block. */
interface Directive {
  name: string;
  args: string[];
  block: Directive[] | null;
}

/** Reads an nginx config: words, "quoted words", `;`, blocks in braces, and `#` comments. Enough for this sample. */
function parseNginx(text: string): Directive[] {
  const tokens = [...text.replace(/#[^\n]*/g, "").matchAll(/"([^"]*)"|([{};])|([^\s{};"]+)/g)].map((m) =>
    m[1] !== undefined ? { word: m[1] } : m[2] !== undefined ? { punct: m[2] } : { word: m[3] ?? "" },
  );
  let at = 0;
  const parseBlock = (): Directive[] => {
    const directives: Directive[] = [];
    while (at < tokens.length && tokens[at]?.punct !== "}") {
      const args: string[] = [];
      while (tokens[at]?.word !== undefined) args.push(tokens[at++]?.word ?? "");
      const [name, ...rest] = args;
      if (name === undefined) throw new Error(`nginx: a directive has no name at token ${at}`);
      const end = tokens[at++]?.punct;
      if (end === ";") {
        directives.push({ name, args: rest, block: null });
      } else if (end === "{") {
        directives.push({ name, args: rest, block: parseBlock() });
        if (tokens[at++]?.punct !== "}") throw new Error(`nginx: the block of ${name} is not closed`);
      } else {
        throw new Error(`nginx: ${name} ends without ; or {`);
      }
    }
    return directives;
  };
  const config = parseBlock();
  if (at !== tokens.length) throw new Error("nginx: a } closes nothing");
  return config;
}

function named(directives: Directive[], name: string, ...args: string[]): Directive[] {
  return directives.filter((d) => d.name === name && args.every((arg, i) => d.args[i] === arg));
}

function only(directives: Directive[], name: string, ...args: string[]): Directive {
  const found = named(directives, name, ...args);
  expect(found, `${name} ${args.join(" ")}`).toHaveLength(1);
  return found[0] as Directive;
}

/** The headers the TLS server of an nginx config adds, with each `add_header` checked to apply to every response. */
function nginxHeaders(text: string): Record<string, string> {
  const servers = named(parseNginx(text), "server");
  const tls = servers.filter((server) => named(server.block ?? [], "listen", "443", "ssl").length > 0);
  expect(tls).toHaveLength(1);
  const headers: Record<string, string> = {};
  for (const directive of named(tls[0]?.block ?? [], "add_header")) {
    const [name, value, always, ...rest] = directive.args;
    expect(always, name).toBe("always");
    expect(rest).toEqual([]);
    headers[name ?? ""] = value ?? "";
  }
  return headers;
}

/** Every `add_header` below the top level of a server: nginx drops the server's own headers wherever there is one. */
function nestedAddHeaders(directives: Directive[], depth = 0): string[] {
  return directives.flatMap((d) => [
    ...(d.name === "add_header" && depth > 1 ? [d.args[0] ?? ""] : []),
    ...nestedAddHeaders(d.block ?? [], depth + 1),
  ]);
}

/**
 * The block of the location nginx picks for a path in a server: an exact (`=`) match, else the first regular expression
 * (`~`) that matches, else the longest prefix. Enough for this sample, which has no `^~` and no `~*`.
 */
function nginxLocation(server: Directive[], path: string): Directive[] {
  const locations = named(server, "location");
  const exact = locations.find((l) => l.args[0] === "=" && l.args[1] === path);
  if (exact !== undefined) return exact.block ?? [];
  const regex = locations.find((l) => l.args[0] === "~" && new RegExp(l.args[1] ?? "(?!)").test(path));
  if (regex !== undefined) return regex.block ?? [];
  const prefixes = locations.filter((l) => l.args.length === 1 && path.startsWith(l.args[0] ?? "\0"));
  const longest = prefixes.sort((a, b) => (b.args[0]?.length ?? 0) - (a.args[0]?.length ?? 0))[0];
  expect(longest, `no location for ${path}`).toBeDefined();
  return longest?.block ?? [];
}

/**
 * What a location's `try_files $uri $uri/ =404` serves for a path from the files of a build: the file, else the
 * directory's `index` file, else the status.
 */
function nginxTryFiles(server: Directive[], location: Directive[], path: string, build: Set<string>): string | number {
  const index = only(server, "index").args;
  const file = path.slice(1);
  for (const option of only(location, "try_files").args) {
    if (option === "$uri") {
      if (build.has(file)) return file;
    } else if (option === "$uri/") {
      const dir = file === "" || file.endsWith("/") ? file : `${file}/`;
      const found = index.map((name) => `${dir}${name}`).find((name) => build.has(name));
      if (found !== undefined) return found;
    } else if (option.startsWith("=")) {
      return Number(option.slice(1));
    } else {
      throw new Error(`nginx: try_files ${option} is not modelled`);
    }
  }
  throw new Error("nginx: try_files ends without a status");
}

/** Whether a Cloudflare Pages rule (`/*`-style splat) or a Vercel source (`/(.*)`-style pattern) matches a path. */
function hostRuleMatches(rule: string, path: string, host: "cloudflare" | "vercel"): boolean {
  const pattern =
    host === "cloudflare"
      ? rule.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*")
      : rule.replace(/\./g, "\\.").replace(/\\\.\*/g, ".*");
  return new RegExp(`^${pattern}$`).test(path);
}

describe("every host, on the pages a link opens", () => {
  it("sends the headers of §9.5 on /, /pair and /invite, and never the assets' immutable caching", () => {
    const cloudflare = parseCloudflareHeaders(cloudflareHeaders(RELAYS));
    const vercel = vercelRules(vercelConfig(RELAYS));
    for (const path of NAVIGATIONS) {
      for (const [host, rules] of [
        ["cloudflare", cloudflare],
        ["vercel", vercel],
      ] as const) {
        const matched = Object.entries(rules).filter(([rule]) => hostRuleMatches(rule, path, host));
        const headers = Object.assign({}, ...matched.map(([, value]) => value)) as Record<string, string>;
        expect(headers, `${host} ${path}`).toEqual(specHeaders(CONNECT));
      }
    }
    expect(hostRuleMatches("/assets/*", "/assets/index-1a2b.js", "cloudflare")).toBe(true);
    expect(hostRuleMatches("/assets/(.*)", "/assets/index-1a2b.js", "vercel")).toBe(true);
  });
});

describe("cloudflareHeaders (Cloudflare Pages)", () => {
  it("sets every header of §9.5 on every path, and caches the hashed assets for good", () => {
    expect(parseCloudflareHeaders(cloudflareHeaders(RELAYS))).toEqual({
      "/*": specHeaders(CONNECT),
      "/assets/*": { "Cache-Control": ASSET_CACHE_CONTROL },
    });
    expect(ASSET_CACHE_CONTROL).toBe("public, max-age=31536000, immutable");
  });

  it("refuses a relay list that makes a line longer than Cloudflare reads (2,000 characters)", () => {
    expect(() => cloudflareHeaders(manyRelays())).toThrow(HostConfigError);
    expect(() => cloudflareHeaders(manyRelays())).toThrow(/2,000 characters/);
  });
});

describe("parseCloudflareHeaders", () => {
  it("reads rules, comments and blank lines, and refuses a header outside a rule", () => {
    expect(parseCloudflareHeaders("# a comment\n/a\n  X-One: 1\n\n/b/*\n  X-Two: two: 2\n")).toEqual({
      "/a": { "X-One": "1" },
      "/b/*": { "X-Two": "two: 2" },
    });
    expect(() => parseCloudflareHeaders("  X-One: 1\n")).toThrow(/malformed/);
  });
});

describe("vercelConfig (Vercel)", () => {
  it("sets every header of §9.5 on every path, and caches the hashed assets for good", () => {
    expect(vercelRules(vercelConfig(RELAYS))).toEqual({
      "/(.*)": specHeaders(CONNECT),
      "/assets/(.*)": { "Cache-Control": ASSET_CACHE_CONTROL },
    });
  });

  it("matches paths with unnamed groups only: with a named one, Vercel reads the `:` of `https:` as a parameter", () => {
    const config = JSON.parse(vercelConfig(RELAYS)) as Vercel;
    for (const rule of config.headers) expect(rule.source).not.toMatch(/:/);
  });
});

describe("nginxConfig (the nginx sample)", () => {
  it("adds every header of §9.5 to every response of the HTTPS server, and only at the server's level", () => {
    const text = nginxConfig(RELAYS);
    expect(nginxHeaders(text)).toEqual(specHeaders(CONNECT));
    expect(nestedAddHeaders(parseNginx(text))).toEqual([]);
  });

  it("redirects plain HTTP to HTTPS", () => {
    const plain = named(parseNginx(nginxConfig(RELAYS)), "server").find(
      (server) => named(server.block ?? [], "listen", "80").length > 0,
    );
    expect(only(plain?.block ?? [], "return").args).toEqual(["301", "https://$host$request_uri"]);
  });

  it("serves /pair with its page, revalidates every file but the hashed assets, and types the module", () => {
    const tls = named(parseNginx(nginxConfig(RELAYS)), "server").find(
      (server) => named(server.block ?? [], "listen", "443", "ssl").length > 0,
    );
    const server = tls?.block ?? [];
    const root = only(server, "location", "/").block ?? [];
    expect(only(root, "try_files").args).toEqual(["$uri", "$uri/", "=404"]);
    expect(only(root, "expires").args).toEqual(["-1"]);
    expect(only(only(server, "location", "/assets/").block ?? [], "expires").args).toEqual(["1y"]);
    const wasm = only(server, "location", "~", "^/assets/[A-Za-z0-9._~-]+\\.wasm$").block ?? [];
    expect(only(only(wasm, "types").block ?? [], "application/wasm").args).toEqual(["wasm"]);
    expect(only(wasm, "expires").args).toEqual(["1y"]);
    const manifest = only(server, "location", "=", "/manifest.webmanifest").block ?? [];
    expect(only(only(manifest, "types").block ?? [], "application/manifest+json").args).toEqual(["webmanifest"]);
    expect(only(manifest, "expires").args).toEqual(["-1"]);
  });

  it("answers every path a link opens with the page, revalidated, and a path the build has no page for with 404", () => {
    const tls = named(parseNginx(nginxConfig(RELAYS)), "server").find(
      (server) => named(server.block ?? [], "listen", "443", "ssl").length > 0,
    );
    const server = tls?.block ?? [];
    const build = new Set([...PAGE_FILES, "assets/index-1a2b.js", "manifest.webmanifest"]);
    for (const path of NAVIGATIONS) {
      const location = nginxLocation(server, path);
      expect(only(location, "expires").args, path).toEqual(["-1"]);
      const served = nginxTryFiles(server, location, path, build);
      expect(served, path).toMatch(/(^|\/)index\.html$/);
      expect(PAGE_FILES, path).toContain(served);
    }
    expect(nginxTryFiles(server, nginxLocation(server, "/invite"), "/invite", build)).toBe("invite/index.html");
    const withoutInvite = new Set([...build].filter((file) => file !== "invite/index.html"));
    expect(nginxTryFiles(server, nginxLocation(server, "/invite"), "/invite", withoutInvite)).toBe(404);
  });

  it("refuses a value that nginx would not read as one quoted word", () => {
    for (const relay of ['https://relay.example.com"', "https://relay.example.com$x", "https://relay.example.com\\"]) {
      expect(() => nginxConfig([relay]), relay).toThrow(HostConfigError);
    }
  });
});

describe("deploy/web/ (SI-H2-12)", () => {
  it("holds the configs build/hosts.ts makes for the default relays", () => {
    for (const [name, text] of hostConfigs(DEFAULT_WEB_RELAYS)) {
      const committed = readFileSync(`${DEPLOY}${name}`, "utf8");
      expect(committed, `deploy/web/${name} is stale: run npm --prefix apps/web run deploy-configs -- deploy/web`).toBe(
        text,
      );
    }
    expect(hostConfigs(DEFAULT_WEB_RELAYS).map(([name]) => name)).toEqual(["_headers", "vercel.json", "nginx.conf"]);
  });

  it("sends the headers of §9.5 from every host's file, as each host reads it", () => {
    const file = (name: string) => readFileSync(`${DEPLOY}${name}`, "utf8");
    expect(parseCloudflareHeaders(file("_headers"))["/*"]).toEqual(specHeaders(DEFAULT_CONNECT));
    expect(vercelRules(file("vercel.json"))["/(.*)"]).toEqual(specHeaders(DEFAULT_CONNECT));
    expect(nginxHeaders(file("nginx.conf"))).toEqual(specHeaders(DEFAULT_CONNECT));
  });
});
