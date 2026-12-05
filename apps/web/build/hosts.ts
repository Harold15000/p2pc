// SPDX-License-Identifier: Apache-2.0
//
// The configuration of each static host (deploy/web/, H2 §9.5 and §9.6), made from the headers of csp.ts so that the
// headers and the CSP cannot drift: Cloudflare Pages' `_headers` (which the build also writes into dist/), Vercel's
// `vercel.json`, and a sample nginx site. Each one sends the headers of §9.5 on every path and lets browsers keep the
// files of `assets/`, which are named after a hash of their content, for a year. Every other file is checked with the
// host on each load (the default of Cloudflare Pages and Vercel), so a release reaches the browser at once.
// scripts/deploy-configs.ts writes them for the relay list of a build.

import { securityHeaders } from "./csp.ts";

/** A host's config cannot carry these headers. The message says why. */
export class HostConfigError extends Error {
  override name = "HostConfigError";
}

/** How long browsers keep the files of `assets/`: their names change with their content. */
export const ASSET_CACHE_CONTROL = "public, max-age=31536000, immutable";

/** Cloudflare Pages reads `_headers` lines up to this long, the whole line counted. */
const CLOUDFLARE_MAX_LINE = 2000;
/** Vercel's longest header value (its schema of `vercel.json`). */
const VERCEL_MAX_VALUE = 32768;

const NOTE = "Made by apps/web/build/hosts.ts from the headers of apps/web/build/csp.ts: edit those, not this file.";

type Headers = ReadonlyArray<readonly [string, string]>;

const ASSET_HEADERS: Headers = [["Cache-Control", ASSET_CACHE_CONTROL]];

/** Cloudflare Pages' `_headers`: a path pattern, then its indented `Name: value` lines. */
export function cloudflareHeaders(relays: readonly string[]): string {
  const rule = (path: string, headers: Headers) => [path, ...headers.map(([name, value]) => `  ${name}: ${value}`)];
  const lines = [
    `# The headers of H2 spec §9.5 for Cloudflare Pages. ${NOTE}`,
    ...rule("/*", securityHeaders(relays)),
    "",
    ...rule("/assets/*", ASSET_HEADERS),
  ];
  for (const line of lines) {
    if (line.length > CLOUDFLARE_MAX_LINE) {
      throw new HostConfigError(
        `_headers: a line of ${line.length} characters is longer than the 2,000 characters Cloudflare Pages reads; ` +
          "the relay list (P2PC_WEB_RELAYS) is too long",
      );
    }
  }
  return `${lines.join("\n")}\n`;
}

/** Reads a `_headers` file: path patterns, each followed by its indented `Name: value` lines. */
export function parseCloudflareHeaders(text: string): Record<string, Record<string, string>> {
  const rules: Record<string, Record<string, string>> = {};
  let current: Record<string, string> | null = null;
  for (const line of text.split("\n")) {
    if (line.trim() === "" || line.trimStart().startsWith("#")) continue;
    if (!/^\s/.test(line)) {
      current = {};
      rules[line.trim()] = current;
      continue;
    }
    const colon = line.indexOf(":");
    if (current === null || colon < 0) throw new Error(`malformed _headers line: ${line}`);
    current[line.slice(0, colon).trim()] = line.slice(colon + 1).trim();
  }
  return rules;
}

/**
 * Vercel's `vercel.json`, for a deployment of the built files as they are (deploy/web/README.md). The paths are
 * matched with unnamed groups only: in a rule with a named one, Vercel reads every `:name` in a value as a parameter,
 * and the CSP is full of `https:`.
 */
export function vercelConfig(relays: readonly string[]): string {
  const rule = (source: string, headers: Headers) => {
    for (const [name, value] of headers) {
      if (value.length > VERCEL_MAX_VALUE) {
        throw new HostConfigError(`vercel.json: ${name} is longer than the ${VERCEL_MAX_VALUE} characters Vercel takes`);
      }
    }
    return { source, headers: headers.map(([key, value]) => ({ key, value })) };
  };
  const config = {
    $schema: "https://openapi.vercel.sh/vercel.json",
    headers: [rule("/(.*)", securityHeaders(relays)), rule("/assets/(.*)", ASSET_HEADERS)],
  };
  return `${JSON.stringify(config, null, 2)}\n`;
}

/** `value` as one quoted nginx word. nginx would read a `"` or a `\` as the end or an escape, and a `$` as a variable. */
function nginxWord(value: string): string {
  if (/["\\$\r\n]/.test(value)) {
    throw new HostConfigError(`nginx: ${JSON.stringify(value)} cannot be written as one quoted word`);
  }
  return `"${value}"`;
}

/** A sample nginx site: plain HTTP redirected, and the built files served over HTTPS with the headers of §9.5. */
export function nginxConfig(relays: readonly string[]): string {
  const headers = securityHeaders(relays).map(([name, value]) => `    add_header ${name} ${nginxWord(value)} always;`);
  return `# A sample nginx site for the P2PC web app (H2 spec §9.5 and §9.6). ${NOTE}
#
# Put the contents of apps/web/dist (scripts/build-web.sh) in \`root\`, and set \`server_name\` and the certificate paths.
# Serve it over HTTPS only: browsers give a page that came over plain HTTP no WebCrypto, no service worker and no camera.
# Deploy a release's web build before its app update (deploy/web/README.md).

server {
    listen 80;
    listen [::]:80;
    server_name web.example.invalid;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl;
    listen [::]:443 ssl;
    server_name web.example.invalid;
    ssl_certificate /etc/ssl/p2pc-web/fullchain.pem;
    ssl_certificate_key /etc/ssl/p2pc-web/privkey.pem;

    root /srv/p2pc-web;
    index index.html;
    charset utf-8;
    server_tokens off;

    # The headers of H2 spec §9.5, on every response. Only this level adds headers: nginx drops all of them in a
    # location that has an add_header of its own.
${headers.join("\n")}

    # The pages (/, /pair and /invite: each a directory with the same index.html), the service worker,
    # web-manifest.json and the rest: checked with the server on every load, so that a new release reaches the browser
    # at once.
    location / {
        try_files $uri $uri/ =404;
        expires -1;
    }

    # Named after a hash of their content: they never change.
    location /assets/ {
        expires 1y;
    }

    # Not every mime.types file knows WebAssembly, and a browser compiles the module while it downloads only when it
    # comes as application/wasm.
    location ~ ^/assets/[A-Za-z0-9._~-]+\\.wasm$ {
        types { application/wasm wasm; }
        expires 1y;
    }

    location = /manifest.webmanifest {
        types { application/manifest+json webmanifest; }
        expires -1;
    }
}
`;
}

/** The config file of each host, by its name in deploy/web/. */
export function hostConfigs(relays: readonly string[]): Array<[string, string]> {
  return [
    ["_headers", cloudflareHeaders(relays)],
    ["vercel.json", vercelConfig(relays)],
    ["nginx.conf", nginxConfig(relays)],
  ];
}
