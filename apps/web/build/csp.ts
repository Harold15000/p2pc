// SPDX-License-Identifier: Apache-2.0
//
// The security headers of H2 §9.5, made from the build's relay list. The static host sends them (the `_headers` file
// this build writes, in Cloudflare Pages' format; T2-34's configs for the other hosts take them from the same place),
// and `index.html` repeats the CSP in a <meta> tag for a host that drops headers. One function makes both, so the two
// cannot drift; a test parses them back.

/** The beta's relays (§10.2, §10.3): n0's public relays. The official build adds ours once it runs (O-3). */
export const DEFAULT_WEB_RELAYS: readonly string[] = ["https://*.relay.n0.iroh.link"];

/** `P2PC_WEB_RELAYS` holds something that is not a relay origin. The message names the entry. */
export class RelayListError extends Error {
  override name = "RelayListError";
}

const LABEL = "[a-z0-9](?:[a-z0-9-]*[a-z0-9])?";
// `https://host[:port]`, where the host may start with `*.` (any subdomain) and has at least two labels after it.
const HTTPS_ORIGIN = new RegExp(`^https://(\\*\\.)?(${LABEL}(?:\\.${LABEL})+)(?::(\\d{1,5}))?$`);
const LOCALHOST_ORIGIN = /^http:\/\/localhost(?::(\d{1,5}))?$/;

function checkPort(port: string | undefined): boolean {
  return port === undefined || (Number(port) >= 1 && Number(port) <= 65535);
}

function parseOrigin(entry: string): string {
  const origin = entry.toLowerCase();
  const https = HTTPS_ORIGIN.exec(origin);
  if (https !== null) {
    const host = https[2] ?? "";
    if (/^[0-9.]+$/.test(host)) throw new RelayListError(`P2PC_WEB_RELAYS: "${entry}" is an IP address, not a DNS name`);
    if (!checkPort(https[3])) throw new RelayListError(`P2PC_WEB_RELAYS: "${entry}" has an invalid port`);
    return origin;
  }
  const local = LOCALHOST_ORIGIN.exec(origin);
  if (local !== null && checkPort(local[1])) return origin;
  throw new RelayListError(
    `P2PC_WEB_RELAYS: "${entry}" is not a relay origin (https://relay.example.com, https://*.example.com, ` +
      "or http://localhost:<port> for a development relay)",
  );
}

/** The relay origins of `P2PC_WEB_RELAYS` (comma- or space-separated), or the default list when it is empty. */
export function parseRelayList(text: string | undefined): string[] {
  const entries = (text ?? "").split(/[\s,]+/).filter((entry) => entry !== "");
  if (entries.length === 0) return [...DEFAULT_WEB_RELAYS];
  const origins: string[] = [];
  for (const entry of entries) {
    const origin = parseOrigin(entry);
    if (!origins.includes(origin)) origins.push(origin);
  }
  return origins;
}

/**
 * The `connect-src` sources of the relays. A browser reaches a relay with HTTPS (the latency probe) and with a
 * WebSocket, and CSP matches a `wss:` URL only against a source that says `wss:`, so each origin is listed twice.
 */
export function connectSources(relays: readonly string[]): string[] {
  return relays.flatMap((origin) => [origin, origin.replace(/^https:/, "wss:").replace(/^http:/, "ws:")]);
}

/** The CSP of §9.5. The <meta> copy leaves out `frame-ancestors`, which works only as a header. */
export function contentSecurityPolicy(relays: readonly string[], options: { meta?: boolean } = {}): string {
  const directives = [
    "default-src 'none'",
    "script-src 'self' 'wasm-unsafe-eval'",
    "style-src 'self'",
    "img-src 'self' data: blob:",
    "media-src 'self' blob:",
    "font-src 'self'",
    "manifest-src 'self'",
    "worker-src 'self'",
    ["connect-src 'self'", ...connectSources(relays)].join(" "),
    ...(options.meta === true ? [] : ["frame-ancestors 'none'"]),
    "base-uri 'none'",
    "form-action 'none'",
    "require-trusted-types-for 'script'",
    "trusted-types 'none'",
  ];
  return directives.join("; ");
}

/** Every header of §9.5, in its order. */
export function securityHeaders(relays: readonly string[]): Array<[string, string]> {
  return [
    ["Content-Security-Policy", contentSecurityPolicy(relays)],
    ["X-Content-Type-Options", "nosniff"],
    ["Referrer-Policy", "no-referrer"],
    ["Permissions-Policy", "camera=(self), microphone=(self), geolocation=(), payment=(), usb=()"],
    ["Cross-Origin-Opener-Policy", "same-origin"],
    ["Strict-Transport-Security", "max-age=31536000"],
  ];
}

/** The headers as a `_headers` file (Cloudflare Pages), for every path. */
export function headersFile(relays: readonly string[]): string {
  const lines = securityHeaders(relays).map(([name, value]) => `  ${name}: ${value}`);
  return `/*\n${lines.join("\n")}\n`;
}

/** Reads a `_headers` file: path patterns, each followed by its indented `Name: value` lines. */
export function parseHeadersFile(text: string): Record<string, Record<string, string>> {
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
