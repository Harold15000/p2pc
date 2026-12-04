// SPDX-License-Identifier: Apache-2.0
//
// Which relays this build may use (H2 §9.5): the browser connects only where the CSP's `connect-src` allows, and the
// build lists its relay origins there. These functions follow p2pc-net's `web_app_allows` and `source_matches`
// (crates/p2pc-net/src/relays.rs), which the hub uses to check its own relay map against a web build's list.

/** A host as compared: lowercase, without the trailing dot of a fully qualified name. */
function normalizeHost(host: string): string {
  return host.replace(/\.+$/, "").toLowerCase();
}

/** Whether `host` is a subdomain of `domain` (whole labels; not `domain` itself). Both normalized. */
function isStrictSubdomain(host: string, domain: string): boolean {
  return host.length > domain.length + 1 && host.endsWith(domain) && host[host.length - domain.length - 1] === ".";
}

function defaultPort(scheme: string): number | null {
  return scheme === "https" ? 443 : scheme === "http" ? 80 : null;
}

/** CSP host-source matching, as much as relay origins need: `scheme://host[:port]`, the host may start with `*.`. */
function sourceMatches(source: string, scheme: string, host: string, port: number): boolean {
  const trimmed = source.trim();
  const split = trimmed.indexOf("://");
  if (split < 0 || trimmed.slice(0, split).toLowerCase() !== scheme) return false;
  const authority = trimmed.slice(split + 3).split("/")[0] ?? "";
  const colon = authority.lastIndexOf(":");
  let sourceHost = authority;
  let sourcePort = defaultPort(scheme);
  if (colon >= 0) {
    const digits = authority.slice(colon + 1);
    if (!/^\d{1,5}$/.test(digits) || Number(digits) > 65535) return false;
    sourceHost = authority.slice(0, colon);
    sourcePort = Number(digits);
  }
  if (sourcePort !== port) return false;
  const normalized = normalizeHost(sourceHost);
  return normalized.startsWith("*.") ? isStrictSubdomain(host, normalized.slice(2)) : normalized === host;
}

function isIpLiteral(hostname: string): boolean {
  // The URL parser writes IPv6 in brackets and every IPv4 form as four decimal numbers.
  return hostname.startsWith("[") || /^\d+\.\d+\.\d+\.\d+$/.test(hostname);
}

/** Whether the relay origins `allowed` (this build's `connect-src` list) allow the relay URL `relay`. */
export function relayAllowed(relay: string, allowed: readonly string[]): boolean {
  let url: URL;
  try {
    url = new URL(relay);
  } catch {
    return false;
  }
  const scheme = url.protocol.slice(0, -1);
  if (url.hostname === "" || isIpLiteral(url.hostname)) return false;
  const port = url.port === "" ? defaultPort(scheme) : Number(url.port);
  if (port === null) return false;
  const host = normalizeHost(url.hostname);
  return allowed.some((source) => sourceMatches(source, scheme, host, port));
}

/**
 * Whether this build can reach a hub through `relays`: there is at least one, and every one is allowed, because the
 * hub may be at home on any relay of its map and a browser reaches it only there (p2pc-net `check_relay_map`).
 */
export function relaysAllowed(relays: readonly string[], allowed: readonly string[]): boolean {
  return relays.length > 0 && relays.every((relay) => relayAllowed(relay, allowed));
}
