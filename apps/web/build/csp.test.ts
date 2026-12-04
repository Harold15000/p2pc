// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";

import {
  DEFAULT_WEB_RELAYS,
  RelayListError,
  connectSources,
  contentSecurityPolicy,
  headersFile,
  parseHeadersFile,
  parseRelayList,
  securityHeaders,
} from "./csp";

/** H2 §9.5, with the relay origins of a build. */
function specCsp(relays: string): string {
  return (
    "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data: blob:; " +
    `media-src 'self' blob:; font-src 'self'; manifest-src 'self'; worker-src 'self'; connect-src 'self' ${relays}; ` +
    "frame-ancestors 'none'; base-uri 'none'; form-action 'none'; require-trusted-types-for 'script'; trusted-types 'none'"
  );
}

describe("parseRelayList (P2PC_WEB_RELAYS)", () => {
  it("is n0's public relays when unset, as in the beta (§10.2)", () => {
    expect(DEFAULT_WEB_RELAYS).toEqual(["https://*.relay.n0.iroh.link"]);
    expect(parseRelayList(undefined)).toEqual(DEFAULT_WEB_RELAYS);
    expect(parseRelayList("")).toEqual(DEFAULT_WEB_RELAYS);
  });

  it("reads origins separated by commas or spaces, in lowercase, without duplicates", () => {
    expect(parseRelayList("https://Relay.Example.com, https://*.example.net:8443  https://relay.example.com")).toEqual([
      "https://relay.example.com",
      "https://*.example.net:8443",
    ]);
  });

  it("allows plain http only to a development relay on localhost", () => {
    expect(parseRelayList("http://localhost:3340")).toEqual(["http://localhost:3340"]);
    expect(() => parseRelayList("http://relay.example.com")).toThrow(RelayListError);
  });

  it("refuses what is not a relay origin, naming the entry", () => {
    for (const entry of [
      "relay.example.com",
      "https://relay.example.com/path",
      "https://relay.example.com/",
      "wss://relay.example.com",
      "https://*",
      "https://*.com.*",
      "https://user@relay.example.com",
      "https://192.0.2.1",
      "https://relay.example.com:99999",
      "https://relay.example.com;",
      "https://relay.example.com 'unsafe-inline'",
      "'self'",
      "*",
    ]) {
      expect(() => parseRelayList(entry), entry).toThrow(RelayListError);
    }
  });
});

describe("connectSources", () => {
  it("lists each relay origin as https and as wss: CSP does not match a wss URL with an https source", () => {
    expect(connectSources(["https://relay.example.com", "https://*.relay.n0.iroh.link"])).toEqual([
      "https://relay.example.com",
      "wss://relay.example.com",
      "https://*.relay.n0.iroh.link",
      "wss://*.relay.n0.iroh.link",
    ]);
    expect(connectSources(["http://localhost:3340"])).toEqual(["http://localhost:3340", "ws://localhost:3340"]);
  });
});

describe("contentSecurityPolicy (§9.5)", () => {
  it("is the spec's policy with the build's relays in connect-src", () => {
    expect(contentSecurityPolicy(["https://relay.example.com"])).toBe(
      specCsp("https://relay.example.com wss://relay.example.com"),
    );
  });

  it("leaves out frame-ancestors in the <meta> copy, where browsers ignore it", () => {
    const meta = contentSecurityPolicy(["https://relay.example.com"], { meta: true });
    expect(meta).toBe(specCsp("https://relay.example.com wss://relay.example.com").replace("frame-ancestors 'none'; ", ""));
  });
});

describe("the headers file", () => {
  it("sets every header of §9.5 on every path, and parses back to them", () => {
    const relays = ["https://relay.example.com"];
    const text = headersFile(relays);
    expect(text.startsWith("/*\n")).toBe(true);
    const parsed = parseHeadersFile(text);
    expect(Object.keys(parsed)).toEqual(["/*"]);
    expect(parsed["/*"]).toEqual({
      "Content-Security-Policy": specCsp("https://relay.example.com wss://relay.example.com"),
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
      "Permissions-Policy": "camera=(self), microphone=(self), geolocation=(), payment=(), usb=()",
      "Cross-Origin-Opener-Policy": "same-origin",
      "Strict-Transport-Security": "max-age=31536000",
    });
    expect(Object.fromEntries(securityHeaders(relays))).toEqual(parsed["/*"]);
  });
});
