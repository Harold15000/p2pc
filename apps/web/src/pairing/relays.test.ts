// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";

import { relayAllowed, relaysAllowed } from "./relays";

const N0 = "https://use1-1.relay.n0.iroh.link./";

describe("relayAllowed (CSP host-source matching, as p2pc-net's web_app_allows)", () => {
  // The cases of p2pc-net's `web_app_relay_origins_match_like_csp_host_sources`.
  it("matches whole labels, `*.` for subdomains only, the default port, case and a trailing dot aside", () => {
    expect(relayAllowed("https://relay.example.com/", ["https://relay.example.com"])).toBe(true);
    expect(relayAllowed("https://Relay.Example.COM./", ["https://relay.example.com"])).toBe(true);
    expect(relayAllowed("https://relay.example.com/", ["https://relay.example.com:443"])).toBe(true);
    expect(relayAllowed("https://relay.example.com:8443/", ["https://relay.example.com:8443"])).toBe(true);
    expect(relayAllowed(N0, ["https://*.relay.n0.iroh.link"])).toBe(true);
    expect(relayAllowed(N0, ["https://relay.example.com", "https://*.n0.iroh.link"])).toBe(true);
    expect(relayAllowed("https://relay.example.com:8443/", ["https://relay.example.com"])).toBe(false);
    expect(relayAllowed("https://evilrelay.example.com/", ["https://relay.example.com"])).toBe(false);
    expect(relayAllowed("https://relay.example.com.evil.example/", ["https://relay.example.com"])).toBe(false);
    expect(relayAllowed("https://relay.n0.iroh.link/", ["https://*.relay.n0.iroh.link"])).toBe(false);
    expect(relayAllowed("https://relay.example.com/", ["http://relay.example.com"])).toBe(false);
    expect(relayAllowed("https://relay.example.com/", [])).toBe(false);
  });

  it("allows no IP literal and nothing that is not a URL", () => {
    expect(relayAllowed("https://192.0.2.10/", ["https://192.0.2.10"])).toBe(false);
    expect(relayAllowed("https://[2001:db8::1]/", ["https://[2001:db8::1]"])).toBe(false);
    expect(relayAllowed("not a url", ["https://relay.example.com"])).toBe(false);
  });
});

describe("relaysAllowed", () => {
  it("needs every relay allowed, since the hub may be at home on any of them (p2pc-net relays.rs)", () => {
    const allowed = ["https://relay.example.com"];
    expect(relaysAllowed(["https://relay.example.com/"], allowed)).toBe(true);
    expect(relaysAllowed(["https://relay.example.com/", N0], allowed)).toBe(false);
  });

  it("refuses an empty list: a browser reaches the hub only through a relay", () => {
    expect(relaysAllowed([], ["https://relay.example.com"])).toBe(false);
  });
});
