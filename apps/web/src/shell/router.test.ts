// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";

import { HashRouter, type RouterHost, hashOf, routeOf } from "./router";

describe("routeOf", () => {
  it("reads the route from the hash", () => {
    expect(routeOf("#/settings")).toBe("/settings");
    expect(routeOf("#/pair")).toBe("/pair");
    expect(routeOf("#/a/b")).toBe("/a/b");
  });

  it("is the home route for an empty hash", () => {
    for (const hash of ["", "#", "#/"]) expect(routeOf(hash), hash).toBe("/");
  });

  it("drops a trailing slash and a query", () => {
    expect(routeOf("#/settings/")).toBe("/settings");
    expect(routeOf("#/settings?tab=1")).toBe("/settings");
  });

  it("is the home route for a hash that is not a route", () => {
    // A pairing ticket never reaches the router (see address.ts); if one did, it would not become a route.
    for (const hash of ["#settings", "#p2pc_pair_aaaa", "#//example.invalid", "#/../x", "#/a//b", "#/%2e%2e"]) {
      expect(routeOf(hash), hash).toBe("/");
    }
  });

  it("is the home route for a hash that is too long", () => {
    expect(routeOf(`#/${"a".repeat(300)}`)).toBe("/");
  });
});

describe("hashOf", () => {
  it("is the hash of a route", () => {
    expect(hashOf("/")).toBe("#/");
    expect(hashOf("/settings")).toBe("#/settings");
  });
});

/** A window with only what the router uses. */
function fakeHost(hash = ""): RouterHost & { replaced: string[] } {
  const events = new EventTarget();
  const host = {
    replaced: [] as string[],
    location: {
      get hash() {
        return hash;
      },
      set hash(value: string) {
        hash = value.startsWith("#") ? value : `#${value}`;
        events.dispatchEvent(new Event("hashchange"));
      },
    },
    history: {
      replaceState(_state: unknown, _unused: string, url: string) {
        host.replaced.push(url);
        hash = url.slice(url.indexOf("#"));
      },
    },
    addEventListener: events.addEventListener.bind(events),
    removeEventListener: events.removeEventListener.bind(events),
  };
  return host;
}

describe("HashRouter", () => {
  it("starts on the route of the current hash", () => {
    expect(new HashRouter(fakeHost("#/settings")).route).toBe("/settings");
  });

  it("tells subscribers about every change of the hash", () => {
    const host = fakeHost("#/");
    const router = new HashRouter(host);
    const seen: string[] = [];
    const stop = router.subscribe((route) => seen.push(route));
    host.location.hash = "#/settings";
    host.location.hash = "#/pair";
    stop();
    host.location.hash = "#/";
    expect(seen).toEqual(["/settings", "/pair"]);
    expect(router.route).toBe("/");
  });

  it("navigates by setting the hash, which adds a history entry", () => {
    const host = fakeHost("#/");
    const router = new HashRouter(host);
    const seen: string[] = [];
    router.subscribe((route) => seen.push(route));
    router.navigate("/settings");
    expect(host.location.hash).toBe("#/settings");
    expect(host.replaced).toEqual([]);
    expect(seen).toEqual(["/settings"]);
  });

  it("can replace the current entry instead", () => {
    const host = fakeHost("#/");
    const router = new HashRouter(host);
    const seen: string[] = [];
    router.subscribe((route) => seen.push(route));
    router.navigate("/pair", { replace: true });
    expect(host.replaced).toEqual(["#/pair"]);
    expect(router.route).toBe("/pair");
    expect(seen).toEqual(["/pair"]);
  });
});
