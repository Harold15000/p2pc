// SPDX-License-Identifier: Apache-2.0
//
// When the app registers its service worker (H2 §9.6 item 5): in the browser's production build, once the page has
// loaded, in a browser that has service workers and can register one under the CSP of §9.5.

import { describe, expect, it } from "vitest";

import { type PageLike, type RegisterOptions, registerServiceWorker } from "./register";

type Register = (url: string, options: { scope: string }) => Promise<unknown>;

function fakePage(options: { serviceWorker?: boolean; trustedTypes?: boolean; loaded?: boolean; register?: Register }) {
  const registered: Array<[string, { scope: string }]> = [];
  const listeners: Array<() => void> = [];
  const register: Register =
    options.register ??
    (async (url, init) => {
      registered.push([url, init]);
      return {};
    });
  const page: PageLike = {
    navigator: options.serviceWorker === false ? {} : { serviceWorker: { register } },
    trustedTypes: options.trustedTypes === true ? {} : undefined,
    document: { readyState: options.loaded === true ? "complete" : "interactive" },
    addEventListener: (_type, listener, init) => {
      expect(init).toEqual({ once: true });
      listeners.push(listener);
    },
  };
  return { page, registered, load: () => listeners.splice(0).forEach((listener) => listener()) };
}

const WEB: RegisterOptions = { target: "web", production: true };

describe("registerServiceWorker", () => {
  it("registers /sw.js for the whole origin once the page has loaded, in the browser's production build", () => {
    const fake = fakePage({});
    expect(registerServiceWorker(fake.page, WEB)).toBeNull();
    expect(fake.registered).toEqual([]);
    fake.load();
    expect(fake.registered).toEqual([["/sw.js", { scope: "/" }]]);
  });

  it("registers at once when the page has already loaded", () => {
    const fake = fakePage({ loaded: true });
    expect(registerServiceWorker(fake.page, WEB)).toBeNull();
    expect(fake.registered).toEqual([["/sw.js", { scope: "/" }]]);
  });

  it("does not register in the desktop app, in development, without service workers, or under Trusted Types", () => {
    const cases: Array<[string, ReturnType<typeof fakePage>, RegisterOptions]> = [
      ["desktop", fakePage({}), { target: "desktop", production: true }],
      ["development", fakePage({}), { target: "web", production: false }],
      // A browser without them, or a page that is not a secure context.
      ["unsupported", fakePage({ serviceWorker: false }), WEB],
      // The CSP of §9.5 allows no Trusted Types policy, so such a browser refuses the URL of any worker script.
      ["trusted-types", fakePage({ trustedTypes: true }), WEB],
    ];
    for (const [reason, fake, options] of cases) {
      expect(registerServiceWorker(fake.page, options), reason).toBe(reason);
      fake.load();
      expect(fake.registered, reason).toEqual([]);
    }
  });

  it("reports a registration that the browser refuses, and the app goes on", async () => {
    const rejected = fakePage({ loaded: true, register: () => Promise.reject(new TypeError("rejected")) });
    const reported = new Promise<unknown>((resolve) => {
      registerServiceWorker(rejected.page, { ...WEB, onError: resolve });
    });
    expect(await reported).toEqual(new TypeError("rejected"));

    const thrown = fakePage({
      loaded: true,
      register: () => {
        throw new TypeError("thrown");
      },
    });
    const errors: unknown[] = [];
    expect(registerServiceWorker(thrown.page, { ...WEB, onError: (error) => errors.push(error) })).toBeNull();
    expect(errors).toEqual([new TypeError("thrown")]);
  });
});
