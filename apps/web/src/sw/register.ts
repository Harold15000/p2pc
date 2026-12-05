// SPDX-License-Identifier: Apache-2.0
//
// Registers the service worker of H2 §9.6 item 5 (worker.ts, built into /sw.js) once the page has loaded, so that it
// does not compete with the app's own start. Only in the browser's production build, and only where the browser can
// register it: service workers need a secure context, and under the CSP of §9.5 (`require-trusted-types-for 'script';
// trusted-types 'none'`) a browser with Trusted Types refuses the URL of any worker script, since that CSP allows no
// policy to vouch for one. There, the app runs without the worker rather than hit that refusal on every start.
// A registration that fails leaves the app as it is: the worker only makes it start offline.

/** Why the app did not register the service worker. */
export type ServiceWorkerSkip = "desktop" | "development" | "unsupported" | "trusted-types";

export const SERVICE_WORKER_URL = "/sw.js";

/** What registration uses of the page: `window` in a browser. */
export interface PageLike {
  readonly navigator: {
    readonly serviceWorker?: { register(url: string, options: { scope: string }): Promise<unknown> };
  };
  /** Present in a browser with Trusted Types. */
  readonly trustedTypes?: unknown;
  readonly document: { readonly readyState: DocumentReadyState };
  addEventListener(type: "load", listener: () => void, options: { once: true }): void;
}

export interface RegisterOptions {
  /** The build's target (`BUILD.target`): the desktop app has no service worker. */
  readonly target: "web" | "desktop";
  /** `import.meta.env.PROD`: the development server serves no sw.js. */
  readonly production: boolean;
  /** Where a failed registration goes: the console when unset. */
  readonly onError?: (error: unknown) => void;
}

function warn(error: unknown): void {
  console.warn("P2PC: the service worker was not registered, so the app will not start offline:", error);
}

/** Registers the service worker, or says why not. */
export function registerServiceWorker(page: PageLike, options: RegisterOptions): ServiceWorkerSkip | null {
  if (options.target !== "web") return "desktop";
  if (!options.production) return "development";
  const container = page.navigator.serviceWorker;
  if (container === undefined) return "unsupported";
  if (page.trustedTypes !== undefined) return "trusted-types";
  const onError = options.onError ?? warn;
  const register = (): void => {
    try {
      container.register(SERVICE_WORKER_URL, { scope: "/" }).catch(onError);
    } catch (error) {
      onError(error);
    }
  };
  if (page.document.readyState === "complete") register();
  else page.addEventListener("load", register, { once: true });
  return null;
}
