// SPDX-License-Identifier: Apache-2.0
//
// The web app's router: the route is in the location hash (`/#/settings`), so a static host serves one `index.html`
// for every page and needs no rewrite rules. The one path a host must serve besides `/` is `/pair`, which the
// pairing QR code opens (H2 §5.2; see address.ts).

/** A route: `/`, or `/` and segments of letters, digits, `-` and `_`. */
const ROUTE = /^(\/[A-Za-z0-9_-]+)+$/;

/** Hashes longer than this are not routes (no page has a long path). */
const MAX_ROUTE_LEN = 256;

/** The route of a location hash: `#/settings` → `/settings`. Anything that is not a route is the home route `/`. */
export function routeOf(hash: string): string {
  if (!hash.startsWith("#/") || hash.length > MAX_ROUTE_LEN) return "/";
  let route = hash.slice(1);
  const query = route.indexOf("?");
  if (query >= 0) route = route.slice(0, query);
  if (route.length > 1 && route.endsWith("/")) route = route.slice(0, -1);
  if (route === "/") return "/";
  return ROUTE.test(route) ? route : "/";
}

/** Whether `path` is a route as `routeOf` gives them. */
export function isRoute(path: string): boolean {
  return path === "/" || ROUTE.test(path);
}

/** The location hash of a route. */
export function hashOf(route: string): string {
  return `#${route}`;
}

/** What the router needs of `window`. */
export interface RouterHost {
  location: { hash: string };
  history: { replaceState(state: unknown, unused: string, url: string): void };
  addEventListener(type: "hashchange", listener: () => void): void;
  removeEventListener(type: "hashchange", listener: () => void): void;
}

export type RouteListener = (route: string) => void;

export class HashRouter {
  readonly #host: RouterHost;
  readonly #listeners = new Set<RouteListener>();
  #route: string;

  constructor(host: RouterHost) {
    this.#host = host;
    this.#route = routeOf(host.location.hash);
    host.addEventListener("hashchange", () => this.#changed());
  }

  /** The current route. */
  get route(): string {
    return this.#route;
  }

  /** Calls `listener` with the new route on every change; returns the function that stops it. */
  subscribe(listener: RouteListener): () => void {
    this.#listeners.add(listener);
    return () => this.#listeners.delete(listener);
  }

  /** Goes to `route`, with a new history entry unless `replace`. */
  navigate(route: string, options: { replace?: boolean } = {}): void {
    if (options.replace === true) {
      // replaceState fires no `hashchange`.
      this.#host.history.replaceState(null, "", hashOf(route));
      this.#changed();
    } else {
      this.#host.location.hash = hashOf(route);
    }
  }

  #changed(): void {
    this.#route = routeOf(this.#host.location.hash);
    for (const listener of [...this.#listeners]) listener(this.#route);
  }
}
