// SPDX-License-Identifier: Apache-2.0
//
// Pages by directory convention (H2 §17): every module whose name ends in `.page.tsx` under `src/pages/` (both
// builds) or `src/desktop/` (the desktop app's build only) exports `page`, and the shell routes to it. A task that adds
// a page adds a file; it edits no list.

import type { ComponentType } from "preact";

import type { AppContext } from "./context";
import { isRoute } from "./router";

export interface PageProps {
  app: AppContext;
}

/** What a page module exports as `page`. */
export interface PageDef {
  /** Its route, such as `/settings`. */
  path: string;
  /** Its name, for the navigation bar and the document title. */
  title: string;
  /** Its place in the navigation bar, lowest first; absent: not in the bar. */
  nav?: number;
  /** Whether the page works on a device that is not paired. Absent: it does not, and the shell shows `/pair`. */
  unpaired?: boolean;
  component: ComponentType<PageProps>;
}

/** A page module is malformed, or two claim one route. The message names the modules. */
export class PageError extends Error {
  override name = "PageError";
}

function pageOf(name: string, module: unknown): PageDef {
  const page = (module as { page?: Partial<PageDef> } | null)?.page;
  if (page === undefined || page === null || typeof page !== "object") {
    throw new PageError(`${name} exports no \`page\``);
  }
  if (typeof page.path !== "string" || !isRoute(page.path)) {
    throw new PageError(`${name}: \`page.path\` is not a route`);
  }
  if (typeof page.title !== "string" || page.title.trim() === "") {
    throw new PageError(`${name}: \`page.title\` is empty`);
  }
  if (typeof page.component !== "function") {
    throw new PageError(`${name}: \`page.component\` is not a component`);
  }
  return page as PageDef;
}

/** The pages of the modules that `import.meta.glob` found, ordered by path. */
export function collectPages(modules: Record<string, unknown>): PageDef[] {
  const byPath = new Map<string, { name: string; page: PageDef }>();
  for (const [name, module] of Object.entries(modules)) {
    const page = pageOf(name, module);
    const other = byPath.get(page.path);
    if (other !== undefined) {
      throw new PageError(`${other.name} and ${name} both claim the route ${page.path}`);
    }
    byPath.set(page.path, { name, page });
  }
  return [...byPath.values()].map((entry) => entry.page).sort((a, b) => (a.path < b.path ? -1 : 1));
}

/** The page of `route`. */
export function findPage(pages: readonly PageDef[], route: string): PageDef | undefined {
  return pages.find((page) => page.path === route);
}
