// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";

import { type PageDef, collectPages, findPage } from "./pages";

const component = () => null;

function page(path: string, extra: Partial<PageDef> = {}): { page: PageDef } {
  return { page: { path, title: path, component, ...extra } };
}

describe("collectPages (the directory convention of H2 §17)", () => {
  it("takes the page of every module, ordered by path", () => {
    const pages = collectPages({
      "../pages/settings.page.tsx": page("/settings"),
      "../desktop/join/join.page.tsx": page("/join"),
      "../pages/pair.page.tsx": page("/pair"),
    });
    expect(pages.map((p) => p.path)).toEqual(["/join", "/pair", "/settings"]);
  });

  it("refuses a module without a page, naming the module", () => {
    expect(() => collectPages({ "../pages/broken.page.tsx": {} })).toThrow("../pages/broken.page.tsx");
  });

  it("refuses two pages for one path, naming both modules", () => {
    expect(() =>
      collectPages({
        "../pages/a.page.tsx": page("/same"),
        "../desktop/b.page.tsx": page("/same"),
      }),
    ).toThrow(/a\.page\.tsx.*b\.page\.tsx|b\.page\.tsx.*a\.page\.tsx/);
  });

  it("refuses a path that is not a route", () => {
    for (const path of ["settings", "/Settings page", "/a//b", "/x/"]) {
      expect(() => collectPages({ "../pages/x.page.tsx": page(path) }), path).toThrow("../pages/x.page.tsx");
    }
  });

  it("refuses a page without a title or a component", () => {
    expect(() => collectPages({ "../pages/x.page.tsx": page("/x", { title: "" }) })).toThrow();
    expect(() =>
      collectPages({ "../pages/x.page.tsx": { page: { path: "/x", title: "X" } as unknown as PageDef } }),
    ).toThrow();
  });
});

describe("findPage", () => {
  it("finds the page of a route, or nothing", () => {
    const pages = collectPages({ "../pages/a.page.tsx": page("/a"), "../pages/home.page.tsx": page("/") });
    expect(findPage(pages, "/a")?.path).toBe("/a");
    expect(findPage(pages, "/")?.path).toBe("/");
    expect(findPage(pages, "/b")).toBeUndefined();
  });
});
