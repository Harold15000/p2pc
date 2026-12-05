// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";

import { pageModules } from "./page-modules";
import { collectPages } from "./pages";

describe("pageModules", () => {
  it("holds every page under src/pages, and in the web build no desktop page", () => {
    expect(collectPages(pageModules).map((page) => page.path)).toEqual(["/", "/chat", "/jobs", "/pair", "/settings"]);
    expect(Object.keys(pageModules).every((name) => name.startsWith("../pages/"))).toBe(true);
  });
});
