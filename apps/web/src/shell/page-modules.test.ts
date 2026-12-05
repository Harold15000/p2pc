// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";

import { pageModules } from "./page-modules";
import { collectPages } from "./pages";

describe("pageModules", () => {
  it("holds every page under src/pages, and in the web build no desktop page", () => {
    expect(collectPages(pageModules).map((page) => page.path)).toEqual([
      "/",
      "/chat",
      "/invite",
      "/jobs",
      "/pair",
      "/settings",
      "/transcribe",
    ]);
    expect(Object.keys(pageModules).every((name) => name.startsWith("../pages/"))).toBe(true);
  });

  it("gives each page of the tab bar a place of its own", () => {
    const tabs = collectPages(pageModules)
      .filter((page) => page.nav !== undefined)
      .sort((a, b) => (a.nav ?? 0) - (b.nav ?? 0));
    // Two pages with one number would stand in the order of their paths: by accident, not by decision.
    expect(new Set(tabs.map((page) => page.nav)).size).toBe(tabs.length);
    // Chat, transcribe and jobs follow each other as in the table of H2 §9.2.
    expect(tabs.map((page) => page.path)).toEqual(["/", "/chat", "/transcribe", "/jobs", "/invite", "/settings"]);
  });
});
