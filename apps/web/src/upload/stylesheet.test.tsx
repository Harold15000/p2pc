// SPDX-License-Identifier: Apache-2.0
// @vitest-environment happy-dom
//
// The app's one stylesheet on the list of transcriptions, on its page in the whole app: the list has to get the
// rules that are written for it.

import { webcrypto } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { mountApp, pairedBrowser } from "../invite/harness";
import { type TranscribeServices, transcribePage } from "../pages/transcribe.page";
import type { PageDef } from "../shell/pages";
import { BlobHub, Ticks } from "./testing";

const STYLESHEET = join(dirname(fileURLToPath(import.meta.url)), "..", "styles.css");
const HOME: PageDef = { path: "/", title: "Home", nav: 0, component: () => <p>The home page</p> };

let sheet: HTMLStyleElement;
let close: () => void;

beforeEach(() => {
  sheet = document.createElement("style");
  sheet.textContent = readFileSync(STYLESHEET, "utf8");
  document.head.append(sheet);
  close = () => {};
});

afterEach(() => {
  close();
  sheet.remove();
});

/** What the stylesheet gives `element`, by property. */
function styled(element: Element | null | undefined): Record<string, string> {
  if (element === null || element === undefined) throw new Error("the element is not on the page");
  const computed = getComputedStyle(element);
  const style: Record<string, string> = {};
  for (let i = 0; i < computed.length; i++) {
    const name = computed.item(i);
    style[name] = computed.getPropertyValue(name);
  }
  return style;
}

describe("the stylesheet and the list of transcriptions", () => {
  it("shows the transcriptions of /transcribe as rows, with no indent and no bullets", async () => {
    const hub = new BlobHub();
    const browser = await pairedBrowser(hub);
    hub.succeed(hub.addJob(browser.phone), "Hello, world.");
    const services: TranscribeServices = {
      crypto: webcrypto as unknown as Crypto,
      wait: new Ticks().wait,
      save: () => {},
      share: async () => {},
      formatTime: (ms) => `at ${new Date(ms).toISOString()}`,
      pieceBytes: 1024,
    };
    const app = await mountApp({
      hub,
      browser,
      pages: { "./transcribe.page.tsx": { page: transcribePage(services) }, "./home.page.tsx": { page: HOME } },
      route: "/transcribe",
    });
    close = () => app.unmount();
    const open = 'button[aria-label^="Open the transcription"]';
    await app.until(() => app.root.querySelector(open) !== null, "the list");
    const row = app.root.querySelector(open)?.closest("li");
    const list = row?.closest("ul");
    expect(styled(list)).toMatchObject({ "list-style": "none", "padding-left": "0px", "margin-top": "8px" });
    expect(styled(row)).toMatchObject({ display: "flex", "align-items": "center", "border-top-width": "1px" });
    // The time is muted, and the state takes the room that is left.
    expect(styled(row?.querySelector("time")).color).not.toBe(styled(row).color);
    expect(styled(row?.querySelector(".job-state"))).toMatchObject({ "flex-grow": "1" });
  });
});
