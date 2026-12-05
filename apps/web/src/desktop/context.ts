// SPDX-License-Identifier: Apache-2.0
//
// What the desktop app's shell gives its pages (`DesktopContext`), and what it is built from (`DesktopServices`:
// main.tsx makes the real ones, tests make fakes). The pages under src/desktop/ are found by directory convention
// (H2 §17), as the web app's are: a module whose name ends in `.page.tsx` exports `page`.

import type { ComponentType } from "preact";

import type { HashRouter } from "../shell/router";
import type { DeviceConnection } from "../transport/types";
import type { NativeApp } from "./native";
import type { StatusView } from "./views";

/** How often the window asks the app for its state, and first run for its view. */
export const STATUS_POLL_MS = 5000;

/** Calls `tick` every `ms` milliseconds; returns the function that stops it. */
export type Every = (ms: number, tick: () => void) => () => void;

export interface DesktopContext {
  native: NativeApp;
  /**
   * Opens a connection to the hub over the app's own device connection (transport/tauri.ts, D3): the window never
   * holds the device key or the hub's address. For the pages that talk to the hub, such as the join flow (T2-44).
   */
  device(): Promise<DeviceConnection>;
  router: HashRouter;
  /** The app's state as it last answered. */
  status: StatusView;
  /** Shows a state that a command answered (a control's), at once. */
  showStatus(status: StatusView): void;
  /** Asks the app for its state again. */
  refresh(): Promise<void>;
  /** First run finished in this window: "Your cloud is ready." is said once. */
  justReady: boolean;
  every: Every;
}

export interface DesktopPageProps {
  desktop: DesktopContext;
}

/** What a page module under src/desktop/ exports as `page`. */
export interface DesktopPageDef {
  /** Its route, such as `/settings`. */
  path: string;
  /** Its name, for the navigation bar and the window's title. */
  title: string;
  /** Its place in the navigation bar, lowest first; absent: not in the bar. */
  nav?: number;
  /** It is shown during first run too, instead of first run (step 4's join flow). */
  duringSetup?: boolean;
  component: ComponentType<DesktopPageProps>;
}

export interface DesktopServices {
  native: NativeApp;
  device(): Promise<DeviceConnection>;
  router: HashRouter;
  pages: readonly DesktopPageDef[];
  every: Every;
  /** Calls `listener` when the window gets the focus back; returns the function that stops it. */
  onFocus(listener: () => void): () => void;
}
