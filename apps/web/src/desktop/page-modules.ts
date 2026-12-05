// SPDX-License-Identifier: Apache-2.0
//
// The desktop app's pages, by directory convention (H2 §17): every module under src/desktop/ whose name ends in
// `.page.tsx` exports `page` (a DesktopPageDef). T2-43 and T2-44 add pages by adding files here; the shell
// (DesktopApp.tsx) routes to them. Only the desktop build's entry (main.tsx) imports this module, so the browser's
// bundle holds none of these pages.

import { collectPages } from "../shell/pages";
import type { DesktopPageDef } from "./context";

const modules: Record<string, unknown> = import.meta.glob("./**/*.page.tsx", { eager: true });

export const DESKTOP_PAGES: readonly DesktopPageDef[] = collectPages<DesktopPageDef>(modules);
