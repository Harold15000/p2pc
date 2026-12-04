// SPDX-License-Identifier: Apache-2.0
//
// Every page module, by directory convention (H2 §17): `src/pages/**/*.page.tsx` in both builds, and
// `src/desktop/**/*.page.tsx` in the desktop app's build only (`vite build --mode desktop`). `p2pc-desktop-pages` is
// resolved by vite.config.ts, so the browser's bundle holds none of the desktop pages.

import { desktopPages } from "p2pc-desktop-pages";

const pages: Record<string, unknown> = import.meta.glob("../pages/**/*.page.tsx", { eager: true });

export const pageModules: Record<string, unknown> = { ...pages, ...desktopPages };
