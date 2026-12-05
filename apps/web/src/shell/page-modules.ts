// SPDX-License-Identifier: Apache-2.0
//
// Every page module of the web app, by directory convention (H2 §17): `src/pages/**/*.page.tsx`. The desktop app's
// pages under src/desktop/ have their own shell and their own entry (src/desktop/page-modules.ts, `vite build --mode
// desktop`), so the browser's bundle holds none of them.

export const pageModules: Record<string, unknown> = import.meta.glob("../pages/**/*.page.tsx", { eager: true });
