// SPDX-License-Identifier: Apache-2.0
//
// The desktop app's own pages (H2 §17: T2-43 and T2-44 add them under src/desktop/). Only the desktop build resolves
// `p2pc-desktop-pages` to this module; the browser's resolves it to no-desktop-pages.ts.

export const desktopPages: Record<string, unknown> = import.meta.glob("../desktop/**/*.page.tsx", { eager: true });
