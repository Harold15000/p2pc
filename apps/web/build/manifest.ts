// SPDX-License-Identifier: Apache-2.0
//
// The web app manifest, which makes the app installable (H2 §9.1), and the icons the build draws for it.

import type { IconShape } from "./icons.ts";

export interface IconFile {
  /** The icon's path in the build's output. */
  file: string;
  size: number;
  shape: IconShape;
  /** Its purpose in the manifest; the Apple touch icon is not in it. */
  purpose?: "any" | "maskable";
}

export const ICONS: readonly IconFile[] = [
  { file: "icons/icon-192.png", size: 192, shape: "any", purpose: "any" },
  { file: "icons/icon-512.png", size: 512, shape: "any", purpose: "any" },
  { file: "icons/maskable-512.png", size: 512, shape: "full", purpose: "maskable" },
];

/** iOS takes the home screen icon from `<link rel="apple-touch-icon">` (180 × 180), and rounds it itself. */
export const APPLE_TOUCH_ICON: IconFile = { file: "icons/apple-touch-icon.png", size: 180, shape: "full" };

export function webManifest(): Record<string, unknown> {
  return {
    id: "/",
    name: "P2PC",
    short_name: "P2PC",
    description: "Use your P2PC hub from this device.",
    lang: "en",
    start_url: "/",
    scope: "/",
    display: "standalone",
    background_color: "#ffffff",
    theme_color: "#1f4f8f",
    icons: ICONS.map((icon) => ({
      src: `/${icon.file}`,
      sizes: `${icon.size}x${icon.size}`,
      type: "image/png",
      purpose: icon.purpose,
    })),
  };
}
