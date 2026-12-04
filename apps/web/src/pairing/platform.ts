// SPDX-License-Identifier: Apache-2.0
//
// What the web app needs to know about the browser it runs in:
// - the device's default name and platform hint for `Pair` (§5.3: "iPhone (Safari)", "iOS Safari"). Both are made of
//   fixed words only, never of user-agent text, so they always fit the hub's limits and character rules;
// - whether it is iOS outside the home screen, where Safari deletes a site's storage after 7 days without use, so the
//   pairing page asks to add the app to the Home Screen first (§9.3).

export interface NavigatorLike {
  userAgent: string;
  maxTouchPoints?: number;
  /** iOS Safari's own flag for a page opened from the Home Screen. */
  standalone?: boolean;
}

export interface PlatformInfo {
  /** iOS or iPadOS, in any browser (they all share WebKit's storage rules). */
  ios: boolean;
  android: boolean;
  /** Running as an installed web app (from the Home Screen), not in a browser tab. */
  standalone: boolean;
  /** The default device name, such as "iPhone (Safari)". */
  label: string;
  /** The platform hint, such as "iOS Safari". */
  platform: string;
}

interface Device {
  name: string;
  os: string;
  ios?: boolean;
  android?: boolean;
}

function browserOf(ua: string): string | null {
  if (/CriOS\//.test(ua)) return "Chrome";
  if (/FxiOS\//.test(ua)) return "Firefox";
  if (/EdgiOS\/|EdgA\/|Edg\//.test(ua)) return "Edge";
  if (/SamsungBrowser\//.test(ua)) return "Samsung Internet";
  if (/OPR\/|OPiOS\//.test(ua)) return "Opera";
  if (/Firefox\//.test(ua)) return "Firefox";
  if (/Chrome\//.test(ua)) return "Chrome";
  if (/Safari\//.test(ua)) return "Safari";
  return null;
}

function deviceOf(ua: string, touchPoints: number): Device | null {
  if (/iPhone|iPod/.test(ua)) return { name: "iPhone", os: "iOS", ios: true };
  // iPadOS asks for desktop pages by default and says "Macintosh"; only the touch screen tells it apart.
  if (/iPad/.test(ua) || (/Macintosh/.test(ua) && touchPoints > 1)) return { name: "iPad", os: "iPadOS", ios: true };
  if (/Android/.test(ua)) {
    return { name: /Mobile/.test(ua) ? "Android phone" : "Android tablet", os: "Android", android: true };
  }
  if (/CrOS/.test(ua)) return { name: "Chromebook", os: "ChromeOS" };
  if (/Macintosh|Mac OS X/.test(ua)) return { name: "Mac", os: "macOS" };
  if (/Windows/.test(ua)) return { name: "Windows PC", os: "Windows" };
  if (/Linux|X11/.test(ua)) return { name: "Linux PC", os: "Linux" };
  return null;
}

/** The platform of `nav`; `displayModeStandalone` is `matchMedia("(display-mode: standalone)").matches`. */
export function detectPlatform(nav: NavigatorLike, displayModeStandalone: boolean): PlatformInfo {
  const ua = nav.userAgent;
  const browser = browserOf(ua);
  const device = deviceOf(ua, nav.maxTouchPoints ?? 0);
  const label =
    device !== null && browser !== null ? `${device.name} (${browser})` : (device?.name ?? browser ?? "Web browser");
  const platform = device !== null && browser !== null ? `${device.os} ${browser}` : (device?.os ?? browser ?? "Web");
  return {
    ios: device?.ios === true,
    android: device?.android === true,
    standalone: displayModeStandalone || nav.standalone === true,
    label,
    platform,
  };
}

/**
 * Whether pairing should wait for the Home Screen (§9.3): on iOS in a browser tab, the web app does not consume the
 * ticket but shows how to add itself to the Home Screen, unless the user chooses to pair in the tab anyway.
 */
export function needsHomeScreenFirst(info: PlatformInfo): boolean {
  return info.ios && !info.standalone;
}
