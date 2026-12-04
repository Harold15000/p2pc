// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";

import { detectPlatform, needsHomeScreenFirst } from "./platform";

const UA = {
  iphoneSafari:
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1",
  iphoneChrome:
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/126.0.6478.54 Mobile/15E148 Safari/604.1",
  macSafari:
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15",
  androidChrome:
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36",
  androidTablet:
    "Mozilla/5.0 (Linux; Android 14; SM-X710) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
  androidSamsung:
    "Mozilla/5.0 (Linux; Android 14; SM-S921B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/25.0 Chrome/121.0.0.0 Mobile Safari/537.36",
  windowsEdge:
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36 Edg/126.0.0.0",
  linuxFirefox: "Mozilla/5.0 (X11; Linux x86_64; rv:127.0) Gecko/20100101 Firefox/127.0",
};

describe("detectPlatform", () => {
  it("names the device and the browser for the owner's list (§5.3)", () => {
    const cases: Array<[string, number, string, string]> = [
      [UA.iphoneSafari, 5, "iPhone (Safari)", "iOS Safari"],
      [UA.iphoneChrome, 5, "iPhone (Chrome)", "iOS Chrome"],
      [UA.macSafari, 5, "iPad (Safari)", "iPadOS Safari"],
      [UA.macSafari, 0, "Mac (Safari)", "macOS Safari"],
      [UA.androidChrome, 5, "Android phone (Chrome)", "Android Chrome"],
      [UA.androidTablet, 5, "Android tablet (Chrome)", "Android Chrome"],
      [UA.androidSamsung, 5, "Android phone (Samsung Internet)", "Android Samsung Internet"],
      [UA.windowsEdge, 0, "Windows PC (Edge)", "Windows Edge"],
      [UA.linuxFirefox, 0, "Linux PC (Firefox)", "Linux Firefox"],
      ["", 0, "Web browser", "Web"],
    ];
    for (const [userAgent, maxTouchPoints, label, platform] of cases) {
      const info = detectPlatform({ userAgent, maxTouchPoints }, false);
      expect({ label: info.label, platform: info.platform }, userAgent).toEqual({ label, platform });
    }
  });

  it("tells iOS (iPadOS included) and Android apart from the rest", () => {
    expect(detectPlatform({ userAgent: UA.iphoneSafari, maxTouchPoints: 5 }, false)).toMatchObject({ ios: true });
    expect(detectPlatform({ userAgent: UA.macSafari, maxTouchPoints: 5 }, false)).toMatchObject({ ios: true });
    expect(detectPlatform({ userAgent: UA.macSafari, maxTouchPoints: 0 }, false)).toMatchObject({ ios: false });
    expect(detectPlatform({ userAgent: UA.androidChrome, maxTouchPoints: 5 }, false)).toMatchObject({
      ios: false,
      android: true,
    });
  });

  it("knows when it runs from the home screen", () => {
    expect(detectPlatform({ userAgent: UA.iphoneSafari, maxTouchPoints: 5 }, true).standalone).toBe(true);
    expect(detectPlatform({ userAgent: UA.iphoneSafari, maxTouchPoints: 5, standalone: true }, false).standalone).toBe(
      true,
    );
    expect(detectPlatform({ userAgent: UA.iphoneSafari, maxTouchPoints: 5 }, false).standalone).toBe(false);
  });

  it("keeps the names within the hub's limits, whatever the user agent says", () => {
    const info = detectPlatform({ userAgent: `${"x".repeat(5000)} Firefox/1`, maxTouchPoints: 0 }, false);
    expect(new TextEncoder().encode(info.label).length).toBeLessThanOrEqual(128);
    expect(new TextEncoder().encode(info.platform).length).toBeLessThanOrEqual(64);
  });
});

describe("needsHomeScreenFirst (§9.3)", () => {
  it("is true only for iOS in a browser tab: Safari would forget the pairing after 7 days", () => {
    const iphone = { userAgent: UA.iphoneSafari, maxTouchPoints: 5 };
    expect(needsHomeScreenFirst(detectPlatform(iphone, false))).toBe(true);
    expect(needsHomeScreenFirst(detectPlatform(iphone, true))).toBe(false);
    expect(needsHomeScreenFirst(detectPlatform({ userAgent: UA.androidChrome, maxTouchPoints: 5 }, false))).toBe(false);
    expect(needsHomeScreenFirst(detectPlatform({ userAgent: UA.windowsEdge, maxTouchPoints: 0 }, false))).toBe(false);
  });
});
