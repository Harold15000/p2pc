// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";

import {
  SAFARI_MAY_FORGET,
  cameraMessage,
  displayHubName,
  forgetMessage,
  pairMessage,
  sessionBanner,
  stateLabel,
  unsupportedMessage,
} from "./messages";

const SERVER = { nodeId: "a".repeat(64), relays: [], version: "0.1.0", apiVersion: 2, minWebVersion: null, hubName: "Home" };

describe("the spec's own words", () => {
  it("asks to update the hub when it is below the build's min_hub_version (§14.3)", () => {
    expect(sessionBanner({ kind: "hub_too_old", server: SERVER, minHubVersion: "0.2.0" })?.text).toBe(
      "Update the P2PC app on your hub PC",
    );
    expect(pairMessage({ kind: "hub_too_old" }).text).toBe("Update the P2PC app on your hub PC");
  });

  it("refuses a relay the build does not allow with the §9.5 message", () => {
    expect(pairMessage({ kind: "relay_not_allowed" }).text).toBe(
      "This cloud uses a relay that this copy of the web app does not allow. Use your own copy.",
    );
    expect(sessionBanner({ kind: "online", server: SERVER, relaysRefused: true })).toEqual({
      text: "This cloud uses a relay that this copy of the web app does not allow. Use your own copy.",
      action: "own_copy",
    });
  });

  it("shows a hub that nobody named as \"your cloud\" (§5.3 step 3)", () => {
    expect(displayHubName("")).toBe("your cloud");
    expect(displayHubName(null)).toBe("your cloud");
    expect(displayHubName(undefined)).toBe("your cloud");
    expect(displayHubName("", { capitalized: true })).toBe("Your cloud");
    // A name is the owner's own, shown as it is.
    expect(displayHubName("Family cloud")).toBe("Family cloud");
    expect(displayHubName("iMac", { capitalized: true })).toBe("iMac");
  });

  it("warns that Safari may forget a pairing made in a tab after 7 days (§9.3)", () => {
    expect(SAFARI_MAY_FORGET).toContain("Safari may forget this pairing after 7 days without use");
  });
});

describe("pairMessage", () => {
  it("says what to do next for every outcome, and which ones a retry can cure", () => {
    expect(pairMessage({ kind: "invalid_ticket" })).toMatchObject({ retry: false });
    expect(pairMessage({ kind: "expired" })).toMatchObject({ retry: false });
    expect(pairMessage({ kind: "unreachable" })).toMatchObject({ retry: true });
    expect(pairMessage({ kind: "busy" })).toMatchObject({ retry: true });
    expect(pairMessage({ kind: "already_paired", hubName: "Home" }).text).toContain("Home");
    expect(pairMessage({ kind: "already_paired", hubName: "" }).text).toContain(
      "This browser is already paired with your cloud.",
    );
    for (const kind of ["invalid_label", "failed"] as const) {
      expect(pairMessage({ kind }).text.length, kind).toBeGreaterThan(0);
    }
  });
});

describe("sessionBanner", () => {
  it("has nothing to say while all is well", () => {
    expect(sessionBanner({ kind: "online", server: SERVER, relaysRefused: false })).toBeNull();
    expect(sessionBanner({ kind: "connecting" })).toBeNull();
  });

  it("explains the other states", () => {
    expect(sessionBanner({ kind: "offline", reason: "unreachable" })).toMatchObject({ action: "retry" });
    expect(sessionBanner({ kind: "not_paired" })).toMatchObject({ action: "pair_again" });
    expect(sessionBanner({ kind: "web_too_old", server: SERVER, minWebVersion: "9.0.0" })).toMatchObject({
      action: "reload",
    });
  });
});

describe("stateLabel", () => {
  it("names every state in a word or two", () => {
    expect(stateLabel(null)).toBe("Not paired");
    expect(stateLabel({ kind: "connecting" })).toBe("Connecting");
    expect(stateLabel({ kind: "online", server: SERVER, relaysRefused: false })).toBe("Online");
    expect(stateLabel({ kind: "offline", reason: "timeout" })).toBe("Offline");
    expect(stateLabel({ kind: "hub_too_old", server: SERVER, minHubVersion: "9.0.0" })).toBe("Hub update needed");
    expect(stateLabel({ kind: "web_too_old", server: SERVER, minWebVersion: "9.0.0" })).toBe("Update needed");
    expect(stateLabel({ kind: "not_paired" })).toBe("Not paired");
  });
});

describe("cameraMessage", () => {
  it("says what to do instead of scanning", () => {
    expect(cameraMessage("camera_denied")).toContain("Camera access was denied");
    for (const failure of ["camera_denied", "no_camera", "camera_failed"] as const) {
      expect(cameraMessage(failure), failure).toContain("paste");
    }
  });
});

describe("forgetMessage", () => {
  it("offers to forget on this device only when the hub could not be told", () => {
    expect(forgetMessage("unreachable")).toMatchObject({ offerLocal: true });
    expect(forgetMessage("blocked")).toMatchObject({ offerLocal: true });
    expect(forgetMessage("failed")).toMatchObject({ offerLocal: true });
    expect(forgetMessage("refused")).toMatchObject({ offerLocal: false });
  });
});

describe("unsupportedMessage", () => {
  it("names what the browser lacks", () => {
    expect(unsupportedMessage(["WebAssembly"])).toBe(
      "P2PC cannot run in this browser: it lacks WebAssembly. Use a recent Safari, Chrome, Firefox or Edge.",
    );
    expect(unsupportedMessage(["IndexedDB", "WebCrypto"])).toContain("it lacks IndexedDB and WebCrypto.");
    expect(unsupportedMessage(["WebAssembly", "IndexedDB", "WebCrypto"])).toContain(
      "it lacks WebAssembly, IndexedDB and WebCrypto.",
    );
  });
});
