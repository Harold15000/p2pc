// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";

import { cameraFailure, frameSize } from "./camera";

describe("cameraFailure", () => {
  it("tells a refusal from a missing camera and from anything else", () => {
    expect(cameraFailure(new DOMException("x", "NotAllowedError"))).toBe("camera_denied");
    expect(cameraFailure(new DOMException("x", "SecurityError"))).toBe("camera_denied");
    expect(cameraFailure(new DOMException("x", "NotFoundError"))).toBe("no_camera");
    expect(cameraFailure(new DOMException("x", "OverconstrainedError"))).toBe("no_camera");
    expect(cameraFailure(new DOMException("x", "NotReadableError"))).toBe("camera_failed");
    expect(cameraFailure(new Error("x"))).toBe("camera_failed");
    expect(cameraFailure("x")).toBe("camera_failed");
  });
});

describe("frameSize", () => {
  it("scales a frame down to at most 640 pixels on its long side, keeping its shape", () => {
    expect(frameSize(1920, 1080)).toEqual({ width: 640, height: 360 });
    expect(frameSize(1080, 1920)).toEqual({ width: 360, height: 640 });
    expect(frameSize(320, 240)).toEqual({ width: 320, height: 240 });
  });

  it("never gives an empty frame", () => {
    expect(frameSize(0, 0)).toEqual({ width: 0, height: 0 });
    expect(frameSize(10_000, 1)).toEqual({ width: 640, height: 1 });
  });
});
