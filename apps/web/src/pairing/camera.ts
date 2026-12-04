// SPDX-License-Identifier: Apache-2.0
//
// The camera of "Scan pairing code" (H2 §9.2): frames from the back camera, decoded on the device by the bundled QR
// decoder (jsQR). No frame leaves the browser. The scanner component drives it through `CameraEnv`, which tests fake.

import jsQR from "jsqr";

export type CameraFailure = "camera_denied" | "no_camera" | "camera_failed";

export interface CameraEnv {
  getUserMedia(constraints: MediaStreamConstraints): Promise<MediaStream>;
  /** The text of a QR code in the video's current frame, if there is one. */
  decodeFrame(video: HTMLVideoElement): string | null;
  /** Calls `callback` when the next frame is worth decoding; returns the function that cancels it. */
  nextFrame(callback: () => void): () => void;
}

/** Why `getUserMedia` failed, in the terms the user can act on. */
export function cameraFailure(error: unknown): CameraFailure {
  const name = error instanceof DOMException ? error.name : null;
  switch (name) {
    case "NotAllowedError":
    case "SecurityError":
      return "camera_denied";
    case "NotFoundError":
    case "OverconstrainedError":
      return "no_camera";
    default:
      return "camera_failed";
  }
}

/** Decoding works on frames scaled to this many pixels on the long side: enough for a pairing code, fast on a phone. */
const MAX_FRAME_SIDE = 640;

/** The size a `width` × `height` frame is decoded at. */
export function frameSize(width: number, height: number): { width: number; height: number } {
  if (width <= 0 || height <= 0) return { width: 0, height: 0 };
  const scale = Math.min(1, MAX_FRAME_SIDE / Math.max(width, height));
  return { width: Math.max(1, Math.round(width * scale)), height: Math.max(1, Math.round(height * scale)) };
}

/** About eight decodes a second: a code is found at once, and the phone stays cool. */
const DECODE_INTERVAL_MS = 125;

/** The browser's camera and the bundled decoder. */
export function browserCamera(): CameraEnv {
  let canvas: HTMLCanvasElement | null = null;
  let context: CanvasRenderingContext2D | null = null;
  let last = Number.NEGATIVE_INFINITY;
  return {
    getUserMedia(constraints) {
      const devices = navigator.mediaDevices as MediaDevices | undefined;
      if (devices?.getUserMedia === undefined) {
        return Promise.reject(new DOMException("this browser has no camera API here", "NotFoundError"));
      }
      return devices.getUserMedia(constraints);
    },
    decodeFrame(video) {
      if (video.readyState < HTMLMediaElement.HAVE_CURRENT_DATA) return null;
      const { width, height } = frameSize(video.videoWidth, video.videoHeight);
      if (width === 0) return null;
      canvas ??= document.createElement("canvas");
      context ??= canvas.getContext("2d", { willReadFrequently: true });
      if (context === null) return null;
      if (canvas.width !== width) canvas.width = width;
      if (canvas.height !== height) canvas.height = height;
      context.drawImage(video, 0, 0, width, height);
      const image = context.getImageData(0, 0, width, height);
      return jsQR(image.data, width, height, { inversionAttempts: "dontInvert" })?.data ?? null;
    },
    nextFrame(callback) {
      let id = 0;
      const tick = (time: number): void => {
        if (time - last < DECODE_INTERVAL_MS) {
          id = requestAnimationFrame(tick);
          return;
        }
        last = time;
        callback();
      };
      id = requestAnimationFrame(tick);
      return () => cancelAnimationFrame(id);
    },
  };
}
