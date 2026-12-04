// SPDX-License-Identifier: Apache-2.0
//
// "Scan pairing code" (H2 §9.2): the back camera's video, decoded frame by frame on the device until a P2PC pairing
// code shows up. The camera stops as soon as one does, on cancel, and when the scanner goes away.

import type { JSX } from "preact";
import { useEffect, useRef, useState } from "preact/hooks";

import { type CameraEnv, type CameraFailure, cameraFailure } from "../pairing/camera";
import { ticketFromScan } from "../pairing/ticket";
import { cameraMessage } from "./messages";

export interface QrScannerProps {
  camera: CameraEnv;
  /** A pairing ticket was scanned; the camera is already off. */
  onTicket(ticket: string): void;
  onCancel(): void;
}

export function QrScanner({ camera, onTicket, onCancel }: QrScannerProps): JSX.Element {
  const video = useRef<HTMLVideoElement>(null);
  const found = useRef(onTicket);
  found.current = onTicket;
  const [failure, setFailure] = useState<CameraFailure | null>(null);
  const [otherCode, setOtherCode] = useState(false);

  useEffect(() => {
    let stream: MediaStream | null = null;
    let cancelFrame: (() => void) | null = null;
    let stopped = false;

    const stop = (): void => {
      stopped = true;
      cancelFrame?.();
      for (const track of stream?.getTracks() ?? []) track.stop();
    };

    const scan = (): void => {
      if (stopped) return;
      const element = video.current;
      const text = element === null ? null : camera.decodeFrame(element);
      if (text !== null) {
        const ticket = ticketFromScan(text);
        if (ticket !== null) {
          stop();
          found.current(ticket);
          return;
        }
        setOtherCode(true);
      }
      cancelFrame = camera.nextFrame(scan);
    };

    camera.getUserMedia({ video: { facingMode: "environment" }, audio: false }).then(
      (opened) => {
        stream = opened;
        if (stopped) {
          stop();
          return;
        }
        const element = video.current;
        try {
          if (element !== null) element.srcObject = opened;
        } catch {
          stop();
          setFailure("camera_failed");
          return;
        }
        // Autoplay may be refused; the frames still arrive once the user taps the video.
        element?.play()?.catch(() => {});
        cancelFrame = camera.nextFrame(scan);
      },
      (error: unknown) => {
        if (!stopped) setFailure(cameraFailure(error));
      },
    );
    return stop;
  }, [camera]);

  return (
    <section class="scanner" aria-label="Scan pairing code">
      {failure === null ? (
        <>
          <video ref={video} class="scanner-video" autoplay muted playsinline />
          <p class="muted">Point the camera at the QR code on your hub PC.</p>
          {otherCode && (
            <p class="error" role="alert">
              This QR code is not a P2PC pairing code.
            </p>
          )}
        </>
      ) : (
        <p class="error" role="alert">
          {cameraMessage(failure)}
        </p>
      )}
      <button type="button" onClick={onCancel}>
        Cancel
      </button>
    </section>
  );
}
