// SPDX-License-Identifier: Apache-2.0
//
// "Scan invite code" (H2 §5.4 step 3): the back camera's video, decoded frame by frame on the device until the QR code
// of a new PC shows up. The camera stops as soon as one does, on cancel, and when the scanner goes away. It follows
// ui/QrScanner.tsx, which looks for a pairing code and says so in its words.

import type { JSX } from "preact";
import { useEffect, useRef, useState } from "preact/hooks";

import { type CameraEnv, type CameraFailure, cameraFailure } from "../pairing/camera";
import { inviteFromScan } from "./invite";
import { inviteCameraMessage } from "./messages";

export interface InviteScannerProps {
  camera: CameraEnv;
  /** An invite was scanned; the camera is already off. */
  onInvite(invite: string): void;
  onCancel(): void;
}

export function InviteScanner({ camera, onInvite, onCancel }: InviteScannerProps): JSX.Element {
  const video = useRef<HTMLVideoElement>(null);
  const found = useRef(onInvite);
  found.current = onInvite;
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
        const invite = inviteFromScan(text);
        if (invite !== null) {
          stop();
          found.current(invite);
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
    <section class="scanner" aria-label="Scan invite code">
      {failure === null ? (
        <>
          <video ref={video} class="scanner-video" autoplay muted playsinline />
          <p class="muted">Point the camera at the QR code on the new PC.</p>
          {otherCode && (
            <p class="error" role="alert">
              This QR code is not a P2PC invite.
            </p>
          )}
        </>
      ) : (
        <p class="error" role="alert">
          {inviteCameraMessage(failure)}
        </p>
      )}
      <button type="button" onClick={onCancel}>
        Cancel
      </button>
    </section>
  );
}
