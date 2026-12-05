// SPDX-License-Identifier: Apache-2.0
//
// What the invite page tells the person who holds the phone (H2 §5.4). Where the spec gives the words, they are its
// words. No message carries anything of the invite, of the hub's answers or of the new PC's.

import type { CameraFailure } from "../pairing/camera";
import type { JoinProblem } from "./flow";

/** §5.4 step 4. */
export const APPROVE_ON_HUB = "Approve the new PC in the P2PC app on your hub PC";

/** §5.4 step 7. */
export const ALREADY_OPEN = "This PC is already talking to another phone: cancel on the PC and start again";

/** §5.4 step 7: what the owner does with the hub phrase. The PC's own screen says the second half too. */
export const CHECK_HUB_PHRASE =
  "The new PC shows six words too. Tap Join on the new PC only if they are the same as these, and only if you approved this PC on your hub PC.";

/** Why a join did not go through, for the person who can do something about it. */
export function joinMessage(problem: JoinProblem): string {
  switch (problem) {
    case "not_an_invite":
      return "This is not a P2PC invite. Scan the QR code that the P2PC app shows on the new PC.";
    case "relay_not_allowed":
      return "The new PC uses a relay that this copy of the web app does not allow. Use your own copy.";
    case "expired":
      return "This invite expired. Start again on the new PC to get a new QR code.";
    case "hub_unreachable":
      return "Your hub could not be reached. Check that your hub PC is on, then try again.";
    case "blocked":
      return "A PC cannot be added right now: see the notice at the top of this page.";
    case "not_allowed":
      return "This device is not allowed to add a PC to your cloud. Use the P2PC app on your hub PC.";
    case "invite_refused":
      return "Your hub did not accept this invite: it has expired, or the clocks of the new PC and the hub PC differ by more than two minutes. Check both clocks, then start again on the new PC.";
    case "too_many":
      return "Too many PCs are waiting to join, or this device asked too often in the last hour. Approve or reject the open requests on your hub PC, or try again later.";
    case "pc_unreachable":
      return "The new PC could not be reached. Check that it is online and still shows the QR code, then try again.";
    case "already_open":
      return ALREADY_OPEN;
    case "invalid_code":
      return "The new PC did not accept this invite: it may show a newer QR code by now. Scan the one on its screen.";
    case "pc_refused":
      return "The new PC refused the invite. Start again on the new PC.";
    case "other_cloud":
      return "The new PC refused to join: what your hub handed over is for another cloud. Nothing was joined.";
    case "ended_at_reveal":
      return "Your hub ended the request before anyone could approve it: what the new PC sent does not match its QR code, or the request was rejected on your hub. Nothing was joined. Start again on the new PC, and scan the QR code on its own screen.";
    case "rejected":
      return "The request was rejected on your hub PC. Nothing was joined.";
    case "timed_out":
      return "The request ran out before it was approved on your hub PC. Start again on the new PC.";
    case "too_late":
      return "Your hub no longer hands out this invite: the approval came too late, or whoever approved may no longer do so. Start again on the new PC.";
    case "unconfirmed":
      return "The new PC did not confirm that it has the invite. Look at its screen: if it shows the six words below, go on there. If it does not, try again.";
    case "failed":
      return "Adding the PC failed. Start again on the new PC.";
  }
}

/** Why the camera cannot scan the invite, and the way around it. */
export function inviteCameraMessage(failure: CameraFailure): string {
  switch (failure) {
    case "camera_denied":
      return "Camera access was denied. Allow the camera for this site in the browser's settings, or paste the invite link instead.";
    case "no_camera":
      return "This browser has no camera it can use here. Scan the QR code with this device's camera app, or paste the invite link instead.";
    case "camera_failed":
      return "The camera could not be started. Close other apps that use it and try again, or paste the invite link instead.";
  }
}
