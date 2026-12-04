// SPDX-License-Identifier: Apache-2.0
//
// What the web app tells the user, in one place. Where the spec gives the words, they are its words.

import type { ForgetOutcome, SessionState } from "../hub/session";
import type { CameraFailure } from "../pairing/camera";
import type { PairOutcome } from "../pairing/flow";

/** §14.3. */
export const UPDATE_HUB = "Update the P2PC app on your hub PC";
/** §9.5 (its pointer to §9.6 becomes the "How to verify this app" section of Settings). */
export const RELAY_NOT_ALLOWED =
  "This cloud uses a relay that this copy of the web app does not allow. Use your own copy.";

export interface PairMessage {
  text: string;
  /** Whether trying again with the same pairing code may work. */
  retry: boolean;
}

export function pairMessage(outcome: Exclude<PairOutcome, { kind: "paired" }>): PairMessage {
  switch (outcome.kind) {
    case "invalid_ticket":
      return {
        text: "This pairing code is not valid: it may have been used already or revoked. Make a new one on your hub PC.",
        retry: false,
      };
    case "expired":
      return { text: "This pairing code expired. Make a new one on your hub PC.", retry: false };
    case "relay_not_allowed":
      return { text: RELAY_NOT_ALLOWED, retry: false };
    case "invalid_label":
      return { text: "This device's name cannot be used.", retry: false };
    case "already_paired":
      return {
        text: `This browser is already paired with ${outcome.hubName}. To pair it with another cloud, use Forget this cloud in Settings first.`,
        retry: false,
      };
    case "unreachable":
      return { text: "Your hub could not be reached. Check that your hub PC is on, then try again.", retry: true };
    case "busy":
      return { text: "Your hub is busy. Try again in a minute.", retry: true };
    case "hub_too_old":
      return { text: UPDATE_HUB, retry: false };
    case "failed":
      return { text: "Pairing failed. Make a new pairing code on your hub PC and try again.", retry: false };
  }
}

/** §9.3: the warning that comes with "Use in Safari anyway". */
export const SAFARI_MAY_FORGET =
  "Safari may forget this pairing after 7 days without use. Add P2PC to your Home Screen to keep it.";

export interface Banner {
  text: string;
  /** `own_copy`: a pointer to how to use one's own copy of the web app (§9.6). */
  action?: "retry" | "reload" | "pair_again" | "own_copy";
}

export function sessionBanner(state: SessionState): Banner | null {
  switch (state.kind) {
    case "connecting":
      return null;
    case "online":
      return state.relaysRefused ? { text: RELAY_NOT_ALLOWED, action: "own_copy" } : null;
    case "offline":
      return { text: "Your hub cannot be reached right now. Check that your hub PC is on.", action: "retry" };
    case "hub_too_old":
      return { text: UPDATE_HUB };
    case "web_too_old":
      return { text: "This web app is older than your hub accepts. Reload the page to update it.", action: "reload" };
    case "not_paired":
      return {
        text: "This device is no longer paired with your hub. It may have been revoked on the hub PC.",
        action: "pair_again",
      };
  }
}

/** The connection state next to the hub's name; `null`: no paired device. */
export function stateLabel(state: SessionState | null): string {
  switch (state?.kind) {
    case undefined:
    case "not_paired":
      return "Not paired";
    case "connecting":
      return "Connecting";
    case "online":
      return "Online";
    case "offline":
      return "Offline";
    case "hub_too_old":
      return "Hub update needed";
    case "web_too_old":
      return "Update needed";
  }
}

export function cameraMessage(failure: CameraFailure): string {
  switch (failure) {
    case "camera_denied":
      return "Camera access was denied. Allow the camera for this site in the browser's settings, or paste the pairing link instead.";
    case "no_camera":
      return "This browser has no camera it can use here. Copy the pairing link on your hub PC and paste it instead.";
    case "camera_failed":
      return "The camera could not be started. Close other apps that use it and try again, or paste the pairing link instead.";
  }
}

/** Shown when the stored pairing could not be decrypted and was removed. */
export const UNREADABLE_PAIRING =
  "This browser's pairing could not be read, so it was removed. Pair again; you can revoke the old device on your hub PC.";

/** Shown when the browser's storage cannot be opened. */
export const NO_STORAGE =
  "This browser cannot keep a pairing: its storage is not available (a private window, or storage turned off for this site).";

/** Shown when the network module cannot be loaded. */
export const NO_TRANSPORT = "P2PC could not start its network module in this browser. Reload the page to try again.";

/** Shown instead of the app in a browser that lacks what P2PC needs (§9.1; shell/support.ts names the features). */
export function unsupportedMessage(missing: readonly string[]): string {
  const last = missing.at(-1) ?? "";
  const list = missing.length > 1 ? `${missing.slice(0, -1).join(", ")} and ${last}` : last;
  return `P2PC cannot run in this browser: it lacks ${list}. Use a recent Safari, Chrome, Firefox or Edge.`;
}

export interface ForgetMessage {
  text: string;
  /** Whether to offer "Forget on this device only". */
  offerLocal: boolean;
}

export function forgetMessage(outcome: Exclude<ForgetOutcome, "forgotten">): ForgetMessage {
  switch (outcome) {
    case "unreachable":
      return { text: "Your hub could not be reached, so it still lists this device.", offerLocal: true };
    case "blocked":
      return { text: "Your hub cannot be asked until it is updated, so it still lists this device.", offerLocal: true };
    case "failed":
      return { text: "Your hub did not revoke this device, so it still lists it.", offerLocal: true };
    case "refused":
      return {
        text: "Your hub refused: this may be the last device that can manage it. Revoke it from the hub PC instead.",
        offerLocal: false,
      };
  }
}

/** The warning that comes with "Forget on this device only". */
export const FORGET_LOCALLY_WARNING =
  "This browser will forget the pairing, but your hub PC will keep listing this device until you revoke it there.";
