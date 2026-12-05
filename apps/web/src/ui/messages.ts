// SPDX-License-Identifier: Apache-2.0
//
// What the web app tells the user, in one place. Where the spec gives the words, they are its words.

import type { ChatError } from "../chat/ollama";
import {
  ApiError,
  type Health,
  HubAnswerError,
  type Job,
  type Node,
  type Setup,
  type SetupFailure,
} from "../cloud/api";
import { type ForgetOutcome, SessionBlocked, type SessionState } from "../hub/session";
import type { CameraFailure } from "../pairing/camera";
import type { PairOutcome } from "../pairing/flow";
import { DeviceError } from "../transport/types";

/** §14.3. */
export const UPDATE_HUB = "Update the P2PC app on your hub PC";
/** §9.5 (its pointer to §9.6 becomes the "How to verify this app" section of Settings). */
export const RELAY_NOT_ALLOWED =
  "This cloud uses a relay that this copy of the web app does not allow. Use your own copy.";

/** §5.3 step 3: how the app shows a hub that nobody named (its `hub_name` is empty). */
const UNNAMED_HUB = "your cloud";

/**
 * The hub's name as every page shows it (§5.3 step 3): the owner's name as it is, or "your cloud" while the hub has
 * none (an empty `hub_name`, or no name known). `capitalized` is for a name that stands on its own, as a heading
 * does: it changes only the words this function supplies, never the owner's name.
 */
export function displayHubName(name: string | null | undefined, options: { capitalized?: boolean } = {}): string {
  if (name !== null && name !== undefined && name !== "") return name;
  return options.capitalized === true ? "Your cloud" : UNNAMED_HUB;
}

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
        text: `This browser is already paired with ${displayHubName(outcome.hubName)}. To pair it with another cloud, use Forget this cloud in Settings first.`,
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

// The cloud's PCs and jobs, and the private chat (§9.2, §9.4). Status lines, like the spec's own words, have no final
// full stop.

/** Text from the hub, such as a job's `reason`, as a status line. */
function statusLine(text: string): string {
  const trimmed = text.trim().replace(/\.$/, "");
  return trimmed.charAt(0).toUpperCase() + trimmed.slice(1);
}

/** Megabytes (MiB) as gigabytes, for memory and downloads. */
export function gigabytes(mb: number): string {
  const gb = mb / 1024;
  return `${gb >= 10 ? Math.round(gb) : Math.round(gb * 10) / 10} GB`;
}

/** Whether a PC is on, from the cloud's point of view. */
export function pcOnline(node: Node): string {
  return node.online ? "Online" : "Off";
}

/** Whether a PC shares, or why not. */
export function pcSharing(node: Node): string {
  if (node.pendingApproval) return "Waiting for approval on the hub PC";
  if (node.paused) return "Sharing paused";
  if (node.draining) return "Not taking new jobs";
  return "Sharing";
}

/** A PC's GPUs, with their memory. */
export function pcGpus(node: Node): string {
  if (node.gpus.length === 0) return "No GPU";
  return node.gpus.map((gpu) => (gpu.vramMb === null ? gpu.name : `${gpu.name}, ${gigabytes(gpu.vramMb)}`)).join("; ");
}

/** A service's health (§7.2); `null` while it is not running. */
export function healthWords(health: Health | null): string {
  switch (health) {
    case null:
      return "Running";
    case "starting":
      return "Starting";
    case "healthy":
      return "Ready";
    case "unhealthy":
      return "Not responding";
  }
}

/** A job's state, in a few words, for a list. */
export function jobStateWords(job: Job): string {
  switch (job.status) {
    case "queued":
      return "Waiting for a PC";
    case "assigned":
      return "Starting";
    case "running":
      if (job.cancelRequested) return "Stopping";
      return job.service === null ? "Running" : healthWords(job.service.health);
    case "succeeded":
      return job.kind === "service" ? "Stopped" : "Finished";
    case "failed":
      return job.error === "health_check_failed" ? "Did not start correctly" : "Failed";
    case "timed_out":
      return "Stopped at its time limit";
    case "cancelled":
      if (job.reason === "idle_timeout") return "Stopped after being idle";
      if (job.reason === "cap_reached") return "Stopped: your daily limit was reached";
      return "Stopped";
    case "lost":
      return job.error === "restart_limit" ? "Stopped: its PC kept going offline" : "Its PC went offline";
  }
}

/**
 * Why a queued job waits, in words (§9.4: "Your GPU PC is off", "The GPU is busy"), from the PCs this device can see
 * (`null`: it cannot see them); the hub's own words when the PCs do not explain it.
 */
export function queuedReason(job: Job, nodes: readonly Node[] | null): string {
  const fromHub = job.reason === null || job.reason.trim() === "" ? null : statusLine(job.reason);
  if (nodes === null) return fromHub ?? "Waiting for a PC to run it";
  const gpu = job.gpu > 0;
  const able = nodes.filter((node) => !gpu || node.gpus.some((g) => g.usable));
  const many = able.length > 1;
  const pc = gpu ? (many ? "Your GPU PCs" : "Your GPU PC") : many ? "Your PCs" : "Your PC";
  const is = many ? "are" : "is";
  if (able.length === 0) return gpu ? "None of your PCs has a GPU it can share" : "None of your PCs has joined yet";
  const approved = able.filter((node) => !node.pendingApproval);
  if (approved.length === 0) return `${pc} ${is} waiting for approval on the hub PC`;
  const online = approved.filter((node) => node.online);
  if (online.length === 0) return `${pc} ${is} off`;
  const sharing = online.filter((node) => !node.paused && !node.draining);
  if (sharing.length === 0) return `${pc} ${is} not sharing right now`;
  if (gpu && sharing.every((node) => node.freeGpu < job.gpu)) return many ? "The GPUs are busy" : "The GPU is busy";
  return fromHub ?? "Waiting for a PC to take it";
}

/** Why something could not be read from the hub. */
export function readFailed(error: unknown): string {
  if (error instanceof SessionBlocked) return "Not available until your hub can be reached";
  if (error instanceof HubAnswerError) return "Your hub sent an answer this app cannot read";
  if (error instanceof ApiError && error.status === 403) return "This device is not allowed to see this";
  if (error instanceof DeviceError) return "Your hub cannot be reached right now";
  return "Something went wrong: try again";
}

/** How long ago `iso` was, at `now` (milliseconds). */
export function ago(iso: string, now: number): string {
  const then = Date.parse(iso);
  if (Number.isNaN(then)) return "";
  const minutes = Math.floor((now - then) / 60_000);
  if (minutes < 1) return "just now";
  if (minutes < 60) return `${minutes} min ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours} h ago`;
  const days = Math.floor(hours / 24);
  return days === 1 ? "1 day ago" : `${days} days ago`;
}

/** Why the chat service ended, when it ended by itself or was stopped (§7.2, §9.4). */
export function chatEnded(job: Job): string {
  switch (job.status) {
    case "timed_out":
      return "The chat service ran for its 30-day limit";
    case "cancelled":
      if (job.reason === "cap_reached") return "Your daily limit was reached";
      if (job.reason === "idle_timeout") return "The chat service stopped because nobody used it for a while";
      return "The chat service was stopped";
    case "lost":
      if (job.error === "restart_limit") return "Your GPU PC kept going offline";
      return "The PC running the chat service went offline";
    case "failed":
      if (job.error === "health_check_failed") return "The chat service did not start correctly";
      return "The chat service stopped with an error";
    default:
      return "The chat service stopped";
  }
}

/** Why the hub's model download failed (§7.6 "Reading"). */
export function setupFailed(reason: SetupFailure | null): string {
  switch (reason) {
    case "error_line":
      return "The model download failed: the chat service reported an error";
    case "bad_line":
      return "The model download failed: the chat service answered something unexpected";
    case "eof":
      return "The model download stopped before it finished";
    case "stream_broken":
      return "The model download was cut off: the connection to the PC broke";
    case "deadline":
      return "The model download took more than 2 hours";
    case null:
    case "unknown":
      return "The model download failed";
  }
}

/** How far the hub's model download is (§7.6, `service.setup`). */
export function downloadProgress(setup: Setup): string {
  if (setup.totalMb !== null) {
    return `Downloading the model: ${gigabytes(setup.completedMb)} of ${gigabytes(setup.totalMb)}`;
  }
  return setup.completedMb > 0 ? `Downloading the model: ${gigabytes(setup.completedMb)} so far` : "Downloading the model";
}

/** Why an answer, or the list of models, did not come from the chat service. */
export function chatFailed(error: ChatError): string {
  switch (error.kind) {
    case "refused":
      switch (error.code) {
        case "service_not_running":
        case "not_found":
          return "The chat service is not running";
        case "service_not_ready":
          return "The chat service is still starting: try again in a moment";
        case "too_many_connections":
          return "The chat service has too many connections: try again in a moment";
        case "node_unreachable":
          return "Your GPU PC cannot be reached";
        case "route_not_allowed":
          return "Your hub does not allow this request to the chat service";
        default:
          return "Your hub refused the request";
      }
    case "unreachable":
      return "Your hub cannot be reached right now";
    case "service":
      return error.detail === null || error.detail.trim() === ""
        ? "The chat service reported an error"
        : `The chat service reported an error: ${error.detail.trim()}`;
    case "interrupted":
      return "The connection was interrupted";
    case "bad_answer":
      return "The chat service sent an answer this app cannot read";
    case "too_long":
      return "The answer was too long and was cut off";
    case "question_too_long":
      return "Your message is too long";
  }
}

/** A launch met the running instance of another model (`409 singleton_running`, §9.4); `null`: not known yet. */
export function otherModelRunning(model: string | null): string {
  return model === null
    ? "The chat service is already running with another model: stop it to start another one"
    : `The chat service is already running with the model ${model}: stop it to start another one`;
}

/** Why a launch of `title` was refused (§7.6). */
export function launchRefused(error: ApiError, title: string): string {
  switch (error.code) {
    case "cap_exceeded":
      return `Your daily limit does not allow ${title}`;
    case "templates_unavailable":
      return "Your hub cannot offer templates right now: update the P2PC app on your hub PC";
    case "unknown_template":
      return `Your hub does not offer ${title}`;
    case "forbidden":
    case "image_not_allowed":
      return `This device is not allowed to start ${title}`;
    case "invalid_params":
      return `Your hub did not accept the settings for ${title}`;
    default:
      return `${title} could not be started: try again`;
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
