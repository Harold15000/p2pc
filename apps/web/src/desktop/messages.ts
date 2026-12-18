// SPDX-License-Identifier: Apache-2.0
//
// Every sentence the desktop app's window says that the app does not send itself, in one place (as src/ui/messages.ts
// for the web app). The app sends the rest: the states' labels, the controls' names, the §8.6 and §8.8 notices of
// `status`, and first run's errors.

import { ApiError, HubAnswerError } from "../cloud/api";
import { DeviceError } from "../transport/types";
import type { DeviceName, Principal } from "./add-pc/approvals";
import type { CommandCode } from "./native";
import type { AttentionCode, ControlId, DistroPlanName, SetupStep } from "./views";

/** What a refused command means to the user (the app's `CommandError` codes). */
const COMMAND_MESSAGES: Record<CommandCode, string> = {
  invalid_argument: "That is not a valid choice.",
  not_allowed: "That is not possible right now.",
  busy: "Another action is still running.",
  not_available: "This is not available in this version of the app yet.",
  failed: "That did not work. Try again.",
  internal: "Something went wrong. Restart P2PC.",
};

export function commandMessage(code: CommandCode): string {
  return COMMAND_MESSAGES[code];
}

/** What the window asks before a control that loses work or takes the cloud offline (§8.4). */
export const CONFIRMATIONS: Partial<Record<ControlId, string>> = {
  stop_sharing: "Stop sharing this PC? Work running here stops and is retried on another PC.",
  stop_sharing_this_pc: "Stop sharing this PC? Its running jobs are cancelled. Your cloud stays on.",
  turn_off_cloud: "Turn off your cloud? Your phone and your other PCs lose your cloud until you turn it on again.",
};

/** The §8.8 errors of `attention`, in the spec's words ("The app shows"). */
export const ATTENTION: Record<AttentionCode, string> = {
  distro_unhealthy: "A check of P2PC's Linux environment on this PC failed.",
  hub_unreachable: "Your hub PC is off or offline.",
  hub_gone: "Your cloud is gone: remove P2PC from this PC, or join another cloud.",
  node_removed: "This PC was removed from your cloud.",
};

/** §8.8 `hub_gone`'s "Remove" when the app's uninstaller did not start: how to remove P2PC without it. */
export const REMOVE_FAILED =
  "P2PC's uninstaller did not start. To remove P2PC, open Settings > Apps > Installed apps and uninstall P2PC.";

export const CLOUD_READY = "Your cloud is ready.";

export const STARTING = "Starting P2PC...";

/** The page was opened by something other than the app: it has no commands to call. */
export const OUTSIDE_THE_APP = "This page is the P2PC desktop app's window: open the P2PC app.";

// --- First run (§8.2) ---

/** Step 1: what P2PC does and does not do, in five lines. */
export const WELCOME_LINES: readonly string[] = [
  "P2PC runs only what you start.",
  "Nothing of it is visible on your network.",
  "You can stop sharing or uninstall P2PC at any time.",
  "There is no account.",
  "There is no telemetry.",
];

export const STEP_TITLES: Record<SetupStep, string> = {
  welcome: "Welcome",
  checks: "Checking this PC",
  share: "What this PC shares",
  create_or_join: "Create or join",
  add_phone: "Add my phone",
  ready: "Your cloud is ready",
};

export const UPDATE_CHECKS_QUESTION = "Check for updates and verify the web app automatically:";
export const CHANGE_LATER = "You can change this later in Settings.";

/** What the window says while one of first run's actions runs. */
export const SETUP_ACTIONS = {
  saving: "Saving…",
  checking: "Checking this PC…",
  downloadingAgain: "Downloading P2PC again…",
  installingWsl: "Installing WSL…",
  /** Step 3 opens: the node is imported and its disk measured. */
  preparingFirst: "Preparing P2PC on this PC. This takes about a minute…",
  preparing: "Preparing P2PC on this PC…",
  creating: "Creating your cloud…",
  makingCode: "Making a pairing code…",
  revoking: "Revoking the phone…",
  finishing: "Finishing…",
} as const;

export const CHECKS_PASSED = "This PC is ready for P2PC.";

/** The node image's download (steps 2 and 3), in MB of 2^20 bytes. */
export function downloadLine(state: string, done: number, total: number | null, error: string | null): string | null {
  const mb = (bytes: number): number => Math.round(bytes / 1048576);
  if (state === "running") return `Downloading P2PC: ${mb(done)} MB${total === null ? "" : ` of ${mb(total)} MB`}`;
  if (state === "done") return "P2PC is downloaded and verified.";
  if (state === "failed" && error !== null) return `Download: ${error}`;
  return null;
}

export const VIRTUALIZATION_GUIDE =
  "Restart your PC, open its firmware settings (often with F2 or Del at start-up) and turn on Intel VT-x or AMD-V " +
  "(SVM). Then open P2PC again.";

export const INSTALL_WSL =
  "P2PC runs its work inside WSL, Windows' own Linux environment, which this PC does not have yet (or has in a version " +
  "that is too old). Windows asks once for administrator permission to install it; it may then ask you to restart.";

export const RESTART_FOR_WSL = "Restart your PC to finish installing WSL. P2PC opens again after the restart.";

export function templatesNote(templatesGib: number): string {
  return `Marked: ${templatesGib} GiB for the AI chat and transcription.`;
}

export function templatesWarning(templatesGib: number): string {
  return `The AI chat and transcription may not run on this PC (they need ${templatesGib} GiB).`;
}

export const CREATE_HINT = "Create your cloud on the PC that is on most often.";

export const SCAN_CODE = "Scan this code with your phone's camera.";
export const QR_LABEL = "QR code to pair your phone";
export const PAIR_PHONE_HINT = "Use your cloud from your phone: pair it with this PC.";

export function openOnPhone(url: string): string {
  return `Or open ${url} on your phone.`;
}

export const WAITING_FOR_PHONE = "Waiting for your phone… The code is valid for 10 minutes.";

/** Step 5's list (§5.3 step 5): "Paired: <platform> — not you? Revoke", for a phone that used this step's code. */
export function pairedPhone(platform: string): string {
  return `Paired: ${platform === "" ? "a phone" : platform}`;
}

export const NOT_YOU = "— not you?";
export const REVOKE = "Revoke";
export const REVOKED = "— revoked";

export const READY_NOTE = "Your PCs and your phones show in this window.";

// --- The join flow (§5.4, T2-44) ---

/** What the window says while one of the join's actions runs. */
export const JOIN_ACTIONS = {
  making: "Making an invite…",
  joining: "Joining your cloud…",
  starting: "Starting P2PC on this PC…",
} as const;

export const JOIN_QR_LABEL = "QR code to add this PC to your cloud";
export const JOIN_SCAN =
  "Scan this code with your paired phone, then tap “Add this PC”. The code is valid for 15 minutes.";
/** §5.4 step 4: with the approval phrase. */
export const JOIN_APPROVAL_WORDS = "Your hub PC will show these words";
export const JOIN_APPROVE_ON_HUB = "Approve this PC in the P2PC app on your hub PC.";
/** §5.4 step 7: with the hub phrase, before "Join". */
export const JOIN_COMPARE = "Your phone shows a phrase too: join only if it is the same.";
export const JOIN_ONLY_IF_APPROVED = "Join only if you approved this PC on your hub PC";
/** §5.4 step 6: a join token for another hub than the phone's `InviteOpen` named. */
export const JOIN_HUB_MISMATCH = "This invite is for another cloud: do not join";
export const JOIN_EXPIRED = "The invite has expired.";
export const JOIN_STOPPED = "The invite was closed.";

/** The hub's name as the phone sent it (§5.4 step 6): the owner's own words, shown as text. */
export function joinCloudName(name: string): string {
  return `Cloud: ${name}`;
}

/** §5.4 "Fallback: invite text": the new PC's "Paste invite" field. */
export const PASTE_INVITE_LABEL = "Paste invite";
export const PASTE_INVITE_HINT = "No phone at hand? Paste an invite copied on your hub PC (“Add a PC”).";

/** A pasted invite joined this PC: its node waits for the owner's confirmation before it takes work (§5.4, §5.5). */
export const JOINED = "This PC has joined your cloud.";
export const NODE_PHRASE_WORDS = "Your hub PC shows this PC with these words:";
export const START_SHARING_ASKS = "This PC takes work from your cloud once you start sharing.";
export const JOIN_DONE = "This PC has joined your cloud and shares what you chose.";

/** First run is over on a PC that joined, and it waits for "Start sharing" on the join screen. */
export const JOINED_FINISH = "This PC has joined your cloud: start sharing to finish.";

// --- "Add a PC": the hub PC approves new PCs, and makes invite texts (§5.4 step 5, "Fallback", §5.5) ---

/** How a PC joins (§5.4): its own app makes the invite, which the paired phone scans. */
export const ADD_PC_HOW =
  "To add a PC, install P2PC on it and choose “Join my cloud”, then scan its code with your paired phone.";
/** On a PC that is not the hub, which neither approves nor makes invites. */
export const ADD_PC_ON_HUB = "You approve new PCs in the P2PC app on your hub PC.";
export const WAITING_TITLE = "Waiting for your approval";
export const ASKING_HUB = "Asking your hub…";
export const NOTHING_WAITING = "No PC is waiting.";
/** §5.4 step 5. */
export const JOIN_REQUEST_TITLE = "A new PC wants to join your cloud";
export const APPROVE_ONLY_IF_SAME = "Approve only if your new PC shows the same words";
/** §5.4 step 5: a request still `awaiting_reveal` shows no phrase and cannot be approved. */
export const WAITING_FOR_WORDS = "Its words show here once your phone has opened the invite of the new PC.";
/** §5.5: a node that joined with an invite text. */
export const NODE_WAITING_TITLE = "New PC waiting";
export const NO_NODE_PHRASE = "Your hub sent no words for this PC: it cannot be approved here.";

/** What the window says while one of the page's actions runs. */
export const ADD_PC_ACTIONS = {
  approving: "Approving…",
  rejecting: "Rejecting…",
  removing: "Removing…",
  inviting: "Making an invite…",
} as const;

export const REQUEST_APPROVED = "Approved: finish on your new PC.";
export const REQUEST_REJECTED = "Rejected: that PC does not join.";
export const NODE_APPROVED = "Approved: that PC now gets work from your cloud.";
export const NODE_REMOVED = "Removed: that PC is no longer in your cloud.";

/** §5.4 "Fallback: invite text". */
export const INVITE_TITLE = "Invite text";
export const INVITE_HINT =
  "No phone at hand? Copy an invite, then paste it in “Paste invite” on the new PC. It works once, within 15 minutes.";
/** §5.4 "Pre-approved invites": explicit, unchecked, and offered on the hub PC only. */
export const PRE_APPROVE = "Pre-approve: this PC gets work as soon as it joins";
export const INVITE_LABEL = "The invite";
export const INVITE_COPIED = "Copied. Send it to the new PC by a private channel.";
export const INVITE_NOT_COPIED = "Select the invite and copy it. Send it to the new PC by a private channel.";
export const INVITE_WAITS = "The new PC then waits here for your approval, with its words.";
export const INVITE_PRE_APPROVED = "Whoever uses this invite first gets work from your cloud: keep it private.";

/** Why the hub did not answer, or refused what the page asked. */
export function hubFailed(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.code === "join_request_closed") return "This request is closed: start again on the new PC.";
    if (error.status === 404) return "It is no longer waiting.";
    if (error.status === 403) return "The app on this PC is not allowed to do this.";
    if (error.status === 429) return "Your hub is busy. Try again in a minute.";
    return "Your hub refused. Try again.";
  }
  if (error instanceof HubAnswerError) return "Your hub sent an answer this app cannot read.";
  if (error instanceof DeviceError) return "Your hub cannot be reached right now.";
  return "Something went wrong. Try again.";
}

/** How long ago the hub says `iso` was, at `now` (milliseconds; §5.4 step 5: "3 minutes ago"). */
export function timeAgo(iso: string, now: number): string {
  const then = Date.parse(iso);
  if (Number.isNaN(then)) return "at a time this app cannot read";
  const minutes = Math.floor((now - then) / 60_000);
  if (minutes < 1) return "less than a minute ago";
  if (minutes < 60) return minutes === 1 ? "1 minute ago" : `${minutes} minutes ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return hours === 1 ? "1 hour ago" : `${hours} hours ago`;
  const days = Math.floor(hours / 24);
  return days === 1 ? "1 day ago" : `${days} days ago`;
}

/**
 * Who asked or made an invite, as the owner can check it (§5.4 step 5, §5.5): a device by its label and platform as
 * the hub recorded them at pairing, never as a request claims.
 */
export function principalName(principal: Principal | null, devices: ReadonlyMap<string, DeviceName>): string {
  if (principal === null) return "unknown";
  if (principal.kind === "key") return `an API key (${principal.id})`;
  const device = devices.get(principal.id);
  if (device === undefined) return "a device your hub does not list";
  const label = device.label === null || device.label.trim() === "" ? "A device without a name" : device.label;
  const platform = device.platform.trim();
  const details = [platform, device.revoked ? "revoked" : ""].filter((part) => part !== "").join(", ");
  return details === "" ? label : `${label} (${details})`;
}

export function requestFrom(name: string): string {
  return `From: ${name}`;
}

export function askedAgo(ago: string): string {
  return `Asked ${ago}`;
}

export function nodeWaiting(name: string): string {
  return `${NODE_WAITING_TITLE}: ${name}`;
}

export function inviteMadeBy(name: string): string {
  return `Invite made by: ${name}`;
}

export function joinedAgo(ago: string): string {
  return `Joined ${ago}`;
}

// --- This PC, after first run (§8.4) ---

export const SHARE_APPLYING = "Applying the share…";
export const SHARE_APPLIED = "Applied. Work that already runs keeps what it has.";

// --- Live capacity (§8.10): the two switches ---

export const MEMORY_AVAILABLE_LABEL = "Only use memory this PC is not using";
export const MEMORY_AVAILABLE_NOTE =
  "P2PC offers what Windows leaves free, up to the figure above, and leaves you a margin. Work that already runs " +
  "keeps its memory.";
/** The RAM control while the memory switch is on: the figure is a cap. */
export const MEMORY_CAP_LABEL = "At most this much RAM";
/** First run's RAM control while the memory switch is on, written out: docs/beta-guide.md quotes it. */
export const MEMORY_CAP_GIB_LABEL = "At most this much RAM (GiB)";
export const MEMORY_FIXED_LABEL = "RAM";
export const ON_BATTERY_LABEL = "Share on battery";
export const ON_BATTERY_NOTE =
  "Off: a laptop takes no new work while it runs on its battery. A desktop PC with no battery is never paused by this.";
export const ON_BATTERY_SAVING = "Saving…";

/** §8.8 `join_pending`: the fixed words, with the node phrase to compare on the hub PC. */
export function joinPending(message: string, nodePhrase: string | null): string {
  return nodePhrase === null ? message : `${message}. This PC's phrase: ${nodePhrase}`;
}

// --- Settings ---

export const WEB_ACCESS_ORIGIN_LABEL = "The address your phone opens (pairing QR codes point to it)";
export const WEB_ACCESS_RELAYS_LABEL = "Relays of your cloud, one per line";
export const WEB_ACCESS_UNSET = "No web app address is set: your cloud cannot add a phone until one is saved.";
export const WEB_ACCESS_OFFICIAL = "This is the P2PC web app of this release.";
/** §9.6 item 2: an origin other than the official one cannot carry the release signature. */
export const WEB_ACCESS_SELF_BUILT = "Not verified: self-built copy";
export const WEB_ACCESS_SAVING = "Saving, and restarting your cloud…";
export const WEB_ACCESS_RESTART =
  "Saving restarts your cloud. After a change of the address, pair your phones again: their keys belong to the old " +
  "address.";

export function lastCheck(when: string | null): string {
  return when === null ? "No check for updates yet." : `Last check: ${when}`;
}

/** What the distro's update plan means to the user (§14.2); `null` where there is nothing to say. */
export const DISTRO_PLANS: Partial<Record<DistroPlanName, string>> = {
  wait_for_hub: "Waiting for your hub PC to update",
  update_app_first: "The P2PC distro is newer than this app: update the app first.",
  upgrade_now: "The P2PC distro is being updated.",
  ask: "The P2PC distro needs an update. It stops what runs on this PC for about a minute.",
};

// --- The uninstaller's cleanup (§8.7) ---

export const UNINSTALL_WHAT =
  "This removes P2PC from this PC: its scheduled task, the p2pc-node WSL distro (its container images and model files) " +
  "and its files in your profile.";
export const UNINSTALL_HUB_OK = "I understand: delete my cloud";
export const UNINSTALL_WORKING = "Removing P2PC… This can take a minute.";

export function uninstallStopped(message: string): string {
  return `P2PC was not removed: ${message}`;
}

export function uninstallLog(log: string): string {
  return `What was done is logged in ${log}.`;
}
