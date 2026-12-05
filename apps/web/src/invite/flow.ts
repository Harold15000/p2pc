// SPDX-License-Identifier: Apache-2.0
//
// The phone's side of a phone-assisted join (H2 §5.4), for an invite the web app has scanned, been given by the
// address (§5.4 step 2) or had pasted:
// 1. check the invite before anything is sent: that it is one, and that this build may use its relays (§9.5);
// 2. relay it to the hub as a join request (step 3);
// 3. exchange the nonces with the new PC (step 4), after which the hub PC shows the request;
// 4. wait for the approval on the hub PC (steps 5 and 6);
// 5. hand the join token over to the new PC (step 6), and show the hub phrase that the PC shows too (step 7).
// The transport takes the steps and keeps the invite's code, the listener nonce and the join token to itself; this
// module decides what comes next and what a failure means for the person holding the phone. The hub decides
// everything about the request, the invite's expiry too, with its own clock (step 3): nothing here is a rule of its
// own, and no clock is read. A phone whose clock is wrong can add a PC all the same.

import { SessionBlocked } from "../hub/session";
import { relaysAllowed } from "../pairing/relays";
import { type AssistedJoin, DeviceError, JoinError } from "../transport/types";
import { type Invite, decodeInvite } from "./invite";

export interface JoinEnv {
  /** Starts the join on the hub (`HubSession.join`). */
  join(invite: string): Promise<AssistedJoin>;
  /** This build's relay origins (its CSP `connect-src`). */
  allowedRelays: readonly string[];
}

/** Why a join did not go through. */
export type JoinProblem =
  /** The text is not an invite, or not one that can be used. */
  | "not_an_invite"
  /** The new PC's listener is on a relay this build's CSP does not allow (§9.5). */
  | "relay_not_allowed"
  /** The new PC says that its invite has expired. */
  | "expired"
  /** The hub could not be reached. */
  | "hub_unreachable"
  /** The hub or this web app is too old, or this device is no longer paired: the shell's banner says which. */
  | "blocked"
  /** This device may not add a PC (`403`: it was paired without `nodes:invite`). */
  | "not_allowed"
  /** The hub refused the invite (`422 invalid_join_request`): expired on its clock, or not a valid one. */
  | "invite_refused"
  /** Too many join requests are open, or were made in the last hour (`429`). */
  | "too_many"
  /** The new PC could not be reached. */
  | "pc_unreachable"
  /** The new PC is bound to another phone (§5.4 step 7). */
  | "already_open"
  /** The new PC does not know this invite's code. */
  | "invalid_code"
  /** The new PC refused for a reason this build does not know. */
  | "pc_refused"
  /** The new PC refused the join token: it names another hub than the one the PC was told (§5.4 step 6). */
  | "other_cloud"
  /**
   * The request was over when the new PC's nonce reached the hub: the nonce does not match the invite's commitment,
   * or the request was rejected before. The hub answers alike, so the phone cannot tell which.
   */
  | "ended_at_reveal"
  /** The request was rejected on the hub PC. */
  | "rejected"
  /** The request expired before it was approved. */
  | "timed_out"
  /** The hub no longer hands out the join token of the approved request. */
  | "too_late"
  /** The new PC did not confirm the hand-over: it may have the join token all the same (§6.2). */
  | "unconfirmed"
  | "failed";

export type JoinState =
  | { kind: "requesting" }
  | { kind: "revealing" }
  /** "Approve the new PC in the P2PC app on your hub PC" (§5.4 step 4). */
  | { kind: "awaiting_approval" }
  | { kind: "delivering"; hubPhrase: readonly string[] }
  | { kind: "done"; hubPhrase: readonly string[] }
  /**
   * `retry`: the same step can be tried again. `hubPhrase`: set when the new PC may hold the join token although it
   * did not confirm the hand-over, so that the owner can still compare the words.
   */
  | { kind: "failed"; problem: JoinProblem; retry: boolean; hubPhrase: readonly string[] | null }
  | { kind: "cancelled" };

export type InviteCheck = { ok: true; invite: Invite } | { ok: false; problem: JoinProblem };

/**
 * Checks an invite before anything is sent: nothing leaves the phone for one that fails. Its expiry is not checked
 * here: the hub refuses an expired invite with its own clock (§5.4 step 3), and the new PC with its own.
 */
export function checkInvite(text: string, env: Pick<JoinEnv, "allowedRelays">): InviteCheck {
  const decoded = decodeInvite(text);
  // A browser reaches the new PC's listener through a relay only (§5.4 step 1).
  if (!decoded.ok || decoded.invite.relays.length === 0) return { ok: false, problem: "not_an_invite" };
  const invite = decoded.invite;
  if (!relaysAllowed(invite.relays, env.allowedRelays)) return { ok: false, problem: "relay_not_allowed" };
  return { ok: true, invite };
}

/** The steps of a join, in their order. */
type Step = "request" | "reveal" | "approval" | "deliver" | "over";

interface Failure {
  problem: JoinProblem;
  retry: boolean;
}

const final = (problem: JoinProblem): Failure => ({ problem, retry: false });
const again = (problem: JoinProblem): Failure => ({ problem, retry: true });

/** What a failed call of the hub means at `step`. */
function hubFailure(error: DeviceError, step: Step): Failure {
  switch (error.code) {
    case "unreachable":
    case "timeout":
    case "busy":
      return again("hub_unreachable");
    // The hub no longer knows this device: the shell's banner says so once the session has asked.
    case "not_paired":
      return final("blocked");
    case "api":
      if (error.status === 403) return final("not_allowed");
      if (step === "request" && error.status === 422 && error.apiCode === "invalid_join_request") {
        return final("invite_refused");
      }
      if (step === "request" && error.status === 429) return again("too_many");
      // After the approval, the hub mints no token for a request that is too old or whose approver is gone.
      if (step === "deliver" && error.status === 409 && error.apiCode === "join_request_closed") {
        return final("too_late");
      }
      return final("failed");
    default:
      return final("failed");
  }
}

/** What a failure of the join itself means at `step`. */
function joinFailure(error: JoinError, step: Step): Failure {
  switch (error.code) {
    case "invalid_input":
      return final(step === "request" ? "not_an_invite" : "failed");
    case "request":
      // Rejected at the reveal: by the hub, for a nonce that does not match, or by an admin just before.
      if (error.state === "rejected") return final(step === "reveal" ? "ended_at_reveal" : "rejected");
      return final(error.state === "expired" ? "timed_out" : "failed");
    case "refused":
      switch (error.reason) {
        case "already_open":
          return final("already_open");
        case "invalid_code":
          return final("invalid_code");
        case "expired":
          return final("expired");
        case "hub_mismatch":
          return final("other_cloud");
        default:
          return final("pc_refused");
      }
    case "unreachable":
      return again(step === "deliver" ? "unconfirmed" : "pc_unreachable");
    case "protocol":
    case "closed":
      return final("failed");
  }
}

function failureOf(error: unknown, step: Step): Failure {
  if (error instanceof JoinError) return joinFailure(error, step);
  if (error instanceof DeviceError) return hubFailure(error, step);
  if (error instanceof SessionBlocked) {
    return error.state === "offline" || error.state === "connecting" ? again("hub_unreachable") : final("blocked");
  }
  return final("failed");
}

/** One join, from the invite to the hand-over. */
export class JoinFlow {
  readonly #env: JoinEnv;
  readonly #invite: Invite;
  readonly #onState: (state: JoinState) => void;
  #state: JoinState = { kind: "requesting" };
  #join: AssistedJoin | null = null;
  /** The step that runs next, or that failed and can be tried again. */
  #step: Step = "request";
  #running = false;
  #cancelled = false;

  constructor(env: JoinEnv, invite: Invite, onState: (state: JoinState) => void) {
    this.#env = env;
    this.#invite = invite;
    this.#onState = onState;
  }

  get state(): JoinState {
    return this.#state;
  }

  toString(): string {
    return `JoinFlow(${this.#state.kind})`;
  }

  toJSON(): unknown {
    return { state: this.#state.kind };
  }

  #set(state: JoinState): JoinState {
    this.#state = state;
    this.#onState(state);
    return state;
  }

  /** Whether the hub may still hold the request open: it then counts against the device until it is withdrawn. */
  #withdrawable(): boolean {
    return this.#step === "reveal" || this.#step === "approval";
  }

  /** Ends what waits on `join`, and withdraws its request if the hub may still hold it open. */
  async #abandon(join: AssistedJoin, withdraw: boolean): Promise<void> {
    join.close();
    if (!withdraw) return;
    try {
      await join.withdraw();
    } catch {
      // The hub refuses for a request that is over, and it may be out of reach: the request then ends by itself.
    }
  }

  async #failed(error: unknown): Promise<JoinState> {
    const failure = failureOf(error, this.#step);
    const join = this.#join;
    const hubPhrase = join !== null && failure.problem === "unconfirmed" ? join.hubPhrase : null;
    // The request is over on the hub when the hub itself said that it cannot go on.
    const over = error instanceof JoinError && error.code === "request";
    const withdraw = this.#withdrawable() && !over;
    if (!failure.retry) this.#step = "over";
    const state = this.#set({ kind: "failed", problem: failure.problem, retry: failure.retry, hubPhrase });
    // A step that can be tried again keeps its request; any other failure ends the join here.
    if (!failure.retry && join !== null) await this.#abandon(join, withdraw);
    return state;
  }

  /**
   * Takes the join as far as it goes: from the join request the first time, and from the step that failed when that
   * step can be tried again. It ends `done`, `failed` or `cancelled`.
   */
  async run(): Promise<JoinState> {
    if (this.#running || this.#cancelled || this.#step === "over") return this.#state;
    this.#running = true;
    try {
      if (this.#step === "request") {
        this.#set({ kind: "requesting" });
        const join = await this.#env.join(this.#invite.reveal());
        if (this.#cancelled) {
          await this.#abandon(join, true);
          return this.#state;
        }
        this.#join = join;
        this.#step = "reveal";
      }
      const join = this.#join;
      if (join === null) throw new Error("the join has no request");
      // A join that is given up in the turn in which a step ends says nothing more, and takes no further step.
      if (this.#step === "reveal") {
        this.#set({ kind: "revealing" });
        await join.reveal();
        if (this.#cancelled) return this.#state;
        this.#step = "approval";
      }
      if (this.#step === "approval") {
        this.#set({ kind: "awaiting_approval" });
        await join.approved();
        if (this.#cancelled) return this.#state;
        this.#step = "deliver";
      }
      this.#set({ kind: "delivering", hubPhrase: join.hubPhrase });
      await join.deliver();
      if (this.#cancelled) return this.#state;
      this.#step = "over";
      join.close();
      return this.#set({ kind: "done", hubPhrase: join.hubPhrase });
    } catch (error) {
      // A cancelled join ends its steps with `closed`: that is no failure.
      if (this.#cancelled) return this.#state;
      return await this.#failed(error);
    } finally {
      this.#running = false;
    }
  }

  /**
   * Gives up: ends the step that waits, and withdraws the join request so that it does not hold one of the device's
   * open requests until it expires. It changes nothing once the join is over.
   */
  async cancel(): Promise<void> {
    if (this.#cancelled || this.#step === "over") return;
    this.#cancelled = true;
    const withdraw = this.#withdrawable();
    this.#step = "over";
    this.#set({ kind: "cancelled" });
    // A request that is still on its way is withdrawn by `run` when it comes back.
    if (this.#join !== null) await this.#abandon(this.#join, withdraw);
  }
}
