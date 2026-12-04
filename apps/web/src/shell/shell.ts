// SPDX-License-Identifier: Apache-2.0
//
// The shell's state, outside the UI: the device store, the paired device and its hub session, and what to tell the
// user about them. `App` renders a snapshot of it; pages act through it (`AppContext`).

import { type ForgetOutcome, HubSession, type SessionState } from "../hub/session";
import { type PairOutcome, pairDevice } from "../pairing/flow";
import type { DeviceRecord, DeviceStore } from "../storage/keystore";
import { VaultError } from "../storage/vault";
import type { DeviceTransport } from "../transport/types";
import { NO_STORAGE, NO_TRANSPORT, UNREADABLE_PAIRING } from "../ui/messages";
import type { InstallOffer, Services } from "./context";
import { reloadForUpdate } from "./reload";

export interface ShellSnapshot {
  phase: "starting" | "ready" | "failed";
  /** Why the shell cannot run (phase `failed`). */
  failure: string | null;
  /** Something to tell the user that no session state says, such as a pairing that could not be read. */
  notice: string | null;
  device: DeviceRecord | null;
  session: HubSession | null;
  state: SessionState | null;
  installOffer: InstallOffer | null;
}

/** The state of a paired device whose session could not start: "Try again" starts it again. */
const NOT_STARTED: SessionState = { kind: "offline", reason: "other" };

export class Shell {
  readonly #services: Services;
  readonly #listeners = new Set<(snapshot: ShellSnapshot) => void>();
  #snapshot: ShellSnapshot = {
    phase: "starting",
    failure: null,
    notice: null,
    device: null,
    session: null,
    state: null,
    installOffer: null,
  };
  #store: DeviceStore | null = null;
  #transport: DeviceTransport | null = null;
  #ticket: string | null;
  #closed = false;
  #stopSession: (() => void) | null = null;
  #stopInstallOffer: (() => void) | null = null;

  constructor(services: Services) {
    this.#services = services;
    this.#ticket = services.ticket;
  }

  get snapshot(): ShellSnapshot {
    return this.#snapshot;
  }

  subscribe(listener: (snapshot: ShellSnapshot) => void): () => void {
    this.#listeners.add(listener);
    return () => void this.#listeners.delete(listener);
  }

  #update(change: Partial<ShellSnapshot>): void {
    if (this.#closed) return;
    this.#snapshot = { ...this.#snapshot, ...change };
    for (const listener of [...this.#listeners]) listener(this.#snapshot);
  }

  #fail(failure: string): void {
    this.#update({ phase: "failed", failure });
  }

  /** Opens the store and the transport, then the session of a paired device. */
  async start(): Promise<void> {
    this.#stopInstallOffer = this.#services.onInstallOffer((installOffer) => this.#update({ installOffer }));
    try {
      this.#store = await this.#services.openStore();
    } catch {
      return this.#fail(NO_STORAGE);
    }
    if (this.#closed) return this.#store.close();
    try {
      this.#transport = await this.#services.transport();
    } catch {
      return this.#fail(NO_TRANSPORT);
    }
    let loaded;
    try {
      loaded = await this.#store.load();
    } catch {
      return this.#fail(NO_STORAGE);
    }
    if (loaded.kind === "device" && loaded.record.state === "paired") await this.#startSession(loaded.record);
    this.#update({ phase: "ready" });
  }

  /** Starts the session of the paired `device`; if it cannot start, the device shows as offline. */
  async #startSession(device: DeviceRecord): Promise<void> {
    const store = this.#store;
    const transport = this.#transport;
    if (store === null || transport === null) return;
    let session: HubSession;
    try {
      session = await HubSession.start({
        transport,
        store,
        build: this.#services.build,
        allowedRelays: this.#services.build.relays,
      });
    } catch (error) {
      if (error instanceof VaultError) {
        // The stored key does not decrypt, or is no key: nothing can recover it, so this browser pairs again.
        await this.#forgetHere(null, UNREADABLE_PAIRING);
      } else {
        this.#update({ device, session: null, state: NOT_STARTED });
      }
      return;
    }
    if (this.#closed) {
      await session.close();
      return;
    }
    this.#follow(session);
    this.#update({ device: session.device, session, state: session.state, notice: null });
    void this.refresh();
  }

  #follow(session: HubSession): void {
    this.#stopSession?.();
    this.#stopSession = session.subscribe((state) => {
      this.#update({ state, device: session.device });
      if (state.kind === "web_too_old") {
        reloadForUpdate(this.#services.tabStorage, state.minWebVersion, () => this.#services.reload());
      }
    });
  }

  #unfollow(): void {
    this.#stopSession?.();
    this.#stopSession = null;
  }

  /** Opens the storage afresh after it was deleted, for the next pairing. */
  async #reopen(notice: string | null): Promise<void> {
    this.#unfollow();
    try {
      this.#store = await this.#services.openStore();
    } catch {
      return this.#fail(NO_STORAGE);
    }
    this.#update({ device: null, session: null, state: null, notice });
  }

  /** Closes `session` if any and deletes this browser's storage, without telling the hub. */
  async #forgetHere(session: HubSession | null, notice: string | null): Promise<void> {
    this.#unfollow();
    try {
      if (session !== null) await session.forgetLocally();
      else await this.#store?.wipe();
    } catch {
      return this.#fail(NO_STORAGE);
    }
    await this.#reopen(notice);
  }

  takePendingTicket(): string | null {
    const ticket = this.#ticket;
    this.#ticket = null;
    return ticket;
  }

  async pair(ticket: string): Promise<PairOutcome> {
    const store = this.#store;
    const transport = this.#transport;
    if (store === null || transport === null) return { kind: "failed" };
    let outcome: PairOutcome;
    try {
      outcome = await pairDevice(
        {
          transport,
          store,
          crypto: this.#services.crypto,
          allowedRelays: this.#services.build.relays,
          persist: () => this.#services.persist(),
        },
        ticket,
        { label: this.#services.platform.label, platform: this.#services.platform.platform },
      );
    } catch {
      return { kind: "failed" };
    }
    if (outcome.kind === "paired") await this.#startSession(outcome.record);
    return outcome;
  }

  async forget(): Promise<ForgetOutcome> {
    const session = this.#snapshot.session;
    // No session (it could not start): the hub cannot be told, so the user chooses to forget here only, warned.
    if (session === null) return "unreachable";
    // Forgetting ends in `not_paired`, which is no news here: the shell stops listening until it knows the outcome.
    this.#unfollow();
    let outcome: ForgetOutcome;
    try {
      outcome = await session.forget();
    } catch (error) {
      this.#follow(session);
      this.#update({ state: session.state });
      throw error;
    }
    if (outcome === "forgotten") {
      // The session deleted the storage already.
      await this.#reopen(null);
    } else {
      this.#follow(session);
      this.#update({ state: session.state });
    }
    return outcome;
  }

  async forgetLocally(): Promise<void> {
    await this.#forgetHere(this.#snapshot.session, null);
  }

  /** Asks the hub again; for a paired device whose session could not start, starts it. */
  async refresh(): Promise<void> {
    const { session, device } = this.#snapshot;
    try {
      if (session !== null) await session.refresh();
      else if (device !== null) await this.#startSession(device);
    } catch {
      // The session's state says what went wrong; storing the hub's relays is tried again on the next refresh.
    }
  }

  async close(): Promise<void> {
    this.#closed = true;
    this.#stopInstallOffer?.();
    this.#unfollow();
    try {
      await this.#snapshot.session?.close();
    } finally {
      this.#store?.close();
    }
  }
}
