// SPDX-License-Identifier: Apache-2.0
//
// What the shell gives every page (`AppContext`), and what the shell itself is built from (`Services`: main.tsx makes
// the real ones, tests make fakes).

import type { BuildInfo } from "../build-info";
import type { ForgetOutcome, HubSession, SessionState } from "../hub/session";
import type { CameraEnv } from "../pairing/camera";
import type { PairOutcome } from "../pairing/flow";
import type { PlatformInfo } from "../pairing/platform";
import type { DeviceRecord, DeviceStore } from "../storage/keystore";
import type { Vault } from "../storage/vault";
import type { DeviceTransport } from "../transport/types";
import type { Clock } from "./clock";
import type { PageDef } from "./pages";
import type { HashRouter } from "./router";

/** The browser's offer to install the web app (Chrome's `beforeinstallprompt`), when there is one. */
export interface InstallOffer {
  prompt(): Promise<void>;
}

export interface AppContext {
  build: BuildInfo;
  platform: PlatformInfo;
  router: HashRouter;
  camera: CameraEnv;
  /** The paired device; `null` before pairing. */
  device: DeviceRecord | null;
  session: HubSession | null;
  /** The session's state; `null` without a session. */
  state: SessionState | null;
  /** The clock pages follow the hub by. */
  clock: Clock;
  /** Opens this browser's vault (§9.3), for what a page keeps encrypted: the chat history (§9.4). Close it after use. */
  openVault(): Promise<Vault>;
  installOffer: InstallOffer | null;
  /** The ticket taken out of the address at start, for the pairing page: the first call gets it, later ones `null`. */
  takePendingTicket(): string | null;
  /** Pairs with `ticket` under the device's default name and platform, then connects. */
  pair(ticket: string): Promise<PairOutcome>;
  /** "Forget this cloud" (§9.2): the hub revokes the device, then this browser forgets it. */
  forget(): Promise<ForgetOutcome>;
  /** Forgets the pairing on this device only, without telling the hub. */
  forgetLocally(): Promise<void>;
  /** Asks the hub again (`GET /v1/server`). */
  refresh(): Promise<void>;
}

/** What the shell is built from. */
export interface Services {
  build: BuildInfo;
  platform: PlatformInfo;
  router: HashRouter;
  pages: readonly PageDef[];
  /** The ticket taken out of the address at start (shell/address.ts). */
  ticket: string | null;
  openStore(): Promise<DeviceStore>;
  /** The vault the device store seals with, for the pages (`AppContext.openVault`). */
  openVault(): Promise<Vault>;
  clock: Clock;
  /** The transport; the browser build loads its WebAssembly module on the first call. */
  transport(): Promise<DeviceTransport>;
  camera: CameraEnv;
  crypto: Pick<Crypto, "getRandomValues">;
  /** `navigator.storage.persist()`. */
  persist(): Promise<boolean>;
  /** Reloads the page (§14.3). */
  reload(): void;
  /** Storage for this tab only (`sessionStorage`): it remembers the reload. */
  tabStorage: Pick<Storage, "getItem" | "setItem">;
  /** Tells the listener about the install offer, now and when it changes; returns the function that stops it. */
  onInstallOffer(listener: (offer: InstallOffer | null) => void): () => void;
}
