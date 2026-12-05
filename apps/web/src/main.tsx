// SPDX-License-Identifier: Apache-2.0
//
// The web app's entry (H2 §9.1): it checks that the browser has what P2PC needs, then starts the shell with the
// browser's own services. Everything it wires is tested on its own; this file only connects them.

// First: takes the pairing ticket out of the address (§5.2).
import { pendingTicket } from "./shell/first";

import { render } from "preact";

import { BUILD } from "./build-info";
import { browserCamera } from "./pairing/camera";
import { detectPlatform } from "./pairing/platform";
import { App } from "./shell/App";
import { installOffers, tabStorageOf } from "./shell/browser";
import { browserClock } from "./shell/clock";
import type { Services } from "./shell/context";
import { pageModules } from "./shell/page-modules";
import { collectPages } from "./shell/pages";
import { HashRouter } from "./shell/router";
import { missingFeatures } from "./shell/support";
import { DeviceStore } from "./storage/keystore";
import { Vault } from "./storage/vault";
import { registerServiceWorker } from "./sw/register";
import { loadWasmTransport } from "./transport/load";
import { unsupportedMessage } from "./ui/messages";
import "./styles.css";

// At once: the browser may offer to install before the shell runs.
const onInstallOffer = installOffers(window);

function start(root: HTMLElement): void {
  const missing = missingFeatures(globalThis);
  if (missing.length > 0) {
    render(
      <p class="fatal" role="alert">
        {unsupportedMessage(missing)}
      </p>,
      root,
    );
    return;
  }
  const services: Services = {
    build: BUILD,
    platform: detectPlatform(navigator, window.matchMedia("(display-mode: standalone)").matches),
    router: new HashRouter(window),
    pages: collectPages(pageModules),
    ticket: pendingTicket,
    openStore: () => DeviceStore.open({ indexedDB, crypto, now: () => Date.now() }),
    openVault: () => Vault.open({ indexedDB, crypto }),
    clock: browserClock,
    transport: loadWasmTransport,
    camera: browserCamera(),
    crypto,
    persist: async () => (await navigator.storage?.persist?.()) ?? false,
    reload: () => location.reload(),
    tabStorage: tabStorageOf(() => sessionStorage),
    onInstallOffer,
  };
  render(<App services={services} />, root);
  registerServiceWorker(window, { target: BUILD.target, production: import.meta.env.PROD });
}

const root = document.getElementById("app");
if (root !== null) start(root);
