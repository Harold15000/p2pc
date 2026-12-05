// SPDX-License-Identifier: Apache-2.0
//
// The desktop build's entry (H2 D3): the app's window, or the uninstaller's cleanup when the app opened
// `uninstall.html` (§8.7). The window calls only the app's own commands, through Tauri's `invoke`
// (`app.withGlobalTauri`): those of its pages (native.ts) and the device transport (transport/tauri.ts), which reaches
// the hub over the app's own device connection. Everything it wires is tested on its own; this file only connects them.

import { render } from "preact";

import { HashRouter } from "../shell/router";
import { type Invoke, TauriTransport } from "../transport/tauri";
import type { HubAddress } from "../transport/types";
import { DesktopApp } from "./DesktopApp";
import { OUTSIDE_THE_APP } from "./messages";
import { NativeApp } from "./native";
import { DESKTOP_PAGES } from "./page-modules";
import { Uninstall, isUninstallWindow } from "./uninstall/Uninstall";
import "../styles.css";

/** Tauri's `invoke`, which the app puts on the window; `null` when the page was opened some other way. */
function tauriInvoke(): Invoke | null {
  const tauri = (globalThis as { __TAURI__?: { core?: { invoke?: unknown } } }).__TAURI__;
  const invoke = tauri?.core?.invoke;
  return typeof invoke === "function" ? (invoke as Invoke) : null;
}

/** The window has neither the device key nor the hub's address: the app uses its own (transport/tauri.ts). */
const NO_KEY = new Uint8Array(0);
const NO_HUB: HubAddress = { nodeId: "", relays: [] };

function start(root: HTMLElement): void {
  const invoke = tauriInvoke();
  if (invoke === null) {
    render(
      <p class="fatal" role="alert">
        {OUTSIDE_THE_APP}
      </p>,
      root,
    );
    return;
  }
  const native = new NativeApp(invoke);
  if (isUninstallWindow(location.pathname)) {
    document.title = "Uninstall P2PC";
    render(<Uninstall native={native} />, root);
    return;
  }
  const transport = new TauriTransport(invoke);
  render(
    <DesktopApp
      services={{
        native,
        device: () => transport.open(NO_KEY, NO_HUB),
        router: new HashRouter(window),
        pages: DESKTOP_PAGES,
        every: (ms, tick) => {
          const timer = setInterval(tick, ms);
          return () => clearInterval(timer);
        },
        onFocus: (listener) => {
          window.addEventListener("focus", listener);
          return () => window.removeEventListener("focus", listener);
        },
      }}
    />,
    root,
  );
}

const root = document.getElementById("app");
if (root !== null) start(root);
