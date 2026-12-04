// SPDX-License-Identifier: Apache-2.0
//
// The explanations of H2 §9.6 that the web app shows: how to verify the copy it runs, and how to use one's own copy
// (the answer to "This cloud uses a relay that this copy of the web app does not allow", §9.5).

import type { JSX } from "preact";

import type { BuildInfo } from "../build-info";

/** The relays this copy may use: its CSP's `connect-src` (§9.5). */
export function AllowedRelays({ build }: { build: BuildInfo }): JSX.Element {
  return (
    <ul class="plain">
      {build.relays.map((relay) => (
        <li key={relay}>
          <code>{relay}</code>
        </li>
      ))}
    </ul>
  );
}

export function OwnCopyHelp({ build }: { build: BuildInfo }): JSX.Element {
  return (
    <div class="help">
      <p>
        Each copy of the P2PC web app may connect only to the relays it was built with. A cloud whose relays this copy
        does not allow needs its own copy: build the web app from the P2PC source with that cloud's relays (the{" "}
        <code>P2PC_WEB_RELAYS</code> setting), serve it from your own web server, and set its address as the web app
        address in the P2PC app on the hub PC. Devices then pair again with the new address.
      </p>
      <p>This copy allows these relays:</p>
      <AllowedRelays build={build} />
    </div>
  );
}

export function VerifyHelp({ build }: { build: BuildInfo }): JSX.Element {
  return (
    <div class="help">
      <p>
        This is version <code>{build.webVersion}</code> of the web app. Every official build comes with a list of its
        files and their SHA-256 hashes, <code>/web-manifest.json</code>, signed with the P2PC release key, and anyone
        can rebuild it from the source and compare.
      </p>
      <p>
        The P2PC app on your hub PC checks the copy that this address serves against that list: in its Settings, use
        Verify web app. A copy you built yourself cannot carry the release signature; it shows as a self-built copy.
      </p>
      <OwnCopyHelp build={build} />
    </div>
  );
}
