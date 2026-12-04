// SPDX-License-Identifier: Apache-2.0
//
// Stands in for the WebAssembly binding (`p2pc-device-wasm`, which scripts/build-web.sh makes) where there is none:
// in the tests, for the type checker, and in a build made with `P2PC_WEB_WITHOUT_WASM=1` (apps/web/check.sh, on a
// machine without a wasm32 toolchain). An app built with it starts, and says that it cannot connect.

const MISSING = "this build of the web app has no WebAssembly module";

export default async function init(): Promise<never> {
  throw new Error(MISSING);
}

export async function pair(_deviceKey: Uint8Array, _ticket: string, _label: string, _platform: string): Promise<never> {
  throw new Error(MISSING);
}

export class Connection {
  static async open(_deviceKey: Uint8Array, _nodeId: string, _relays: string[]): Promise<never> {
    throw new Error(MISSING);
  }
}
