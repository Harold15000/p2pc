// SPDX-License-Identifier: Apache-2.0
//
// Writes the config of each static host (build/hosts.ts) for the relay list of a build, `P2PC_WEB_RELAYS` as the
// build reads it, into a directory:
//   npm --prefix apps/web run deploy-configs -- <dir>
// A relative <dir> is read from where npm was run. deploy/web/ holds the configs of the default relay list, and a
// test (build/hosts.test.ts) checks that they are what this writes: run it with `-- deploy/web` from the repository
// root after a change to build/csp.ts or build/hosts.ts.

import { mkdirSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

import { RelayListError, parseRelayList } from "../build/csp.ts";
import { HostConfigError, hostConfigs } from "../build/hosts.ts";

function main(args: string[]): number {
  const [dir, ...rest] = args;
  if (dir === undefined || dir === "" || rest.length > 0) {
    console.error("usage: npm --prefix apps/web run deploy-configs -- <dir>");
    return 2;
  }
  let configs: Array<[string, string]>;
  try {
    configs = hostConfigs(parseRelayList(process.env.P2PC_WEB_RELAYS));
  } catch (error) {
    if (error instanceof RelayListError || error instanceof HostConfigError) {
      console.error(`deploy-configs: ${error.message}`);
      return 1;
    }
    throw error;
  }
  // npm runs scripts in apps/web; INIT_CWD is where it was run.
  const out = resolve(process.env.INIT_CWD ?? process.cwd(), dir);
  mkdirSync(out, { recursive: true });
  for (const [name, text] of configs) writeFileSync(join(out, name), text);
  console.log(`deploy-configs: wrote ${configs.map(([name]) => name).join(", ")} to ${out}`);
  return 0;
}

process.exitCode = main(process.argv.slice(2));
