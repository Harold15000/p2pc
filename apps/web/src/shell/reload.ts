// SPDX-License-Identifier: Apache-2.0
//
// H2 §14.3: a web app older than the hub's `min_web_version` reloads to update. The deployed build may still be the
// old one (a host that lags, a cache), so it reloads once per minimum version and otherwise leaves the choice to the
// user, instead of reloading forever.

const KEY = "p2pc.reloaded-for-min-web-version";

/** Reloads unless it already did for `minWebVersion` in this tab; says whether it did. */
export function reloadForUpdate(
  storage: Pick<Storage, "getItem" | "setItem">,
  minWebVersion: string,
  reload: () => void,
): boolean {
  try {
    if (storage.getItem(KEY) === minWebVersion) return false;
    storage.setItem(KEY, minWebVersion);
  } catch {
    // Without a way to remember, one reload could become a loop.
    return false;
  }
  reload();
  return true;
}
