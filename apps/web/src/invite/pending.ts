// SPDX-License-Identifier: Apache-2.0
//
// The invite that was in the address when the web app started (shell/first.ts takes it out of the address bar and of
// the history, H2 §5.4 step 2), kept here until the invite page takes it. It is held in memory only, and given once.

let pending: string | null = null;

/** Keeps the invite of the address for the invite page; `null` when the address had none. */
export function holdPendingInvite(invite: string | null): void {
  pending = invite;
}

/** The invite of the address: the first call gets it, later ones `null`. */
export function takePendingInvite(): string | null {
  const invite = pending;
  pending = null;
  return invite;
}
