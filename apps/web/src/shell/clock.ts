// SPDX-License-Identifier: Apache-2.0
//
// The time pages follow the hub by: they ask again after a while (a job that moves along, a PC that comes back). The
// browser build gives the browser's clock; tests give a manual one (testing/manual-clock.ts), so no test waits for
// real time.

export interface Clock {
  /** Milliseconds since the Unix epoch. */
  now(): number;
  /** Calls `callback` once, `ms` from now; returns the function that cancels the call. */
  after(ms: number, callback: () => void): () => void;
}

export const browserClock: Clock = {
  now: () => Date.now(),
  after(ms, callback) {
    const id = setTimeout(callback, ms);
    return () => clearTimeout(id);
  },
};
