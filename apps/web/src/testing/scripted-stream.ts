// SPDX-License-Identifier: Apache-2.0
//
// A service port connection that answers from a script: each `read` gives the next piece (or throws it, for a broken
// stream), then `null`. It keeps what was written.

import { DeviceError, type PortStream } from "../transport/types";

export class ScriptedStream implements PortStream {
  readonly #pieces: Array<Uint8Array | Error>;
  readonly #written: Uint8Array[] = [];
  /** The sending side was finished. */
  shut = false;
  closed = false;

  constructor(pieces: ReadonlyArray<string | Uint8Array | Error>) {
    this.#pieces = pieces.map((piece) => (typeof piece === "string" ? new TextEncoder().encode(piece) : piece));
  }

  /** `text` cut into pieces of `size` bytes. */
  static split(text: string, size: number): ScriptedStream {
    const bytes = new TextEncoder().encode(text);
    const pieces: Uint8Array[] = [];
    for (let at = 0; at < bytes.length; at += size) pieces.push(bytes.slice(at, at + size));
    return new ScriptedStream(pieces);
  }

  async read(): Promise<Uint8Array | null> {
    if (this.closed) throw new DeviceError("closed");
    const next = this.#pieces.shift();
    if (next === undefined) return null;
    if (next instanceof Error) throw next;
    return next;
  }

  async write(bytes: Uint8Array): Promise<void> {
    if (this.closed || this.shut) throw new DeviceError("closed");
    this.#written.push(bytes.slice());
  }

  async shutdown(): Promise<void> {
    this.shut = true;
  }

  close(): void {
    this.closed = true;
  }

  /** Everything written, as text. */
  get written(): string {
    const all = new Uint8Array(this.#written.reduce((n, piece) => n + piece.length, 0));
    let at = 0;
    for (const piece of this.#written) {
      all.set(piece, at);
      at += piece.length;
    }
    return new TextDecoder().decode(all);
  }
}
