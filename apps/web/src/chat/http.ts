// SPDX-License-Identifier: Apache-2.0
//
// One HTTP/1.1 exchange over a service port connection (H2 §7.4). The request is written in the form the hub's port
// filter accepts: an origin-form path, `Host`, a body only with `Content-Length`, and `Connection: close`. The sending
// side then stays open, as the hub keeps it toward the service: a server may take its end for a client that went away,
// and an `admin` device's connection reaches the service raw. The answer comes from a container on another PC and is
// read as data: by `Content-Length`, chunked, or until the service closes, with each part bounded. The caller closes
// the stream.

import type { PortStream } from "../transport/types";

/** At most this much of an answer's status line and headers. */
const MAX_HEAD = 16 * 1024;
const MAX_HEADERS = 100;
/** At most this long a chunk-size line, extensions included. */
const MAX_SIZE_LINE = 1024;
/** At most this much of a chunked answer's trailer fields. */
const MAX_TRAILERS = 16 * 1024;

export type HttpFailure =
  /** Not an HTTP/1.x answer, or framed wrong. */
  | "bad_response"
  /** Over one of the bounds. */
  | "too_large"
  /** The stream ended before the answer did. */
  | "truncated"
  /** Reading or writing the stream failed. */
  | "broken";

export class HttpError extends Error {
  override name = "HttpError";
  constructor(
    readonly kind: HttpFailure,
    message: string,
  ) {
    super(message);
  }
}

export interface HttpCall {
  method: "GET" | "POST";
  /** Origin-form: the exact path of an allowed route (§7.4). */
  path: string;
  /** `host:port`, as the service expects it. */
  host: string;
  /** Fields besides `Host`, `Content-Length` and `Connection`, which are written here. */
  headers?: ReadonlyArray<readonly [string, string]>;
  body?: Uint8Array;
}

export interface HttpReply {
  readonly status: number;
  /** The header fields, names in lower case. */
  readonly headers: ReadonlyArray<readonly [string, string]>;
  /** The next piece of the body; `null` at its end. */
  read(): Promise<Uint8Array | null>;
  /** The rest of the body, up to `limit` bytes. */
  readAll(limit: number): Promise<Uint8Array>;
}

const TOKEN = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
const VALUE = /^[\x20-\x7e]*$/;
const PATH = /^\/[\x21-\x7e]*$/;
const STATUS_LINE = /^HTTP\/1\.[01] ([0-9]{3})(?: .*)?$/;
const FIELD_LINE = /^([!#$%&'*+.^_`|~0-9A-Za-z-]+):[ \t]*(.*?)[ \t]*$/;
const SIZE_LINE = /^([0-9A-Fa-f]{1,8})[ \t]*(?:;.*)?$/;

function concat(a: Uint8Array, b: Uint8Array): Uint8Array {
  if (a.length === 0) return b;
  const out = new Uint8Array(a.length + b.length);
  out.set(a);
  out.set(b, a.length);
  return out;
}

/** Bytes as text, one character per byte: the head of an answer is not decoded. */
function latin1(bytes: Uint8Array): string {
  let text = "";
  for (const byte of bytes) text += String.fromCharCode(byte);
  return text;
}

function requestBytes(call: HttpCall): Uint8Array {
  if (!PATH.test(call.path)) throw new TypeError("the path cannot be written in a request line");
  const fields: Array<readonly [string, string]> = [["Host", call.host], ...(call.headers ?? [])];
  if (call.body !== undefined) fields.push(["Content-Length", String(call.body.length)]);
  fields.push(["Connection", "close"]);
  let head = `${call.method} ${call.path} HTTP/1.1\r\n`;
  for (const [name, value] of fields) {
    if (!TOKEN.test(name) || !VALUE.test(value)) throw new TypeError("a header field cannot be written");
    head += `${name}: ${value}\r\n`;
  }
  return concat(new TextEncoder().encode(`${head}\r\n`), call.body ?? new Uint8Array());
}

/** The stream's bytes, and what was read of them but not used yet. */
class Source {
  readonly #stream: PortStream;
  #buffer: Uint8Array = new Uint8Array();
  #ended = false;

  constructor(stream: PortStream) {
    this.#stream = stream;
  }

  get buffer(): Uint8Array {
    return this.#buffer;
  }

  /** Reads more into the buffer; `false` at the end of the stream. */
  async fill(): Promise<boolean> {
    if (this.#ended) return false;
    let piece: Uint8Array | null;
    try {
      piece = await this.#stream.read();
    } catch {
      throw new HttpError("broken", "the connection broke");
    }
    if (piece === null) {
      this.#ended = true;
      return false;
    }
    this.#buffer = concat(this.#buffer, piece);
    return true;
  }

  take(count: number): Uint8Array {
    const taken = this.#buffer.slice(0, count);
    this.#buffer = this.#buffer.subarray(count);
    return taken;
  }

  /** Whether the buffer holds a whole line. */
  hasLine(): boolean {
    const buffer = this.#buffer;
    for (let i = 0; i + 1 < buffer.length; i++) if (buffer[i] === 13 && buffer[i + 1] === 10) return true;
    return false;
  }

  /** The next line without its CRLF, of at most `max` bytes. */
  async line(max: number): Promise<string> {
    let scanned = 0;
    for (;;) {
      const buffer = this.#buffer;
      for (let i = scanned; i + 1 < buffer.length; i++) {
        if (buffer[i] === 13 && buffer[i + 1] === 10) {
          if (i > max) throw new HttpError("too_large", "a line of the answer is too long");
          const line = latin1(this.take(i));
          this.take(2);
          return line;
        }
      }
      if (buffer.length > max + 1) throw new HttpError("too_large", "a line of the answer is too long");
      scanned = Math.max(0, buffer.length - 1);
      if (!(await this.fill())) throw new HttpError("truncated", "the answer ended inside a line");
    }
  }
}

async function readHead(source: Source): Promise<{ status: number; headers: Array<[string, string]> }> {
  let scanned = 0;
  let end = -1;
  while (end < 0) {
    const buffer = source.buffer;
    for (let i = scanned; i + 3 < buffer.length; i++) {
      if (buffer[i] === 13 && buffer[i + 1] === 10 && buffer[i + 2] === 13 && buffer[i + 3] === 10) {
        end = i;
        break;
      }
    }
    if (end >= 0) break;
    if (buffer.length > MAX_HEAD) throw new HttpError("too_large", "the answer's head is too long");
    scanned = Math.max(0, buffer.length - 3);
    if (!(await source.fill())) throw new HttpError("truncated", "the connection ended before the answer's head");
  }
  if (end > MAX_HEAD) throw new HttpError("too_large", "the answer's head is too long");
  const lines = latin1(source.take(end)).split("\r\n");
  source.take(4);
  const status = STATUS_LINE.exec(lines[0] ?? "");
  if (status === null) throw new HttpError("bad_response", "the answer is not HTTP/1.x");
  const fields = lines.slice(1);
  if (fields.length > MAX_HEADERS) throw new HttpError("too_large", "the answer has too many header fields");
  const headers: Array<[string, string]> = [];
  for (const line of fields) {
    const field = FIELD_LINE.exec(line);
    if (field === null) throw new HttpError("bad_response", "a header field of the answer is malformed");
    headers.push([(field[1] ?? "").toLowerCase(), field[2] ?? ""]);
  }
  return { status: Number(status[1]), headers };
}

type BodyRead = () => Promise<Uint8Array | null>;

function lengthBody(source: Source, length: number): BodyRead {
  let left = length;
  return async () => {
    if (left === 0) return null;
    if (source.buffer.length === 0 && !(await source.fill())) {
      throw new HttpError("truncated", "the answer ended before its Content-Length");
    }
    const piece = source.take(Math.min(left, source.buffer.length));
    left -= piece.length;
    return piece;
  };
}

function untilClose(source: Source): BodyRead {
  return async () => {
    if (source.buffer.length === 0 && !(await source.fill())) return null;
    return source.take(source.buffer.length);
  };
}

function joined(pieces: readonly Uint8Array[]): Uint8Array {
  return pieces.reduce<Uint8Array>((all, piece) => concat(all, piece), new Uint8Array());
}

/** A chunked body. Each read gives every chunk the stream has brought so far: one piece may carry many chunks. */
function chunkedBody(source: Source): BodyRead {
  let state: "size" | "data" | "end" | "trailers" | "done" = "size";
  let left = 0;
  return async () => {
    const pieces: Uint8Array[] = [];
    for (;;) {
      const some = pieces.length > 0;
      switch (state) {
        case "done":
          return some ? joined(pieces) : null;
        case "size": {
          if (some && !source.hasLine()) return joined(pieces);
          const size = SIZE_LINE.exec(await source.line(MAX_SIZE_LINE));
          if (size === null) throw new HttpError("bad_response", "a chunk size of the answer is malformed");
          left = Number.parseInt(size[1] ?? "", 16);
          state = left > 0 ? "data" : "trailers";
          break;
        }
        case "trailers": {
          if (some) return joined(pieces);
          let trailers = 0;
          for (;;) {
            const line = await source.line(MAX_TRAILERS);
            trailers += line.length + 2;
            if (trailers > MAX_TRAILERS) throw new HttpError("too_large", "the answer's trailer is too long");
            if (line === "") break;
          }
          state = "done";
          return null;
        }
        case "data": {
          if (source.buffer.length === 0) {
            if (some) return joined(pieces);
            if (!(await source.fill())) throw new HttpError("truncated", "the answer ended inside a chunk");
          }
          const piece = source.take(Math.min(left, source.buffer.length));
          left -= piece.length;
          pieces.push(piece);
          if (left === 0) state = "end";
          break;
        }
        case "end":
          if (some && source.buffer.length < 2) return joined(pieces);
          while (source.buffer.length < 2) {
            if (!(await source.fill())) throw new HttpError("truncated", "the answer ended inside a chunk");
          }
          if (source.buffer[0] !== 13 || source.buffer[1] !== 10) {
            throw new HttpError("bad_response", "a chunk of the answer is longer than its size");
          }
          source.take(2);
          state = "size";
          break;
      }
    }
  };
}

/** How the body is framed (RFC 9112 §6.3), for an answer to GET or POST. */
function framing(source: Source, status: number, headers: ReadonlyArray<readonly [string, string]>): BodyRead {
  if (status < 200) throw new HttpError("bad_response", "the answer is an interim one");
  if (status === 204 || status === 304) return async () => null;
  const values = (name: string): string[] =>
    headers.filter(([field]) => field === name).flatMap(([, value]) => value.split(","));
  const codings = values("transfer-encoding")
    .map((coding) => coding.trim().toLowerCase())
    .filter((coding) => coding !== "");
  if (codings.length > 0) return codings.at(-1) === "chunked" ? chunkedBody(source) : untilClose(source);
  const lengths = values("content-length").map((value) => value.trim());
  if (lengths.length === 0) return untilClose(source);
  if (!lengths.every((value) => /^[0-9]{1,15}$/.test(value)) || new Set(lengths.map(Number)).size !== 1) {
    throw new HttpError("bad_response", "the answer's Content-Length is malformed");
  }
  return lengthBody(source, Number(lengths[0]));
}

/** Sends `call` on `stream` and reads the answer's head; the body is read from the reply. */
export async function exchange(stream: PortStream, call: HttpCall): Promise<HttpReply> {
  const bytes = requestBytes(call);
  try {
    await stream.write(bytes);
  } catch {
    throw new HttpError("broken", "the request could not be sent");
  }
  const source = new Source(stream);
  const { status, headers } = await readHead(source);
  const read = framing(source, status, headers);
  return {
    status,
    headers,
    read,
    async readAll(limit: number): Promise<Uint8Array> {
      let all: Uint8Array = new Uint8Array();
      for (let piece = await read(); piece !== null; piece = await read()) {
        if (all.length + piece.length > limit) throw new HttpError("too_large", "the answer is too long");
        all = concat(all, piece);
      }
      return all;
    },
  };
}

/** The lines (NDJSON) of a body, each of at most `max` bytes. */
export class LineReader {
  readonly #body: Pick<HttpReply, "read">;
  readonly #max: number;
  readonly #decoder = new TextDecoder();
  #pending: Uint8Array = new Uint8Array();
  #done = false;

  constructor(body: Pick<HttpReply, "read">, max: number) {
    this.#body = body;
    this.#max = max;
  }

  /** The lines that the next piece of the body completes (blank ones left out); `null` after the last. */
  async next(): Promise<string[] | null> {
    if (this.#done) return null;
    const piece = await this.#body.read();
    if (piece === null) {
      this.#done = true;
      const last = this.#line();
      return last === null ? null : [last];
    }
    const lines: string[] = [];
    let start = 0;
    for (let i = piece.indexOf(10); i >= 0; i = piece.indexOf(10, start)) {
      this.#add(piece.subarray(start, i));
      const line = this.#line();
      if (line !== null) lines.push(line);
      start = i + 1;
    }
    this.#add(piece.subarray(start));
    return lines;
  }

  #add(bytes: Uint8Array): void {
    if (this.#pending.length + bytes.length > this.#max) throw new HttpError("too_large", "a line is too long");
    this.#pending = concat(this.#pending, bytes.slice());
  }

  #line(): string | null {
    const text = this.#decoder.decode(this.#pending).replace(/\r$/, "");
    this.#pending = new Uint8Array();
    return text.trim() === "" ? null : text;
  }
}
