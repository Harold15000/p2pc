// SPDX-License-Identifier: Apache-2.0
//
// The private chat's service behind the fake hub's service ports (fake-hub.ts `ports`): Ollama's `GET /api/tags` and
// `POST /api/chat` with `stream: true`, as Ollama writes them (JSON with Content-Length; NDJSON, chunked). Each request
// is first checked as the hub's port filter checks it (H2 §7.4), and refused the same way inside the connection, so a
// test shows that what the page sends would pass the hub. Answers can be held token by token, cut short, or end with an
// error line.

import { DeviceError, type PortStream } from "../transport/types";
import type { FakeHub } from "./fake-hub";

const encoder = new TextEncoder();
const MAX_BODY = 1024 * 1024;
export const OLLAMA_MODEL = "qwen3:4b-instruct";

/** One line of a streamed chat answer. */
export function tokenLine(content: string, done = false, model = OLLAMA_MODEL): string {
  const line: Record<string, unknown> = {
    model,
    created_at: "2026-12-01T10:00:00.000000Z",
    message: { role: "assistant", content },
    done,
  };
  if (done) Object.assign(line, { done_reason: "stop", total_duration: 1, eval_count: 1 });
  return `${JSON.stringify(line)}\n`;
}

/** `text` as one HTTP/1.1 chunk. */
export function chunk(text: string): string {
  return `${encoder.encode(text).length.toString(16)}\r\n${text}\r\n`;
}

export const STREAM_HEAD = "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\n\r\n";
export const LAST_CHUNK = "0\r\n\r\n";

/** A whole answer with a body and Content-Length, as Ollama and the hub write one. */
export function whole(status: number, reason: string, contentType: string, body: string): string {
  const length = encoder.encode(body).length;
  return `HTTP/1.1 ${status} ${reason}\r\nContent-Type: ${contentType}\r\nContent-Length: ${length}\r\nConnection: close\r\n\r\n${body}`;
}

/** The hub's own answer inside the upgraded connection (§7.4). */
export function hubProblem(status: number, reason: string, code: string): string {
  const body = JSON.stringify({ type: "about:blank", title: reason, status, code, detail: "Refused by the hub." });
  return whole(status, reason, "application/problem+json", body);
}

export interface Answer {
  /** The pieces of the answer, one NDJSON line each. */
  tokens: string[];
  /** The stream ends after this many tokens, without its last line. */
  breakAfter?: number;
  /** After the tokens, a line with this error instead of the last line. */
  error?: string;
  /** Each token waits for `release()`. */
  held?: boolean;
}

export interface Received {
  jobId: string;
  port: number;
  waitReady: boolean;
  method: string;
  path: string;
  headers: Array<[string, string]>;
  body: string;
}

interface Request {
  method: string;
  path: string;
  headers: Array<[string, string]>;
  body: Uint8Array;
}

/** What the page asked the hub for when it opened the port. */
interface PortOpened {
  jobId: string;
  port: number;
  waitReady: boolean;
}

/** The request in `bytes` once it is complete; a refusal when it would not pass the hub's port filter. */
function parseRequest(bytes: Uint8Array): Request | "incomplete" | "invalid" {
  let end = -1;
  for (let i = 0; i + 3 < bytes.length; i++) {
    if (bytes[i] === 13 && bytes[i + 1] === 10 && bytes[i + 2] === 13 && bytes[i + 3] === 10) {
      end = i;
      break;
    }
  }
  if (end < 0) return bytes.length > 8192 ? "invalid" : "incomplete";
  const head = new TextDecoder().decode(bytes.subarray(0, end));
  if (!/^[\x20-\x7e\r\n]*$/.test(head)) return "invalid";
  const [line = "", ...fields] = head.split("\r\n");
  const start = /^([A-Z]+) (\/[\x21-\x7e]*) HTTP\/1\.1$/.exec(line);
  if (start === null || fields.length > 64) return "invalid";
  const headers: Array<[string, string]> = [];
  for (const field of fields) {
    const parsed = /^([!#$%&'*+.^_`|~0-9A-Za-z-]+):[ \t]*(.*?)[ \t]*$/.exec(field);
    if (parsed === null) return "invalid";
    headers.push([(parsed[1] ?? "").toLowerCase(), parsed[2] ?? ""]);
  }
  const named = (name: string): string[] => headers.filter(([n]) => n === name).map(([, v]) => v);
  const hosts = named("host");
  if (hosts.length > 1 || (hosts.length === 1 && !/^[A-Za-z0-9.-]+(:[0-9]{1,5})?$/.test(hosts[0] ?? ""))) return "invalid";
  if (named("transfer-encoding").length > 0 || named("expect").length > 0 || named("upgrade").length > 0) return "invalid";
  const lengths = named("content-length");
  if (lengths.length > 1 || (lengths.length === 1 && !/^[0-9]+$/.test(lengths[0] ?? ""))) return "invalid";
  const length = Number(lengths[0] ?? "0");
  if (length > MAX_BODY) return "invalid";
  if (bytes.length < end + 4 + length) return "incomplete";
  return { method: start[1] ?? "", path: start[2] ?? "", headers, body: bytes.slice(end + 4, end + 4 + length) };
}

class Connection implements PortStream {
  readonly #ollama: FakeOllama;
  readonly #port: PortOpened;
  #request: Uint8Array = new Uint8Array();
  #answered = false;
  readonly #out: Uint8Array[] = [];
  #ended = false;
  #closed = false;
  #wake: (() => void) | null = null;

  constructor(ollama: FakeOllama, port: PortOpened) {
    this.#ollama = ollama;
    this.#port = port;
  }

  get closed(): boolean {
    return this.#closed;
  }

  push(text: string): void {
    this.#out.push(encoder.encode(text));
    this.#notify();
  }

  end(): void {
    this.#ended = true;
    this.#notify();
  }

  #notify(): void {
    const wake = this.#wake;
    this.#wake = null;
    wake?.();
  }

  async read(): Promise<Uint8Array | null> {
    for (;;) {
      if (this.#closed) throw new DeviceError("closed");
      const next = this.#out.shift();
      if (next !== undefined) return next;
      if (this.#ended) return null;
      await new Promise<void>((resolve) => {
        this.#wake = resolve;
      });
    }
  }

  async write(bytes: Uint8Array): Promise<void> {
    if (this.#closed) throw new DeviceError("closed");
    if (this.#answered) return;
    const all = new Uint8Array(this.#request.length + bytes.length);
    all.set(this.#request);
    all.set(bytes, this.#request.length);
    this.#request = all;
    const request = parseRequest(all);
    if (request === "incomplete") return;
    this.#answered = true;
    if (request === "invalid") {
      this.push(hubProblem(400, "Bad Request", "invalid_request"));
      this.end();
      return;
    }
    void this.#ollama.answer(this, this.#port, request);
  }

  async shutdown(): Promise<void> {}

  close(): void {
    if (this.#closed) return;
    this.#closed = true;
    this.#ollama.connections.delete(this);
    this.#notify();
  }
}

export class FakeOllama {
  /** The models the service has (`/api/tags`). */
  models: string[] = [OLLAMA_MODEL];
  /** The next chats' answers, in order; with none left, the answer is "OK". */
  readonly answers: Answer[] = [];
  /** Every request that reached the service. */
  readonly received: Received[] = [];
  /** Set: the hub refuses to open the port with this error (`DeviceError` `api`). */
  refusal: { status: number; code: string } | null = null;
  /** The connections open now. */
  readonly connections = new Set<Connection>();
  #held = 0;
  #waiting: Array<() => void> = [];

  constructor(hub: FakeHub) {
    hub.ports = async (jobId, port, waitReady) => {
      if (this.refusal !== null) throw new DeviceError("api", this.refusal.status, this.refusal.code);
      const connection = new Connection(this, { jobId, port, waitReady });
      this.connections.add(connection);
      return connection;
    };
  }

  /** The bodies of the chats received, parsed. */
  get chats(): Array<{ model: string; messages: Array<{ role: string; content: string }>; stream: boolean }> {
    return this.received.filter((r) => r.path === "/api/chat").map((r) => JSON.parse(r.body));
  }

  /** Lets held answers send `count` more tokens. */
  release(count = 1): void {
    this.#held += count;
    const waiting = this.#waiting;
    this.#waiting = [];
    for (const wake of waiting) wake();
  }

  async #token(): Promise<void> {
    while (this.#held === 0) {
      await new Promise<void>((resolve) => this.#waiting.push(resolve));
    }
    this.#held--;
  }

  /** Answers `request` as the hub's filter and then Ollama would. */
  async answer(to: Connection, port: PortOpened, request: Request): Promise<void> {
    const route = `${request.method} ${request.path}`;
    if (port.port !== 11434 || (route !== "GET /api/tags" && route !== "POST /api/chat")) {
      to.push(hubProblem(403, "Forbidden", "route_not_allowed"));
      to.end();
      return;
    }
    const body = new TextDecoder().decode(request.body);
    this.received.push({ ...port, method: request.method, path: request.path, headers: request.headers, body });
    // Ollama answers only to a loopback Host.
    const host = request.headers.find(([name]) => name === "host")?.[1] ?? "";
    if (!/^(127\.0\.0\.1|localhost)(:[0-9]+)?$/.test(host)) {
      to.push(whole(403, "Forbidden", "text/plain", ""));
      to.end();
      return;
    }
    if (route === "GET /api/tags") {
      const models = this.models.map((name) => ({ name, model: name, size: 2_497_293_931, digest: "00", details: {} }));
      to.push(whole(200, "OK", "application/json; charset=utf-8", JSON.stringify({ models })));
      to.end();
      return;
    }
    const chat = JSON.parse(body) as { model?: unknown };
    if (typeof chat.model !== "string" || !this.models.includes(chat.model)) {
      const error = JSON.stringify({ error: `model "${String(chat.model)}" not found, try pulling it first` });
      to.push(whole(404, "Not Found", "application/json; charset=utf-8", error));
      to.end();
      return;
    }
    const answer = this.answers.shift() ?? { tokens: ["OK"] };
    to.push(STREAM_HEAD);
    for (const [i, token] of answer.tokens.entries()) {
      if (answer.breakAfter === i) {
        to.end();
        return;
      }
      if (answer.held) await this.#token();
      if (to.closed) return;
      to.push(chunk(tokenLine(token, false, chat.model)));
    }
    if (answer.breakAfter !== undefined && answer.breakAfter >= answer.tokens.length) {
      to.end();
      return;
    }
    if (answer.error !== undefined) to.push(chunk(`${JSON.stringify({ error: answer.error })}\n`));
    else to.push(chunk(tokenLine("", true, chat.model)));
    to.push(LAST_CHUNK);
    to.end();
  }
}
