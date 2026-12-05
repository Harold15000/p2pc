// SPDX-License-Identifier: Apache-2.0
//
// The private chat's service (H2 §7.6, §9.4): Ollama's API, through exactly the template's `allowed_routes`
// (`GET /api/tags`, `POST /api/chat` with `stream: true`), one request per port connection (§7.4). What the service
// sends is data from a container on another PC: it is read line by line, bounded, and checked field by field, and
// only the answer's text is kept.

import { SessionBlocked } from "../hub/session";
import { DeviceError, type PortStream } from "../transport/types";
import { type HttpCall, HttpError, type HttpReply, LineReader, exchange } from "./http";

/** The port of Ollama's API in the template's service. */
export const OLLAMA_PORT = 11434;
const HOST = `127.0.0.1:${OLLAMA_PORT}`;
/** The hub's bound on a filtered request's body (§7.4). */
export const MAX_REQUEST_BYTES = 1024 * 1024;
/** An answer stops at this many characters. */
export const MAX_ANSWER_CHARS = 200_000;
/** At most this much of a line of a streamed answer. */
const MAX_LINE = 64 * 1024;
/** At most this much of `/api/tags`, and of an error's body. */
const MAX_TAGS_BYTES = 1024 * 1024;
const MAX_ERROR_BYTES = 64 * 1024;
/** At most this many characters of an error the service reports. */
const MAX_DETAIL = 300;

export interface Turn {
  role: "user" | "assistant";
  content: string;
}

export type ChatFailure =
  /** The hub refused the port or the request; `code` is its error code. */
  | "refused"
  /** The hub cannot be reached. */
  | "unreachable"
  /** The service answered an error; `detail` is its text. */
  | "service"
  /** The answer stopped before its end: the stream ended or broke. */
  | "interrupted"
  /** The answer is not what Ollama sends. */
  | "bad_answer"
  /** The answer passed MAX_ANSWER_CHARS. */
  | "too_long"
  /** The question alone does not fit in a request. */
  | "question_too_long";

export class ChatError extends Error {
  override name = "ChatError";
  constructor(
    readonly kind: ChatFailure,
    readonly code: string | null = null,
    /** Text from the service, at most MAX_DETAIL characters: show it as text. */
    readonly detail: string | null = null,
  ) {
    super(code === null ? `chat: ${kind}` : `chat: ${kind} (${code})`);
  }
}

/** Opens a connection to the service's port, such as `session.openPort(job, OLLAMA_PORT, true)`. */
export type OpenPort = () => Promise<PortStream>;

function failed(error: unknown): ChatError {
  if (error instanceof ChatError) return error;
  if (error instanceof HttpError) {
    switch (error.kind) {
      case "truncated":
      case "broken":
        return new ChatError("interrupted");
      case "bad_response":
      case "too_large":
        return new ChatError("bad_answer");
    }
  }
  if (error instanceof DeviceError && error.code === "api") return new ChatError("refused", error.apiCode ?? null);
  if (error instanceof DeviceError || error instanceof SessionBlocked) return new ChatError("unreachable");
  return new ChatError("interrupted");
}

function object(value: unknown): Record<string, unknown> | null {
  return typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Record<string, unknown>) : null;
}

function parse(bytes: Uint8Array): unknown {
  try {
    return JSON.parse(new TextDecoder().decode(bytes));
  } catch {
    return undefined;
  }
}

/** Why an answer other than 200 came: the hub's own (a problem with its `code`, §7.4) or the service's. */
async function refusal(reply: HttpReply): Promise<ChatError> {
  const type = reply.headers.find(([name]) => name === "content-type")?.[1] ?? "";
  let body: unknown;
  try {
    body = parse(await reply.readAll(MAX_ERROR_BYTES));
  } catch {
    body = undefined;
  }
  const fields = object(body);
  if (type.toLowerCase().startsWith("application/problem+json")) {
    const code = fields?.code;
    return new ChatError("refused", typeof code === "string" && /^[a-z_]{1,64}$/.test(code) ? code : null);
  }
  const error = fields?.error;
  return new ChatError("service", null, typeof error === "string" ? error.slice(0, MAX_DETAIL) : null);
}

async function call<T>(open: OpenPort, request: HttpCall, read: (reply: HttpReply) => Promise<T>): Promise<T> {
  let stream: PortStream;
  try {
    stream = await open();
  } catch (error) {
    throw failed(error);
  }
  try {
    const reply = await exchange(stream, request);
    if (reply.status !== 200) throw await refusal(reply);
    return await read(reply);
  } catch (error) {
    throw failed(error);
  } finally {
    stream.close();
  }
}

/** The models the service has (`GET /api/tags`). */
export async function listModels(open: OpenPort): Promise<string[]> {
  const request: HttpCall = { method: "GET", path: "/api/tags", host: HOST, headers: [["Accept", "application/json"]] };
  return call(open, request, async (reply) => {
    const models = object(parse(await reply.readAll(MAX_TAGS_BYTES)))?.models;
    if (!Array.isArray(models)) throw new ChatError("bad_answer");
    return models.map((model) => {
      const name = object(model)?.name;
      if (typeof name !== "string" || name === "" || name.length > 200) throw new ChatError("bad_answer");
      return name;
    });
  });
}

/** One line of a streamed answer: the text it adds, whether it is the last, or the service's error. */
function readLine(line: string): { text: string; done: boolean; error: string | null } {
  let value: unknown;
  try {
    value = JSON.parse(line);
  } catch {
    throw new ChatError("bad_answer");
  }
  const fields = object(value);
  if (fields === null) throw new ChatError("bad_answer");
  if (typeof fields.error === "string") return { text: "", done: false, error: fields.error.slice(0, MAX_DETAIL) };
  let text = "";
  if (fields.message !== undefined) {
    const message = object(fields.message);
    if (message === null) throw new ChatError("bad_answer");
    if (message.content !== undefined && typeof message.content !== "string") throw new ChatError("bad_answer");
    // Reasoning that the service sends apart (`message.thinking`) is not read.
    text = message.content ?? "";
  }
  if (fields.done !== undefined && typeof fields.done !== "boolean") throw new ChatError("bad_answer");
  return { text, done: fields.done === true, error: null };
}

/**
 * Asks `model` to answer the conversation (`POST /api/chat`, `stream: true`): `onText` gets the whole answer so far
 * each time a piece of the stream adds to it. A failure is a ChatError; what `onText` got by then is what came.
 */
export async function streamChat(
  open: OpenPort,
  chat: { model: string; turns: Turn[] },
  onText: (text: string) => void,
): Promise<string> {
  const body = new TextEncoder().encode(JSON.stringify({ model: chat.model, messages: chat.turns, stream: true }));
  if (body.length > MAX_REQUEST_BYTES) throw new ChatError("question_too_long");
  const request: HttpCall = {
    method: "POST",
    path: "/api/chat",
    host: HOST,
    headers: [
      ["Content-Type", "application/json"],
      ["Accept", "application/x-ndjson"],
    ],
    body,
  };
  return call(open, request, async (reply) => {
    const lines = new LineReader(reply, MAX_LINE);
    let answer = "";
    for (let batch = await lines.next(); batch !== null; batch = await lines.next()) {
      const before = answer.length;
      let done = false;
      let error: string | null = null;
      for (const line of batch) {
        const read = readLine(line);
        if (read.error !== null) {
          error = read.error;
          break;
        }
        answer += read.text;
        if (read.done) {
          done = true;
          break;
        }
      }
      const tooLong = answer.length > MAX_ANSWER_CHARS;
      if (tooLong) answer = answer.slice(0, MAX_ANSWER_CHARS);
      if (answer.length !== before) onText(answer);
      if (error !== null) throw new ChatError("service", null, error);
      if (tooLong) throw new ChatError("too_long");
      if (done) return answer;
    }
    throw new ChatError("interrupted");
  });
}

function turnBytes(turn: Turn): number {
  return new TextEncoder().encode(JSON.stringify(turn)).length;
}

/**
 * The newest turns of `turns` whose request fits in MAX_REQUEST_BYTES, starting with a question, without empty
 * answers. The last turn, the question, must fit on its own: a `question_too_long` ChatError otherwise.
 */
export function fitTurns(model: string, turns: readonly Turn[]): Turn[] {
  const kept = turns.filter((turn) => turn.role === "user" || turn.content !== "");
  let size = new TextEncoder().encode(JSON.stringify({ model, messages: [], stream: true })).length;
  let first = kept.length;
  while (first > 0) {
    const turn = kept[first - 1];
    if (turn === undefined) break;
    const more = turnBytes(turn) + (first === kept.length ? 0 : 1);
    if (size + more > MAX_REQUEST_BYTES) break;
    size += more;
    first--;
  }
  if (first === kept.length) throw new ChatError("question_too_long");
  while (first < kept.length - 1 && kept[first]?.role !== "user") first++;
  return kept.slice(first);
}
