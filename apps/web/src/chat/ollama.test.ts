// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";

import { SessionBlocked } from "../hub/session";
import { LAST_CHUNK, STREAM_HEAD, chunk, hubProblem, tokenLine, whole } from "../testing/fake-ollama";
import { ScriptedStream } from "../testing/scripted-stream";
import { DeviceError } from "../transport/types";
import { ChatError, MAX_ANSWER_CHARS, MAX_REQUEST_BYTES, type Turn, fitTurns, listModels, streamChat } from "./ollama";

const MODEL = "qwen3:4b-instruct";

function opener(stream: ScriptedStream): () => Promise<ScriptedStream> {
  return async () => stream;
}

async function failure(promise: Promise<unknown>): Promise<ChatError> {
  try {
    await promise;
  } catch (error) {
    if (error instanceof ChatError) return error;
    throw error;
  }
  throw new Error("no failure");
}

function answer(tokens: string[], end = true): string[] {
  const pieces = [STREAM_HEAD, ...tokens.map((t) => chunk(tokenLine(t)))];
  if (end) pieces.push(chunk(tokenLine("", true)), LAST_CHUNK);
  return pieces;
}

describe("the models (GET /api/tags)", () => {
  it("are the service's models", async () => {
    const models = { models: [{ name: MODEL, size: 1 }, { name: "qwen3:1.7b", size: 1 }] };
    const stream = new ScriptedStream([whole(200, "OK", "application/json", JSON.stringify(models))]);
    expect(await listModels(opener(stream))).toEqual([MODEL, "qwen3:1.7b"]);
    expect(stream.written).toBe("GET /api/tags HTTP/1.1\r\nHost: 127.0.0.1:11434\r\nAccept: application/json\r\nConnection: close\r\n\r\n");
    expect(stream.closed).toBe(true);
  });

  it("refuses an answer that is not a list of models", async () => {
    for (const body of ['{"models":"all"}', '{"models":[{"name":7}]}', "[]", "not json", '{"models":[{"name":""}]}']) {
      const stream = new ScriptedStream([whole(200, "OK", "application/json", body)]);
      expect((await failure(listModels(opener(stream)))).kind, body).toBe("bad_answer");
    }
  });
});

describe("a refusal", () => {
  it("is the hub's, with its code, when the hub answers inside the connection (§7.4)", async () => {
    const stream = new ScriptedStream([hubProblem(403, "Forbidden", "route_not_allowed")]);
    const error = await failure(listModels(opener(stream)));
    expect([error.kind, error.code]).toEqual(["refused", "route_not_allowed"]);
    const busy = new ScriptedStream([hubProblem(502, "Bad Gateway", "node_unreachable")]);
    const chat = await failure(streamChat(opener(busy), { model: MODEL, turns: [] }, () => {}));
    expect([chat.kind, chat.code]).toEqual(["refused", "node_unreachable"]);
  });

  it("is the hub's, with its code, when the hub refuses to open the port", async () => {
    const refuse = async (): Promise<never> => {
      throw new DeviceError("api", 409, "service_not_ready");
    };
    const error = await failure(listModels(refuse));
    expect([error.kind, error.code]).toEqual(["refused", "service_not_ready"]);
  });

  it("says the hub cannot be reached when the port cannot be opened for that", async () => {
    const lost = async (): Promise<never> => {
      throw new DeviceError("unreachable");
    };
    expect((await failure(listModels(lost))).kind).toBe("unreachable");
    const blocked = async (): Promise<never> => {
      throw new SessionBlocked("offline");
    };
    expect((await failure(streamChat(blocked, { model: MODEL, turns: [] }, () => {}))).kind).toBe("unreachable");
  });
});

describe("a chat (POST /api/chat, stream: true)", () => {
  const turns: Turn[] = [{ role: "user", content: "Say hello" }];

  it("sends the model and the conversation, and gives the answer as it grows", async () => {
    const stream = new ScriptedStream(answer(["Hel", "lo", "!"]));
    const seen: string[] = [];
    expect(await streamChat(opener(stream), { model: MODEL, turns }, (text) => seen.push(text))).toBe("Hello!");
    expect(seen).toEqual(["Hel", "Hello", "Hello!"]);
    const [head = "", body = ""] = stream.written.split("\r\n\r\n");
    expect(head).toBe(
      "POST /api/chat HTTP/1.1\r\nHost: 127.0.0.1:11434\r\nContent-Type: application/json\r\n" +
        `Accept: application/x-ndjson\r\nContent-Length: ${new TextEncoder().encode(body).length}\r\nConnection: close`,
    );
    expect(JSON.parse(body)).toEqual({ model: MODEL, messages: turns, stream: true });
    expect(stream.closed).toBe(true);
  });

  it("gives what came in one piece of the stream at once", async () => {
    const stream = new ScriptedStream([STREAM_HEAD, chunk(tokenLine("a")) + chunk(tokenLine("b")), chunk(tokenLine("", true)), LAST_CHUNK]);
    const seen: string[] = [];
    await streamChat(opener(stream), { model: MODEL, turns }, (text) => seen.push(text));
    expect(seen).toEqual(["ab"]);
  });

  it("says it was interrupted, after giving what came, when the stream ends early or breaks", async () => {
    const seen: string[] = [];
    const early = new ScriptedStream(answer(["Par", "tial"], false));
    expect((await failure(streamChat(opener(early), { model: MODEL, turns }, (t) => seen.push(t)))).kind).toBe(
      "interrupted",
    );
    expect(seen.at(-1)).toBe("Partial");
    const broken = new ScriptedStream([...answer(["Par"], false), new DeviceError("closed")]);
    expect((await failure(streamChat(opener(broken), { model: MODEL, turns }, () => {}))).kind).toBe("interrupted");
    expect(broken.closed).toBe(true);
  });

  it("says what the service reported when it answers an error", async () => {
    const missing = JSON.stringify({ error: 'model "qwen3:1.7b" not found, try pulling it first' });
    const stream = new ScriptedStream([whole(404, "Not Found", "application/json; charset=utf-8", missing)]);
    const error = await failure(streamChat(opener(stream), { model: "qwen3:1.7b", turns }, () => {}));
    expect([error.kind, error.detail]).toEqual(["service", 'model "qwen3:1.7b" not found, try pulling it first']);
    const midway = new ScriptedStream([STREAM_HEAD, chunk(tokenLine("Hi")), chunk('{"error":"out of memory"}\n'), LAST_CHUNK]);
    const late = await failure(streamChat(opener(midway), { model: MODEL, turns }, () => {}));
    expect([late.kind, late.detail]).toEqual(["service", "out of memory"]);
  });

  it("keeps the service's error text short", async () => {
    const stream = new ScriptedStream([whole(500, "Internal Server Error", "application/json", JSON.stringify({ error: "x".repeat(5000) }))]);
    const error = await failure(streamChat(opener(stream), { model: MODEL, turns }, () => {}));
    expect(error.detail?.length).toBeLessThanOrEqual(300);
  });

  it("refuses an answer that is not Ollama's", async () => {
    const lines = ["not json\n", '{"message":{"content":7}}\n', '{"done":"yes"}\n', "[1]\n", '{"message":"hi"}\n'];
    for (const line of lines) {
      const stream = new ScriptedStream([STREAM_HEAD, chunk(line), LAST_CHUNK]);
      expect((await failure(streamChat(opener(stream), { model: MODEL, turns }, () => {}))).kind, line).toBe(
        "bad_answer",
      );
    }
  });

  it("leaves out reasoning the service sends apart from the answer", async () => {
    const thinking = `${JSON.stringify({ message: { role: "assistant", content: "", thinking: "hmm" }, done: false })}\n`;
    const stream = new ScriptedStream([STREAM_HEAD, chunk(thinking), chunk(tokenLine("Hi")), chunk(tokenLine("", true)), LAST_CHUNK]);
    expect(await streamChat(opener(stream), { model: MODEL, turns }, () => {})).toBe("Hi");
  });

  it("stops an answer longer than the bound, after giving what came", async () => {
    const piece = "y".repeat(10_000);
    const tokens = Array.from({ length: MAX_ANSWER_CHARS / 10_000 + 1 }, () => piece);
    const stream = new ScriptedStream(answer(tokens));
    let last = "";
    const error = await failure(streamChat(opener(stream), { model: MODEL, turns }, (t) => (last = t)));
    expect(error.kind).toBe("too_long");
    expect(last.length).toBe(MAX_ANSWER_CHARS);
    expect(stream.closed).toBe(true);
  });
});

describe("the conversation sent (§7.4: a body of at most 1 MiB)", () => {
  function bodySize(model: string, turns: Turn[]): number {
    return new TextEncoder().encode(JSON.stringify({ model, messages: turns, stream: true })).length;
  }

  it("is the whole conversation when it fits", () => {
    const turns: Turn[] = [
      { role: "user", content: "Hi" },
      { role: "assistant", content: "Hello" },
      { role: "user", content: "How are you?" },
    ];
    expect(fitTurns(MODEL, turns)).toEqual(turns);
  });

  it("is the newest turns that fit, starting with a question", () => {
    const big = "é".repeat(200_000);
    const turns: Turn[] = [];
    for (let i = 0; i < 6; i++) {
      turns.push({ role: "user", content: `${i} ${big}` }, { role: "assistant", content: `${i} ${big}` });
    }
    turns.push({ role: "user", content: "last" });
    const fitted = fitTurns(MODEL, turns);
    expect(bodySize(MODEL, fitted)).toBeLessThanOrEqual(MAX_REQUEST_BYTES);
    expect(fitted[0]?.role).toBe("user");
    expect(fitted.at(-1)?.content).toBe("last");
    expect(fitted.length).toBeLessThan(turns.length);
    expect(turns.slice(-fitted.length)).toEqual(fitted);
  });

  it("leaves out empty answers", () => {
    const turns: Turn[] = [
      { role: "user", content: "Hi" },
      { role: "assistant", content: "" },
      { role: "user", content: "Hello?" },
    ];
    expect(fitTurns(MODEL, turns)).toEqual([turns[0], turns[2]]);
  });

  it("refuses a question that does not fit on its own", () => {
    const error = (() => {
      try {
        fitTurns(MODEL, [{ role: "user", content: "\u0001".repeat(200_000) }]);
      } catch (e) {
        return e;
      }
      return null;
    })();
    expect(error).toBeInstanceOf(ChatError);
    expect((error as ChatError).kind).toBe("question_too_long");
  });
});
