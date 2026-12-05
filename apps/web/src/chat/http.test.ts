// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";

import { ScriptedStream } from "../testing/scripted-stream";
import { DeviceError } from "../transport/types";
import { HttpError, LineReader, exchange } from "./http";

const HOST = "127.0.0.1:11434";
const OK = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

function text(bytes: Uint8Array): string {
  return new TextDecoder().decode(bytes);
}

async function body(stream: ScriptedStream, limit = 1 << 20): Promise<string> {
  const reply = await exchange(stream, { method: "GET", path: "/api/tags", host: HOST });
  return text(await reply.readAll(limit));
}

async function failure(promise: Promise<unknown>): Promise<string> {
  try {
    await promise;
  } catch (error) {
    if (error instanceof HttpError) return error.kind;
    throw error;
  }
  throw new Error("no failure");
}

describe("the request (§7.4)", () => {
  it("is one HTTP/1.1 request in the form the hub's port filter accepts, and the sending side stays open", async () => {
    const stream = new ScriptedStream([OK]);
    const payload = new TextEncoder().encode(`{"a":"héllo"}`);
    await exchange(stream, {
      method: "POST",
      path: "/api/chat",
      host: HOST,
      headers: [["Content-Type", "application/json"]],
      body: payload,
    });
    expect(stream.written).toBe(
      "POST /api/chat HTTP/1.1\r\nHost: 127.0.0.1:11434\r\nContent-Type: application/json\r\n" +
        `Content-Length: ${payload.length}\r\nConnection: close\r\n\r\n{"a":"héllo"}`,
    );
    expect(payload.length).toBe(14);
    // A server may take the end of the request side for a client that went away (an admin device's port is raw).
    expect(stream.shut).toBe(false);
  });

  it("has no Content-Length without a body", async () => {
    const stream = new ScriptedStream([OK]);
    await exchange(stream, { method: "GET", path: "/api/tags", host: HOST });
    expect(stream.written).toBe("GET /api/tags HTTP/1.1\r\nHost: 127.0.0.1:11434\r\nConnection: close\r\n\r\n");
  });

  it("refuses to write a line break or other control byte into the request's head", async () => {
    const stream = new ScriptedStream([OK]);
    const sneaky = { method: "GET" as const, path: "/api/tags\r\nX-Evil: 1", host: HOST };
    await expect(exchange(stream, sneaky)).rejects.toThrow(TypeError);
    const header = { method: "GET" as const, path: "/api/tags", host: HOST, headers: [["Accept", "a\nb"]] as const };
    await expect(exchange(stream, header)).rejects.toThrow(TypeError);
    expect(stream.written).toBe("");
  });
});

describe("the answer", () => {
  it("is read by Content-Length, and nothing after it", async () => {
    expect(await body(new ScriptedStream(["HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhelloEXTRA"]))).toBe("hello");
  });

  it("is read chunked, however the bytes are cut", async () => {
    const answer =
      "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\n\r\n" +
      // " wörld" is 7 bytes.
      "5;name=value\r\nhello\r\n7\r\n wörld\r\n0\r\nX-Trailer: 1\r\n\r\n";
    expect(await body(new ScriptedStream([answer]))).toBe("hello wörld");
    expect(await body(ScriptedStream.split(answer, 1))).toBe("hello wörld");
    expect(await body(ScriptedStream.split(answer, 7))).toBe("hello wörld");
  });

  it("is read until the service closes when it has no framing", async () => {
    expect(await body(new ScriptedStream(["HTTP/1.1 200 OK\r\n\r\nall ", "of ", "it"]))).toBe("all of it");
  });

  it("gives the status and the headers, names in lower case", async () => {
    const stream = new ScriptedStream(["HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}"]);
    const reply = await exchange(stream, { method: "GET", path: "/api/tags", host: HOST });
    expect(reply.status).toBe(404);
    expect(reply.headers).toContainEqual(["content-type", "application/json"]);
  });

  it("is the hub's own error when it refuses the request inside the connection (§7.4)", async () => {
    const problem = JSON.stringify({ type: "about:blank", title: "Conflict", status: 409, code: "service_not_running" });
    const stream = new ScriptedStream([
      `HTTP/1.1 409 Conflict\r\nContent-Type: application/problem+json\r\nContent-Length: ${problem.length}\r\n\r\n${problem}`,
    ]);
    const reply = await exchange(stream, { method: "GET", path: "/api/tags", host: HOST });
    expect(reply.status).toBe(409);
    expect(JSON.parse(text(await reply.readAll(65536)))).toMatchObject({ code: "service_not_running" });
  });

  it("says it was cut off when the stream ends inside the body", async () => {
    const chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel";
    expect(await failure(body(new ScriptedStream([chunked])))).toBe("truncated");
    const length = "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello";
    expect(await failure(body(new ScriptedStream([length])))).toBe("truncated");
    expect(await failure(body(new ScriptedStream(["HTTP/1.1 200 OK\r\nContent-Le"])))).toBe("truncated");
    expect(await failure(body(new ScriptedStream([])))).toBe("truncated");
  });

  it("says the stream broke when reading it fails", async () => {
    const stream = new ScriptedStream(["HTTP/1.1 200 OK\r\n\r\nsome", new DeviceError("unreachable")]);
    expect(await failure(body(stream))).toBe("broken");
  });

  it("refuses what is not an HTTP/1.x answer, or is framed wrong", async () => {
    const bad = [
      "HTTP/2 200 OK\r\n\r\n",
      "ICY 200 OK\r\n\r\n",
      "HTTP/1.1 2000 OK\r\n\r\n",
      "HTTP/1.1 200 OK\r\nno colon here\r\n\r\n",
      "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nabc",
      "HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n",
      "HTTP/1.1 200 OK\r\nContent-Length: 0x10\r\n\r\n",
      "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
      "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhelloXX0\r\n\r\n",
    ];
    for (const answer of bad) expect(await failure(body(new ScriptedStream([answer]))), answer).toBe("bad_response");
  });

  it("bounds the head, a chunk-size line and the body", async () => {
    const longHead = `HTTP/1.1 200 OK\r\nX-Long: ${"a".repeat(20_000)}\r\n\r\n`;
    expect(await failure(body(new ScriptedStream([longHead])))).toBe("too_large");
    const manyHeaders = `HTTP/1.1 200 OK\r\n${"X-A: 1\r\n".repeat(200)}\r\n`;
    expect(await failure(body(new ScriptedStream([manyHeaders])))).toBe("too_large");
    const longSize = `HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;${"x".repeat(5000)}\r\nhello\r\n0\r\n\r\n`;
    expect(await failure(body(new ScriptedStream([longSize])))).toBe("too_large");
    const big = `HTTP/1.1 200 OK\r\n\r\n${"x".repeat(100)}`;
    expect(await failure(body(new ScriptedStream([big]), 99))).toBe("too_large");
    expect(await body(new ScriptedStream([big]), 100)).toHaveLength(100);
  });
});

describe("lines (NDJSON)", () => {
  async function allLines(stream: ScriptedStream, maxLine = 1024): Promise<string[][]> {
    const reply = await exchange(stream, { method: "GET", path: "/api/tags", host: HOST });
    const reader = new LineReader(reply, maxLine);
    const out: string[][] = [];
    for (;;) {
      const lines = await reader.next();
      if (lines === null) return out;
      out.push(lines);
    }
  }

  it("gives the lines each piece completes, and the last one at the end", async () => {
    const stream = new ScriptedStream(["HTTP/1.1 200 OK\r\n\r\n", '{"a":1}\n{"b"', ':2}\r\n\n{"c":3}\n{"d"', ":4}"]);
    expect(await allLines(stream)).toEqual([['{"a":1}'], ['{"b":2}', '{"c":3}'], [], ['{"d":4}']]);
  });

  it("decodes UTF-8 cut between pieces", async () => {
    const bytes = new TextEncoder().encode('{"t":"ñandú 🦙"}\n');
    const pieces = [new TextEncoder().encode("HTTP/1.1 200 OK\r\n\r\n"), ...[...bytes].map((b) => Uint8Array.of(b))];
    expect((await allLines(new ScriptedStream(pieces))).flat()).toEqual(['{"t":"ñandú 🦙"}']);
  });

  it("refuses a line longer than the bound, even before its end arrives", async () => {
    const stream = new ScriptedStream(["HTTP/1.1 200 OK\r\n\r\n", "x".repeat(600), "x".repeat(600)]);
    expect(await failure(allLines(stream, 1000))).toBe("too_large");
  });
});
