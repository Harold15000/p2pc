// SPDX-License-Identifier: Apache-2.0

import { IDBFactory } from "fake-indexeddb";
import { describe, expect, it } from "vitest";

import { DB_NAME, RECORD_KEY, STORE_CHAT, STORE_DEVICE } from "../storage/db";
import { DeviceStore } from "../storage/keystore";
import { Vault } from "../storage/vault";
import { ChatHistory, type ChatMessage, HISTORY_PURPOSE, MAX_HISTORY_CHARS, MAX_HISTORY_MESSAGES, bounded } from "./history";

const SECRET = "my bank's PIN is 4321"; // gitleaks:allow

const CONVERSATION: ChatMessage[] = [
  { role: "user", content: SECRET },
  { role: "assistant", content: "Do not share it.", model: "qwen3:4b-instruct" },
  { role: "user", content: "Why?" },
  { role: "assistant", content: "Because", model: "qwen3:4b-instruct", interrupted: true },
];

async function history(idb: IDBFactory): Promise<ChatHistory> {
  return ChatHistory.open(await Vault.open({ indexedDB: idb, crypto: globalThis.crypto }));
}

async function rawDb(idb: IDBFactory): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = idb.open(DB_NAME);
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

/** What the chat store holds, as stored. */
async function stored(idb: IDBFactory): Promise<unknown[]> {
  const db = await rawDb(idb);
  try {
    return await new Promise((resolve, reject) => {
      const request = db.transaction(STORE_CHAT).objectStore(STORE_CHAT).getAll();
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
  } finally {
    db.close();
  }
}

async function put(idb: IDBFactory, value: unknown): Promise<void> {
  const db = await rawDb(idb);
  try {
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_CHAT, "readwrite");
      tx.objectStore(STORE_CHAT).put(value, RECORD_KEY);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  } finally {
    db.close();
  }
}

function asText(value: unknown): string {
  const sealed = value as { iv: Uint8Array; data: ArrayBuffer };
  return new TextDecoder("latin1").decode(sealed.data) + JSON.stringify(value);
}

describe("the chat history (§9.4: on the device, encrypted with the same CryptoKey)", () => {
  it("is empty before anything is stored", async () => {
    const chat = await history(new IDBFactory());
    expect(await chat.load()).toEqual({ messages: [], unreadable: false });
    await chat.close();
  });

  it("comes back as it was stored", async () => {
    const idb = new IDBFactory();
    const chat = await history(idb);
    await chat.save(CONVERSATION);
    await chat.close();
    const again = await history(idb);
    expect(await again.load()).toEqual({ messages: CONVERSATION, unreadable: false });
    await again.close();
  });

  it("is sealed: IndexedDB holds no word of it", async () => {
    const idb = new IDBFactory();
    const chat = await history(idb);
    await chat.save(CONVERSATION);
    await chat.close();
    const values = await stored(idb);
    expect(values).toHaveLength(1);
    expect(asText(values[0])).not.toContain("4321");
    expect(asText(values[0])).not.toContain("share");
  });

  it("is gone after Clear history", async () => {
    const idb = new IDBFactory();
    const chat = await history(idb);
    await chat.save(CONVERSATION);
    await chat.clear();
    expect(await chat.load()).toEqual({ messages: [], unreadable: false });
    await chat.close();
    expect(await stored(idb)).toEqual([]);
  });

  it("is gone when this browser forgets the cloud", async () => {
    const idb = new IDBFactory();
    const chat = await history(idb);
    await chat.save(CONVERSATION);
    await chat.close();
    const store = await DeviceStore.open({ indexedDB: idb, crypto: globalThis.crypto, now: () => 1 });
    await store.wipe();
    const after = await history(idb);
    expect((await after.load()).messages).toEqual([]);
    await after.close();
  });

  it("stores what was saved last when saves follow each other", async () => {
    const idb = new IDBFactory();
    const chat = await history(idb);
    const first = chat.save(CONVERSATION.slice(0, 1));
    const second = chat.save(CONVERSATION.slice(0, 3));
    await Promise.all([first, second]);
    expect((await chat.load()).messages).toEqual(CONVERSATION.slice(0, 3));
    await chat.close();
  });

  it("finishes its saves before it closes", async () => {
    const idb = new IDBFactory();
    const chat = await history(idb);
    void chat.save(CONVERSATION);
    await chat.close();
    const again = await history(idb);
    expect((await again.load()).messages).toEqual(CONVERSATION);
    await again.close();
  });

  it("says when what is stored cannot be read, and starts empty", async () => {
    const idb = new IDBFactory();
    const chat = await history(idb);
    await chat.save(CONVERSATION);
    await chat.close();
    const [record] = (await stored(idb)) as Array<{ iv: Uint8Array; data: ArrayBuffer }>;
    if (record === undefined) throw new Error("nothing stored");
    const tampered = new Uint8Array(record.data.slice(0));
    tampered[0] = (tampered[0] ?? 0) ^ 1;
    await put(idb, { iv: record.iv, data: tampered.buffer });
    const again = await history(idb);
    expect(await again.load()).toEqual({ messages: [], unreadable: true });
    await again.close();
  });

  it("does not open data sealed for another purpose", async () => {
    const idb = new IDBFactory();
    const vault = await Vault.open({ indexedDB: idb, crypto: globalThis.crypto });
    const plain = new TextEncoder().encode(JSON.stringify({ v: 1, messages: CONVERSATION }));
    const sealed = await vault.seal("device-key/1", plain);
    vault.close();
    await put(idb, sealed);
    const chat = await history(idb);
    expect((await chat.load()).unreadable).toBe(true);
    await chat.close();
  });

  it("checks what it reads, field by field", async () => {
    const idb = new IDBFactory();
    const vault = await Vault.open({ indexedDB: idb, crypto: globalThis.crypto });
    const bad = [
      { v: 2, messages: [] },
      { v: 1, messages: [{ role: "system", content: "x" }] },
      { v: 1, messages: [{ role: "user", content: 7 }] },
      { v: 1, messages: [{ role: "assistant", content: "x", interrupted: "yes" }] },
      { v: 1, messages: "all" },
    ];
    for (const value of bad) {
      await put(idb, await vault.seal(HISTORY_PURPOSE, new TextEncoder().encode(JSON.stringify(value))));
      const chat = await history(idb);
      expect((await chat.load()).unreadable, JSON.stringify(value)).toBe(true);
      await chat.close();
    }
    vault.close();
  });

  it("keeps the newest messages within its bounds", () => {
    const many: ChatMessage[] = Array.from({ length: MAX_HISTORY_MESSAGES + 10 }, (_, i) => ({
      role: i % 2 === 0 ? "user" : "assistant",
      content: `message ${i}`,
    }));
    const kept = bounded(many);
    expect(kept).toHaveLength(MAX_HISTORY_MESSAGES);
    expect(kept.at(-1)?.content).toBe(`message ${MAX_HISTORY_MESSAGES + 9}`);
    const big: ChatMessage[] = [
      { role: "user", content: "x".repeat(MAX_HISTORY_CHARS / 2) },
      { role: "assistant", content: "y".repeat(MAX_HISTORY_CHARS / 2) },
      { role: "user", content: "last" },
    ];
    expect(bounded(big).map((m) => m.content.slice(0, 4))).toEqual(["yyyy", "last"]);
  });
});

describe("the database", () => {
  it("gains the chat store when a browser has the first version, and keeps the device", async () => {
    const idb = new IDBFactory();
    const v1 = await new Promise<IDBDatabase>((resolve, reject) => {
      const request = idb.open(DB_NAME, 1);
      request.onupgradeneeded = () => {
        request.result.createObjectStore("vault");
        request.result.createObjectStore(STORE_DEVICE);
      };
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
    await new Promise<void>((resolve, reject) => {
      const tx = v1.transaction(STORE_DEVICE, "readwrite");
      tx.objectStore(STORE_DEVICE).put({ kept: true }, RECORD_KEY);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
    v1.close();
    const chat = await history(idb);
    await chat.save(CONVERSATION);
    expect((await chat.load()).messages).toEqual(CONVERSATION);
    await chat.close();
    const db = await rawDb(idb);
    const device = await new Promise((resolve) => {
      const request = db.transaction(STORE_DEVICE).objectStore(STORE_DEVICE).get(RECORD_KEY);
      request.onsuccess = () => resolve(request.result);
    });
    db.close();
    expect(device).toEqual({ kept: true });
  });
});
