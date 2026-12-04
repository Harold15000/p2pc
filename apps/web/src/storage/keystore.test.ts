// SPDX-License-Identifier: Apache-2.0

import { IDBFactory } from "fake-indexeddb";
import { describe, expect, it } from "vitest";

import { DB_NAME, RECORD_KEY, STORE_DEVICE } from "./db";
import { DeviceStore, type PairedFields } from "./keystore";
import { Vault, VaultError } from "./vault";

const HUB = { nodeId: "ae58ff8833241ac82d6ff7611046ed67b5072d142c588d0063e942d9a75502b6", relays: ["https://relay.example.com/"] };

const PAIRED: PairedFields = {
  deviceId: "dev_1",
  hubName: "Home",
  accountId: "acc_1",
  scopes: ["templates:launch"],
  serverVersion: "0.2.0",
  apiVersion: 2,
};

function key(): Uint8Array {
  return Uint8Array.from({ length: 32 }, (_, i) => 200 - i);
}

async function open(idb: IDBFactory): Promise<DeviceStore> {
  return DeviceStore.open({ indexedDB: idb, crypto: globalThis.crypto, now: () => 1_700_000_000_000 });
}

/** Every value in the database, as stored, for looking for plaintext. */
async function dump(idb: IDBFactory): Promise<unknown[]> {
  const db = await new Promise<IDBDatabase>((resolve, reject) => {
    const request = idb.open(DB_NAME);
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
  const values: unknown[] = [];
  for (const name of Array.from(db.objectStoreNames)) {
    const all = await new Promise<unknown[]>((resolve, reject) => {
      const request = db.transaction(name).objectStore(name).getAll();
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
    values.push(...all);
  }
  db.close();
  return values;
}

/** Rewrites the stored device record with `change`, through IndexedDB itself. */
async function rewriteRecord(idb: IDBFactory, change: (record: unknown) => unknown): Promise<void> {
  const db = await new Promise<IDBDatabase>((resolve, reject) => {
    const request = idb.open(DB_NAME);
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction(STORE_DEVICE, "readwrite");
    const store = tx.objectStore(STORE_DEVICE);
    const request = store.get(RECORD_KEY);
    request.onsuccess = () => store.put(change(request.result), RECORD_KEY);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
  db.close();
}

/** Changes one byte of the stored, encrypted device key, as a corrupted or tampered profile would. */
async function flipFirstCiphertextByte(idb: IDBFactory): Promise<void> {
  await rewriteRecord(idb, (record) => {
    const bytes = new Uint8Array((record as { sealedKey: { data: ArrayBuffer } }).sealedKey.data);
    bytes[0] = (bytes[0] ?? 0) ^ 1;
    return record;
  });
}

async function replaceRecord(idb: IDBFactory, value: unknown): Promise<void> {
  await rewriteRecord(idb, () => value);
}

function containsBytes(value: unknown, needle: Uint8Array, seen = new Set<unknown>()): boolean {
  if (value === null || typeof value !== "object" || seen.has(value)) return false;
  seen.add(value);
  if (value instanceof ArrayBuffer || ArrayBuffer.isView(value)) {
    const bytes =
      value instanceof ArrayBuffer ? new Uint8Array(value) : new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
    for (let i = 0; i + needle.length <= bytes.length; i++) {
      if (needle.every((b, j) => bytes[i + j] === b)) return true;
    }
    return false;
  }
  return Object.values(value).some((child) => containsBytes(child, needle, seen));
}

describe("DeviceStore (H2 §9.3)", () => {
  it("holds nothing at first", async () => {
    expect(await (await open(new IDBFactory())).load()).toEqual({ kind: "none" });
  });

  it("stores the device key encrypted, next to the hub, before pairing", async () => {
    const idb = new IDBFactory();
    const store = await open(idb);
    await store.savePending(key(), HUB, { label: "iPhone (Safari)", platform: "iOS Safari" });
    const loaded = await store.load();
    if (loaded.kind !== "device") throw new Error(loaded.kind);
    expect(loaded.record.state).toBe("pending");
    expect(loaded.record.hub).toEqual(HUB);
    expect(loaded.record.label).toBe("iPhone (Safari)");
    expect(await loaded.deviceKey()).toEqual(key());
    // Nowhere in the database in the clear.
    expect(containsBytes(await dump(idb), key())).toBe(false);
  });

  it("encrypts with a non-extractable AES-GCM-256 key kept in IndexedDB", async () => {
    const idb = new IDBFactory();
    const store = await open(idb);
    await store.savePending(key(), HUB, { label: "l", platform: "p" });
    const keys = (await dump(idb)).filter((value): value is CryptoKey => value instanceof CryptoKey);
    expect(keys).toHaveLength(1);
    const [stored] = keys as [CryptoKey];
    expect(stored.extractable).toBe(false);
    expect(stored.algorithm).toMatchObject({ name: "AES-GCM", length: 256 });
    expect([...stored.usages].sort()).toEqual(["decrypt", "encrypt"]);
    await expect(globalThis.crypto.subtle.exportKey("raw", stored)).rejects.toThrow();
  });

  it("keeps one wrapping key across openings, so a later visit decrypts what an earlier one stored", async () => {
    const idb = new IDBFactory();
    await (await open(idb)).savePending(key(), HUB, { label: "l", platform: "p" });
    const again = await (await open(idb)).load();
    if (again.kind !== "device") throw new Error(again.kind);
    expect(await again.deviceKey()).toEqual(key());
  });

  it("records the hub's answer once paired", async () => {
    const idb = new IDBFactory();
    const store = await open(idb);
    await store.savePending(key(), HUB, { label: "l", platform: "p" });
    await store.markPaired(PAIRED);
    const loaded = await (await open(idb)).load();
    if (loaded.kind !== "device") throw new Error(loaded.kind);
    expect(loaded.record.state).toBe("paired");
    expect(loaded.record.paired).toEqual({ ...PAIRED, pairedAt: 1_700_000_000_000 });
    expect(await loaded.deviceKey()).toEqual(key());
  });

  it("refreshes the hub's relays", async () => {
    const store = await open(new IDBFactory());
    await store.savePending(key(), HUB, { label: "l", platform: "p" });
    await store.updateRelays(["https://other.example.com/"]);
    const loaded = await store.load();
    if (loaded.kind !== "device") throw new Error(loaded.kind);
    expect(loaded.record.hub.relays).toEqual(["https://other.example.com/"]);
  });

  it("says when the stored key no longer decrypts, instead of returning bytes", async () => {
    const idb = new IDBFactory();
    const store = await open(idb);
    await store.savePending(key(), HUB, { label: "l", platform: "p" });
    await flipFirstCiphertextByte(idb);
    const loaded = await store.load();
    if (loaded.kind !== "device") throw new Error(loaded.kind);
    await expect(loaded.deviceKey()).rejects.toThrow("cannot be decrypted");
  });

  it("treats a stored key of the wrong length as unreadable too", async () => {
    const idb = new IDBFactory();
    const store = await open(idb);
    await store.savePending(key(), HUB, { label: "l", platform: "p" });
    const vault = await Vault.open({ indexedDB: idb, crypto: globalThis.crypto });
    const short = await vault.seal("device-key/1", new Uint8Array(16));
    vault.close();
    await rewriteRecord(idb, (record) => ({ ...(record as object), sealedKey: short }));
    const loaded = await store.load();
    if (loaded.kind !== "device") throw new Error(loaded.kind);
    await expect(loaded.deviceKey()).rejects.toThrow(VaultError);
  });

  it("forgets everything on wipe, wrapping key included", async () => {
    const idb = new IDBFactory();
    const store = await open(idb);
    await store.savePending(key(), HUB, { label: "l", platform: "p" });
    await store.wipe();
    // The database is gone, and with it the wrapping key: nothing sealed before can be opened again.
    expect((await idb.databases()).map((db) => db.name)).not.toContain(DB_NAME);
    expect(await (await open(idb)).load()).toEqual({ kind: "none" });
  });

  it("drops the device record and keeps the wrapping key", async () => {
    const idb = new IDBFactory();
    const store = await open(idb);
    await store.savePending(key(), HUB, { label: "l", platform: "p" });
    await store.deleteRecord();
    expect(await store.load()).toEqual({ kind: "none" });
    expect((await dump(idb)).filter((value) => value instanceof CryptoKey)).toHaveLength(1);
  });

  it("says when a stored record is not one it can read", async () => {
    const idb = new IDBFactory();
    const store = await open(idb);
    await store.savePending(key(), HUB, { label: "l", platform: "p" });
    await replaceRecord(idb, { v: 99, state: "paired" });
    expect(await store.load()).toEqual({ kind: "unreadable" });
  });
});

describe("Vault", () => {
  it("opens only what was sealed for the same purpose", async () => {
    const vault = await Vault.open({ indexedDB: new IDBFactory(), crypto: globalThis.crypto });
    const sealed = await vault.seal("chat-history/1", new TextEncoder().encode("hello"));
    expect(new TextDecoder().decode(await vault.unseal("chat-history/1", sealed))).toBe("hello");
    await expect(vault.unseal("device-key/1", sealed)).rejects.toThrow("cannot be decrypted");
  });

  it("uses a fresh nonce for every seal", async () => {
    const vault = await Vault.open({ indexedDB: new IDBFactory(), crypto: globalThis.crypto });
    const plain = new Uint8Array(8);
    const [a, b] = [await vault.seal("x/1", plain), await vault.seal("x/1", plain)];
    expect(a.iv).not.toEqual(b.iv);
    expect(a.iv).toHaveLength(12);
  });
});
