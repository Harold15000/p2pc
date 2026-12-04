// SPDX-License-Identifier: Apache-2.0
//
// The wrapping key of H2 §9.3: a non-extractable AES-GCM-256 `CryptoKey` that lives in IndexedDB (a stored
// `CryptoKey` stays non-extractable). What it seals is safe against copying the storage files or reading IndexedDB
// from another context; it is **not** safe against code running in this origin, which can call `decrypt` (§9.5 and
// §9.6 address that). Each kind of data seals under its own purpose, which is the AES-GCM additional data, so one
// kind's ciphertext never opens as another's (the device key here; the chat history of §9.4 later).

import { STORE_VAULT, VAULT_KEY, openDb, requestResult, transactionDone } from "./db";

export interface CryptoEnv {
  indexedDB: IDBFactory;
  crypto: Crypto;
}

/** Ciphertext with its nonce. */
export interface Sealed {
  iv: Uint8Array<ArrayBuffer>;
  data: ArrayBuffer;
}

/** Something sealed does not open: corrupted, tampered with, sealed for another purpose or with another key. */
export class VaultError extends Error {
  override name = "VaultError";
}

const PURPOSE = /^[a-z0-9-]+\/[0-9]+$/;
const IV_LEN = 12;

function additionalData(purpose: string): Uint8Array<ArrayBuffer> {
  if (!PURPOSE.test(purpose)) throw new VaultError("invalid purpose");
  return new TextEncoder().encode(`p2pc/${purpose}`);
}

/** A stored `CryptoKey`, recognised by its shape: the global constructor is not the same in every context. */
function isCryptoKey(value: unknown): value is CryptoKey {
  const key = value as Partial<CryptoKey> | null;
  return typeof key === "object" && key !== null && key.type === "secret" && Array.isArray(key.usages);
}

/** The stored wrapping key, or a new one stored now. Two tabs that race keep the same one. */
async function wrappingKey(db: IDBDatabase, crypto: Crypto): Promise<CryptoKey> {
  const existing = await requestResult(db.transaction(STORE_VAULT).objectStore(STORE_VAULT).get(VAULT_KEY));
  if (isCryptoKey(existing)) return existing;
  const fresh = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  // One read-write transaction reads and writes, so a key that another tab stored meanwhile wins.
  const tx = db.transaction(STORE_VAULT, "readwrite");
  const store = tx.objectStore(STORE_VAULT);
  let chosen: CryptoKey = fresh;
  const read = store.get(VAULT_KEY);
  read.onsuccess = () => {
    if (isCryptoKey(read.result)) chosen = read.result;
    else store.put(fresh, VAULT_KEY);
  };
  await transactionDone(tx);
  return chosen;
}

export class Vault {
  readonly #db: IDBDatabase;
  readonly #crypto: Crypto;
  readonly #key: CryptoKey;

  private constructor(db: IDBDatabase, crypto: Crypto, key: CryptoKey) {
    this.#db = db;
    this.#crypto = crypto;
    this.#key = key;
  }

  static async open(env: CryptoEnv): Promise<Vault> {
    const db = await openDb(env.indexedDB);
    try {
      return new Vault(db, env.crypto, await wrappingKey(db, env.crypto));
    } catch (error) {
      db.close();
      throw error;
    }
  }

  /** The database connection, shared with the stores built on the vault. */
  get db(): IDBDatabase {
    return this.#db;
  }

  async seal(purpose: string, plaintext: Uint8Array): Promise<Sealed> {
    const iv = this.#crypto.getRandomValues(new Uint8Array(IV_LEN));
    // WebCrypto takes a view of a plain ArrayBuffer: a copy, overwritten once encrypted.
    const copy = plaintext.slice();
    try {
      const data = await this.#crypto.subtle.encrypt(
        { name: "AES-GCM", iv, additionalData: additionalData(purpose) },
        this.#key,
        copy,
      );
      return { iv, data };
    } finally {
      copy.fill(0);
    }
  }

  async unseal(purpose: string, sealed: Sealed): Promise<Uint8Array<ArrayBuffer>> {
    try {
      const plain = await this.#crypto.subtle.decrypt(
        { name: "AES-GCM", iv: sealed.iv, additionalData: additionalData(purpose) },
        this.#key,
        sealed.data,
      );
      return new Uint8Array(plain);
    } catch {
      // The cause says nothing more useful, and the data is never echoed.
      throw new VaultError("the stored data cannot be decrypted");
    }
  }

  close(): void {
    this.#db.close();
  }
}
