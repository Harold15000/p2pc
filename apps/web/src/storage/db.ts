// SPDX-License-Identifier: Apache-2.0
//
// The web app's IndexedDB database. One database per origin, so a self-hosted copy has its own (H2 §9.6 item 3).
// A later task that adds a store raises DB_VERSION and adds a step to `upgrade`.

export const DB_NAME = "p2pc";
export const DB_VERSION = 2;
/** The wrapping key (a non-extractable `CryptoKey`), under VAULT_KEY. */
export const STORE_VAULT = "vault";
export const VAULT_KEY = "key";
/** The device: its encrypted key, its hub and what pairing returned, under RECORD_KEY. */
export const STORE_DEVICE = "device";
export const RECORD_KEY = "current";
/** The chat history (§9.4), sealed by the vault, under RECORD_KEY. Since version 2. */
export const STORE_CHAT = "chat";

function upgrade(db: IDBDatabase, oldVersion: number): void {
  if (oldVersion < 1) {
    db.createObjectStore(STORE_VAULT);
    db.createObjectStore(STORE_DEVICE);
  }
  if (oldVersion < 2) db.createObjectStore(STORE_CHAT);
}

export function requestResult<T>(request: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error ?? new Error("IndexedDB request failed"));
  });
}

export function transactionDone(tx: IDBTransaction): Promise<void> {
  return new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error ?? new Error("IndexedDB transaction failed"));
    tx.onabort = () => reject(tx.error ?? new Error("IndexedDB transaction aborted"));
  });
}

export function openDb(idb: IDBFactory): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = idb.open(DB_NAME, DB_VERSION);
    request.onupgradeneeded = (event) => upgrade(request.result, event.oldVersion);
    request.onsuccess = () => {
      const db = request.result;
      // Another tab upgrades or deletes the database ("Forget this cloud"): let it.
      db.onversionchange = () => db.close();
      resolve(db);
    };
    request.onerror = () => reject(request.error ?? new Error("cannot open IndexedDB"));
  });
}

/** Deletes the database. Close this tab's connections first; other tabs close theirs on `versionchange`. */
export function deleteDb(idb: IDBFactory): Promise<void> {
  return new Promise((resolve, reject) => {
    const request = idb.deleteDatabase(DB_NAME);
    request.onsuccess = () => resolve();
    request.onerror = () => reject(request.error ?? new Error("cannot delete IndexedDB"));
  });
}
