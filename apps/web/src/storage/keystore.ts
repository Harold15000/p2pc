// SPDX-License-Identifier: Apache-2.0
//
// The device record (H2 §9.3): the device key (the raw 32-byte iroh secret, which the WASM client needs) sealed by the
// vault, next to the hub's NodeId and relays and, once paired, `device_id`, scopes and the rest of the hub's answer.
// The key is stored **before** the first dial (§5.3 step 1) as a pending record, so a pairing whose answer was lost
// can be retried with the same key (§5.2).

import type { HubAddress } from "../transport/types";
import { RECORD_KEY, STORE_DEVICE, deleteDb, requestResult, transactionDone } from "./db";
import { type CryptoEnv, type Sealed, Vault, VaultError } from "./vault";

const KEY_PURPOSE = "device-key/1";
const DEVICE_KEY_LEN = 32;

/** What `Paired` gave (§5.3 step 3), as stored. */
export interface PairedFields {
  deviceId: string;
  hubName: string;
  accountId: string;
  scopes: string[];
  serverVersion: string;
  apiVersion: number;
}

export interface DeviceRecord {
  /** `pending` from the moment the key is stored until the hub answers `Paired`. */
  state: "pending" | "paired";
  hub: HubAddress;
  label: string;
  platform: string;
  /** Milliseconds since the epoch. */
  createdAt: number;
  paired?: PairedFields & { pairedAt: number };
}

interface StoredRecord extends DeviceRecord {
  v: 1;
  sealedKey: Sealed;
}

export type Loaded =
  | { kind: "none" }
  /** A record this version cannot read: the user pairs again. */
  | { kind: "unreadable" }
  | {
      kind: "device";
      record: DeviceRecord;
      /** The device key. It throws a `VaultError` if it no longer decrypts or is not a key. Overwrite the bytes after use. */
      deviceKey(): Promise<Uint8Array<ArrayBuffer>>;
    };

export interface StoreEnv extends CryptoEnv {
  now(): number;
}

function isStoredRecord(value: unknown): value is StoredRecord {
  const r = value as Partial<StoredRecord> | null;
  return (
    typeof r === "object" &&
    r !== null &&
    r.v === 1 &&
    (r.state === "pending" || r.state === "paired") &&
    typeof r.hub?.nodeId === "string" &&
    Array.isArray(r.hub.relays) &&
    r.hub.relays.every((relay) => typeof relay === "string") &&
    typeof r.label === "string" &&
    typeof r.platform === "string" &&
    r.sealedKey?.iv instanceof Uint8Array &&
    r.sealedKey.data instanceof ArrayBuffer &&
    (r.state === "pending" || typeof r.paired?.deviceId === "string")
  );
}

function publicPart(stored: StoredRecord): DeviceRecord {
  const { v: _v, sealedKey: _sealed, ...record } = stored;
  return record;
}

export class DeviceStore {
  readonly #env: StoreEnv;
  #vault: Vault;

  private constructor(env: StoreEnv, vault: Vault) {
    this.#env = env;
    this.#vault = vault;
  }

  static async open(env: StoreEnv): Promise<DeviceStore> {
    return new DeviceStore(env, await Vault.open(env));
  }

  async #read(): Promise<unknown> {
    const db = this.#vault.db;
    return requestResult(db.transaction(STORE_DEVICE).objectStore(STORE_DEVICE).get(RECORD_KEY));
  }

  async load(): Promise<Loaded> {
    const stored = await this.#read();
    if (stored === undefined) return { kind: "none" };
    if (!isStoredRecord(stored)) return { kind: "unreadable" };
    const vault = this.#vault;
    return {
      kind: "device",
      record: publicPart(stored),
      deviceKey: async () => {
        const key = await vault.unseal(KEY_PURPOSE, stored.sealedKey);
        if (key.length !== DEVICE_KEY_LEN) {
          key.fill(0);
          throw new VaultError("the stored device key has the wrong length");
        }
        return key;
      },
    };
  }

  /** Stores a new device key for `hub`, replacing any record (§5.3 step 1: before dialling). */
  async savePending(deviceKey: Uint8Array, hub: HubAddress, device: { label: string; platform: string }): Promise<void> {
    if (deviceKey.length !== DEVICE_KEY_LEN) throw new Error("a device key is 32 bytes");
    const record: StoredRecord = {
      v: 1,
      state: "pending",
      hub: { nodeId: hub.nodeId, relays: [...hub.relays] },
      label: device.label,
      platform: device.platform,
      createdAt: this.#env.now(),
      sealedKey: await this.#vault.seal(KEY_PURPOSE, deviceKey),
    };
    const tx = this.#vault.db.transaction(STORE_DEVICE, "readwrite");
    tx.objectStore(STORE_DEVICE).put(record, RECORD_KEY);
    await transactionDone(tx);
  }

  /** Changes the stored record in one transaction. */
  async #update(change: (record: StoredRecord) => StoredRecord): Promise<void> {
    const tx = this.#vault.db.transaction(STORE_DEVICE, "readwrite");
    const store = tx.objectStore(STORE_DEVICE);
    const read = store.get(RECORD_KEY);
    let failure: Error | null = null;
    read.onsuccess = () => {
      if (!isStoredRecord(read.result)) {
        failure = new Error("there is no device record to update");
        tx.abort();
        return;
      }
      store.put(change(read.result), RECORD_KEY);
    };
    try {
      await transactionDone(tx);
    } catch (error) {
      throw failure ?? error;
    }
  }

  /** Records the hub's `Paired` answer (§5.3 step 4). */
  async markPaired(fields: PairedFields): Promise<void> {
    const pairedAt = this.#env.now();
    await this.#update((record) => ({
      ...record,
      state: "paired",
      paired: { ...fields, scopes: [...fields.scopes], pairedAt },
    }));
  }

  /** Stores the hub's current relay list (§10.2: refreshed from `GET /v1/server` on every connection). */
  async updateRelays(relays: readonly string[]): Promise<void> {
    await this.#update((record) => ({ ...record, hub: { ...record.hub, relays: [...relays] } }));
  }

  /** Drops the device record (a pending key the hub refused); the wrapping key stays. */
  async deleteRecord(): Promise<void> {
    const tx = this.#vault.db.transaction(STORE_DEVICE, "readwrite");
    tx.objectStore(STORE_DEVICE).delete(RECORD_KEY);
    await transactionDone(tx);
  }

  /** Deletes the whole database, the wrapping key included ("Forget this cloud", §9.2). The store is unusable after. */
  async wipe(): Promise<void> {
    this.#vault.close();
    await deleteDb(this.#env.indexedDB);
  }

  close(): void {
    this.#vault.close();
  }
}
