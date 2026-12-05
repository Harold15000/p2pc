// SPDX-License-Identifier: Apache-2.0
//
// The private chat's history (H2 §9.4): it stays on the device, in IndexedDB, sealed by the vault with the device's
// wrapping key (§9.3) under its own purpose. Nothing of the conversation is stored on the hub. "Forget this cloud"
// deletes the database, and the history with it. Saves run one after another, so the last one wins. What is read back
// is checked field by field; a history that cannot be read (damaged, or sealed for another purpose) starts empty.

import { RECORD_KEY, STORE_CHAT, requestResult, transactionDone } from "../storage/db";
import type { Sealed, Vault } from "../storage/vault";

export const HISTORY_PURPOSE = "chat-history/1";
/** The history keeps the newest messages within these bounds. */
export const MAX_HISTORY_MESSAGES = 400;
export const MAX_HISTORY_CHARS = 2_000_000;

export interface ChatMessage {
  role: "user" | "assistant";
  content: string;
  /** For an answer: the model that wrote it. */
  model?: string;
  /** For an answer: it stopped before its end (§9.4 "interrupted"). */
  interrupted?: boolean;
}

/** The newest messages of `messages` within MAX_HISTORY_MESSAGES and MAX_HISTORY_CHARS. */
export function bounded(messages: readonly ChatMessage[]): ChatMessage[] {
  let first = Math.max(0, messages.length - MAX_HISTORY_MESSAGES);
  let chars = 0;
  for (let i = messages.length - 1; i >= first; i--) {
    chars += messages[i]?.content.length ?? 0;
    if (chars > MAX_HISTORY_CHARS) {
      first = i + 1;
      break;
    }
  }
  return messages.slice(first);
}

function copy(message: ChatMessage): ChatMessage {
  const out: ChatMessage = { role: message.role, content: message.content };
  if (message.model !== undefined) out.model = message.model;
  if (message.interrupted === true) out.interrupted = true;
  return out;
}

function object(value: unknown): Record<string, unknown> | null {
  return typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Record<string, unknown>) : null;
}

/** The messages of a stored history, or `null` when it is not one. */
function readHistory(value: unknown): ChatMessage[] | null {
  const history = object(value);
  if (history === null || history.v !== 1 || !Array.isArray(history.messages)) return null;
  const messages: ChatMessage[] = [];
  for (const item of history.messages) {
    const fields = object(item);
    if (fields === null || (fields.role !== "user" && fields.role !== "assistant")) return null;
    if (typeof fields.content !== "string") return null;
    if (fields.model !== undefined && typeof fields.model !== "string") return null;
    if (fields.interrupted !== undefined && typeof fields.interrupted !== "boolean") return null;
    messages.push(
      copy({
        role: fields.role,
        content: fields.content,
        model: fields.model,
        interrupted: fields.interrupted,
      } as ChatMessage),
    );
  }
  return bounded(messages);
}

export class ChatHistory {
  readonly #vault: Vault;
  /** The saves and clears queued so far. */
  #queue: Promise<void> = Promise.resolve();

  private constructor(vault: Vault) {
    this.#vault = vault;
  }

  /** The history in `vault`'s database; `close` closes the vault. */
  static async open(vault: Vault): Promise<ChatHistory> {
    return new ChatHistory(vault);
  }

  /** The stored conversation: empty when there is none, and `unreadable` when it cannot be read. */
  async load(): Promise<{ messages: ChatMessage[]; unreadable: boolean }> {
    await this.#queue;
    try {
      const store = this.#vault.db.transaction(STORE_CHAT).objectStore(STORE_CHAT);
      const record = await requestResult(store.get(RECORD_KEY));
      if (record === undefined) return { messages: [], unreadable: false };
      const plain = await this.#vault.unseal(HISTORY_PURPOSE, record as Sealed);
      const text = new TextDecoder("utf-8", { fatal: true }).decode(plain);
      plain.fill(0);
      const messages = readHistory(JSON.parse(text));
      return messages === null ? { messages: [], unreadable: true } : { messages, unreadable: false };
    } catch {
      return { messages: [], unreadable: true };
    }
  }

  /** Stores `messages`, the newest within the bounds, after the saves before it. */
  save(messages: readonly ChatMessage[]): Promise<void> {
    // A copy now: the caller goes on changing its conversation.
    const kept = bounded(messages).map(copy);
    return this.#then(async () => {
      const plain = new TextEncoder().encode(JSON.stringify({ v: 1, messages: kept }));
      const sealed = await this.#vault.seal(HISTORY_PURPOSE, plain);
      plain.fill(0);
      const tx = this.#vault.db.transaction(STORE_CHAT, "readwrite");
      tx.objectStore(STORE_CHAT).put(sealed, RECORD_KEY);
      await transactionDone(tx);
    });
  }

  /** "Clear history": deletes the stored conversation. */
  clear(): Promise<void> {
    return this.#then(async () => {
      const tx = this.#vault.db.transaction(STORE_CHAT, "readwrite");
      tx.objectStore(STORE_CHAT).delete(RECORD_KEY);
      await transactionDone(tx);
    });
  }

  /** Finishes the queued saves, then closes the vault. */
  async close(): Promise<void> {
    await this.#queue;
    this.#vault.close();
  }

  #then(step: () => Promise<void>): Promise<void> {
    const run = this.#queue.then(step);
    this.#queue = run.catch(() => {});
    return run;
  }
}
