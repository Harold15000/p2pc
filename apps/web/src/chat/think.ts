// SPDX-License-Identifier: Apache-2.0
//
// A model may begin its answer with its reasoning in a `<think>…</think>` block. The template's model does not show
// one, but the chat still strips a leading block (templates/private-chat.toml): the page shows what follows it.

const OPEN = "<think>";
const CLOSE = "</think>";

/**
 * What of `raw` to show. While the answer streams (`done` false), a leading block that has not closed yet, or the
 * start of its tag, shows nothing and `thinking`. Once the answer is done, a block that never closed shows as it is.
 */
export function visibleAnswer(raw: string, done: boolean): { text: string; thinking: boolean } {
  const start = raw.trimStart();
  if (start.startsWith(OPEN)) {
    const end = start.indexOf(CLOSE, OPEN.length);
    if (end >= 0) return { text: start.slice(end + CLOSE.length).trimStart(), thinking: false };
    return done ? { text: raw, thinking: false } : { text: "", thinking: true };
  }
  if (!done && start !== "" && OPEN.startsWith(start)) return { text: "", thinking: true };
  return { text: start === "" ? "" : raw, thinking: false };
}
