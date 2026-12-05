// SPDX-License-Identifier: Apache-2.0
//
// A check phrase (H2 §5.4, §5.5): its six words, as the app or the hub sends them, each in its own box (the `.phrase`
// list of the web app's /invite page). Text only: the words come from elsewhere.

import type { JSX } from "preact";

export function Phrase({ words, label }: { words: string | null; label: string }): JSX.Element | null {
  if (words === null) return null;
  return (
    <ol class="phrase" aria-label={label}>
      {words.split(" ").map((word, i) => (
        // A phrase may hold a word twice, and its words never move: a word's place is its key.
        <li key={i}>{word}</li>
      ))}
    </ol>
  );
}
