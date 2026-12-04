// SPDX-License-Identifier: Apache-2.0
//
// p2pc-proto's `check_display_text` (crates/p2pc-proto/src/protocol.rs): a name shown to people holds no control,
// invisible or bidirectional character, and fits its byte limit. The hub refuses a `Pair` whose label breaks it.

/** p2pc-proto `MAX_DEVICE_LABEL_LEN` and `MAX_PLATFORM_LEN`, in UTF-8 bytes. */
export const MAX_LABEL_BYTES = 128;
export const MAX_PLATFORM_BYTES = 64;

// Rust's `char::is_control` (Unicode Cc), then p2pc-proto's invisible and bidirectional characters. Code points as
// numbers, so that this file holds none of them.
const FORBIDDEN: ReadonlyArray<readonly [number, number]> = [
  [0x0000, 0x001f],
  [0x007f, 0x009f],
  [0x00ad, 0x00ad],
  [0x061c, 0x061c],
  [0x180e, 0x180e],
  [0x200b, 0x200f],
  [0x2028, 0x202e],
  [0x2060, 0x206f],
  [0xfeff, 0xfeff],
  [0xfff9, 0xfffb],
];

function forbidden(codePoint: number): boolean {
  return FORBIDDEN.some(([low, high]) => codePoint >= low && codePoint <= high);
}

export function displayTextOk(text: string, maxBytes: number): boolean {
  if (new TextEncoder().encode(text).length > maxBytes) return false;
  for (const char of text) {
    if (forbidden(char.codePointAt(0) ?? 0)) return false;
  }
  return true;
}
