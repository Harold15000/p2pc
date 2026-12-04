// SPDX-License-Identifier: Apache-2.0
//
// Which links of a model answer may be opened (H2 §9.5): absolute http and https URLs only. The scheme is the one the
// browser's URL parser reads, not the one the text seems to start with: the parser drops leading control characters and
// spaces and ignores tabs and line ends, so a check of the text's prefix could be passed by `\x01javascript:`.

/** The URL `raw` opens, if it is an absolute http or https URL with a host; otherwise null. */
export function openableUrl(raw: string): URL | null {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return null;
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") return null;
  if (url.hostname === "") return null;
  return url;
}
