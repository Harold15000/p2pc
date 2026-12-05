// SPDX-License-Identifier: Apache-2.0
//
// The Markdown subset of H2 §9.5, as a tree: paragraphs with line breaks, headings, emphasis, code spans and fenced
// code blocks, lists, thematic breaks, links and images. The tree holds text only: HTML is never read (a tag is text),
// entities are never decoded (`&lt;` stays `&lt;`), and a link or an image is its text and its URL, which the renderer
// shows as text (Markdown.tsx); nothing here decides whether a URL may be opened (links.ts does).
//
// Model answers are untrusted and may be built to hurt, so the parser's cost is bounded whatever the text: the inline
// scanner looks every delimiter up in tables made in one pass, remembers which delimiters have no closer, and never
// uses a regular expression that can backtrack; lists and emphasis nest at most MAX_LIST_DEPTH and MAX_EMPHASIS_DEPTH
// deep, so nothing recurses deeper than that; and only the first MAX_MARKDOWN_CHARS are read as Markdown, the rest is
// shown as text.

export type Inline =
  | { kind: "text"; text: string }
  | { kind: "break" }
  | { kind: "em"; children: Inline[] }
  | { kind: "strong"; children: Inline[] }
  | { kind: "code"; text: string }
  /** `[text](url)`, `<url>` or a bare `http(s)://` URL. */
  | { kind: "link"; text: string; url: string }
  /** `![text](url)`: never loaded, shown as a link. */
  | { kind: "image"; text: string; url: string };

export type Block =
  | { kind: "paragraph"; inlines: Inline[] }
  | { kind: "heading"; inlines: Inline[] }
  | { kind: "code"; lang: string; text: string }
  /** `start` is the first item's number; 1 for a bullet list. */
  | { kind: "list"; ordered: boolean; start: number; items: Block[][] }
  | { kind: "rule" };

/** Only this much of a text is read as Markdown; the rest is shown as plain text. */
export const MAX_MARKDOWN_CHARS = 100_000;
/** Lists nest at most this deep; a deeper list marker is text. */
export const MAX_LIST_DEPTH = 8;
/** Emphasis nests at most this deep; deeper delimiters are text. */
export const MAX_EMPHASIS_DEPTH = 4;
/** Longest link text and URL read as a link. */
const MAX_LINK_TEXT = 1_000;
const MAX_URL = 2_048;

const BACKSLASH = 0x5c;
const BACKTICK = 0x60;
const STAR = 0x2a;
const UNDERSCORE = 0x5f;
const OPEN_BRACKET = 0x5b;
const CLOSE_BRACKET = 0x5d;
const OPEN_PAREN = 0x28;
const CLOSE_PAREN = 0x29;
const BANG = 0x21;
const LESS = 0x3c;
const GREATER = 0x3e;
const LOWER_H = 0x68;
const NEWLINE = 0x0a;

/** Nothing, or a link title: `"…"`, `'…'` or `(…)` with no other quote of its kind inside. */
function isTitle(rest: string): boolean {
  if (rest === "") return true;
  if (rest.length < 2) return false;
  const first = rest[0];
  const last = rest[rest.length - 1];
  const inner = rest.slice(1, -1);
  if (first === '"' || first === "'") return last === first && !inner.includes(first);
  return first === "(" && last === ")" && !inner.includes("(") && !inner.includes(")");
}

function isSpace(code: number): boolean {
  return code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0b || code === 0x0c || code === 0x0d || code === 0xa0;
}

/** A letter or digit: ASCII ones, and every non-ASCII character, so that no word of any script splits at `_`. */
function isWordChar(code: number): boolean {
  return (
    (code >= 0x30 && code <= 0x39) || (code >= 0x41 && code <= 0x5a) || (code >= 0x61 && code <= 0x7a) || code > 0x7f
  );
}

/** ASCII punctuation: what a backslash escapes. */
function isPunct(code: number): boolean {
  return (
    (code >= 0x21 && code <= 0x2f) ||
    (code >= 0x3a && code <= 0x40) ||
    (code >= 0x5b && code <= 0x60) ||
    (code >= 0x7b && code <= 0x7e)
  );
}

function runLength(s: string, at: number, code: number): number {
  let end = at;
  while (end < s.length && s.charCodeAt(end) === code) end++;
  return end - at;
}

/** The text of a code span: line ends become spaces, and one space is taken off each side when both have one. */
function codeSpanText(raw: string): string {
  const flat = raw.replaceAll("\n", " ");
  if (flat.length >= 2 && flat.startsWith(" ") && flat.endsWith(" ") && flat.trim() !== "") return flat.slice(1, -1);
  return flat;
}

/** Collects inline nodes, merging adjacent text. */
class InlineOut {
  readonly nodes: Inline[] = [];
  #pending = "";

  text(value: string): void {
    this.#pending += value;
  }

  node(node: Inline): void {
    this.#flush();
    this.nodes.push(node);
  }

  done(): Inline[] {
    this.#flush();
    return this.nodes;
  }

  #flush(): void {
    if (this.#pending !== "") {
      this.nodes.push({ kind: "text", text: this.#pending });
      this.#pending = "";
    }
  }
}

/** Reads the inlines of one string. Every lookup table is made at most once, in one pass. */
class InlineScanner {
  readonly #s: string;
  readonly #depth: number;
  /** Positions of the backtick runs of each length, in order. */
  #runs: Map<number, number[]> | null = null;
  /** For each position, the next `]` at or after it (-1: none). */
  #nextBracket: Int32Array | null = null;
  /** For each `(`, its matching `)` (-1: none). */
  #matchParen: Int32Array | null = null;
  /** The emphasis delimiters (`*1`, `__`…) known to have no closer from some position on. */
  readonly #noCloser = new Map<string, number>();

  constructor(s: string, depth: number) {
    this.#s = s;
    this.#depth = depth;
  }

  /** Where the code span opened by the `length` backticks at `at` closes, or -1. */
  #spanClose(at: number, length: number): number {
    if (this.#runs === null) {
      const runs = new Map<number, number[]>();
      const s = this.#s;
      let i = 0;
      while (i < s.length) {
        if (s.charCodeAt(i) !== BACKTICK) {
          i++;
          continue;
        }
        const n = runLength(s, i, BACKTICK);
        let list = runs.get(n);
        if (list === undefined) runs.set(n, (list = []));
        list.push(i);
        i += n;
      }
      this.#runs = runs;
    }
    const list = this.#runs.get(length);
    if (list === undefined) return -1;
    // The first run of this length that starts after the opener.
    let lo = 0;
    let hi = list.length;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if ((list[mid] ?? 0) < at + length) lo = mid + 1;
      else hi = mid;
    }
    return list[lo] ?? -1;
  }

  #bracketAfter(at: number): number {
    if (this.#nextBracket === null) {
      const s = this.#s;
      const next = new Int32Array(s.length + 1).fill(-1);
      for (let i = s.length - 1; i >= 0; i--) next[i] = s.charCodeAt(i) === CLOSE_BRACKET ? i : (next[i + 1] ?? -1);
      this.#nextBracket = next;
    }
    return this.#nextBracket[at] ?? -1;
  }

  #parenMatch(at: number): number {
    if (this.#matchParen === null) {
      const s = this.#s;
      const match = new Int32Array(s.length).fill(-1);
      const open: number[] = [];
      for (let i = 0; i < s.length; i++) {
        const code = s.charCodeAt(i);
        if (code === OPEN_PAREN) open.push(i);
        else if (code === CLOSE_PAREN) {
          const from = open.pop();
          if (from !== undefined) match[from] = i;
        }
      }
      this.#matchParen = match;
    }
    return this.#matchParen[at] ?? -1;
  }

  /** `[text](url)` with its `[` at `at`: the link and where it ends, or null. */
  #link(at: number): { text: string; url: string; end: number } | null {
    const s = this.#s;
    const close = this.#bracketAfter(at + 1);
    if (close < 0 || close - at - 1 > MAX_LINK_TEXT || s.charCodeAt(close + 1) !== OPEN_PAREN) return null;
    const end = this.#parenMatch(close + 1);
    if (end < 0 || end - close > MAX_URL + MAX_LINK_TEXT) return null;
    const inside = s.slice(close + 2, end).trim();
    let cut = 0;
    while (cut < inside.length && !isSpace(inside.charCodeAt(cut))) cut++;
    let url = inside.slice(0, cut);
    if (url.startsWith("<") && url.endsWith(">")) url = url.slice(1, -1);
    if (url === "" || url.length > MAX_URL) return null;
    // After the URL only a title may come (it is not shown); anything else means this is no link, and stays text.
    if (!isTitle(inside.slice(cut).trim())) return null;
    return { text: s.slice(at + 1, close), url, end: end + 1 };
  }

  /** `<http(s)://…>` with its `<` at `at`, or null. */
  #autolink(at: number): { url: string; end: number } | null {
    const s = this.#s;
    if (!s.startsWith("https://", at + 1) && !s.startsWith("http://", at + 1)) return null;
    const limit = Math.min(s.length, at + 1 + MAX_URL);
    for (let i = at + 1; i < limit; i++) {
      const code = s.charCodeAt(i);
      if (code === GREATER) return { url: s.slice(at + 1, i), end: i + 1 };
      if (code === LESS || isSpace(code)) return null;
    }
    return null;
  }

  /** A bare URL at `at`: its end, or how far the text that cannot be one runs (`url` null). */
  #bareUrl(at: number): { url: string | null; end: number } | null {
    const s = this.#s;
    const scheme = s.startsWith("https://", at) ? 8 : s.startsWith("http://", at) ? 7 : 0;
    if (scheme === 0 || (at > 0 && isWordChar(s.charCodeAt(at - 1)))) return null;
    let run = at;
    while (run < s.length) {
      const code = s.charCodeAt(run);
      if (isSpace(code) || code === LESS || code === GREATER) break;
      run++;
    }
    // Too long to be a URL: all of it is text, and none of it is looked at again.
    if (run - at > MAX_URL) return { url: null, end: run };
    let opens = 0;
    let closes = 0;
    for (let i = at; i < run; i++) {
      const code = s.charCodeAt(i);
      if (code === OPEN_PAREN) opens++;
      else if (code === CLOSE_PAREN) closes++;
    }
    let end = run;
    while (end > at) {
      const last = s[end - 1] ?? "";
      if (".,:;!?'\"*_~".includes(last)) {
        end--;
      } else if (last === ")" && closes > opens) {
        end--;
        closes--;
      } else {
        break;
      }
    }
    if (end - at <= scheme) return null;
    return { url: s.slice(at, end), end };
  }

  /** The closer of the `length` delimiters `code` opened at `at`, or -1. */
  #closer(at: number, code: number, length: number): number {
    const key = `${code}:${length}`;
    const none = this.#noCloser.get(key);
    // A search from an earlier opener found no closer: none after this one either.
    if (none !== undefined && none <= at) return -1;
    const s = this.#s;
    let i = at + length;
    while (i < s.length) {
      const c = s.charCodeAt(i);
      if (c === BACKSLASH && i + 1 < s.length && isPunct(s.charCodeAt(i + 1))) {
        i += 2;
      } else if (c === BACKTICK) {
        const n = runLength(s, i, BACKTICK);
        const close = this.#spanClose(i, n);
        i = close >= 0 ? close + n : i + n;
      } else if (c === code) {
        const n = runLength(s, i, code);
        const before = s.charCodeAt(i - 1);
        const after = s.charCodeAt(i + n);
        const closes = !isSpace(before) && (code !== UNDERSCORE || !isWordChar(after));
        if (n === length && closes && i > at + length) return i;
        i += n;
      } else {
        i++;
      }
    }
    this.#noCloser.set(key, at);
    return -1;
  }

  /** Emphasis opened by the run at `at`: the node and where it ends, or null. */
  #emphasis(at: number, code: number): { node: Inline; end: number } | null {
    const s = this.#s;
    const length = runLength(s, at, code);
    const levels = length === 3 ? 2 : 1;
    if (length > 3 || this.#depth + levels > MAX_EMPHASIS_DEPTH) return null;
    const after = s.charCodeAt(at + length);
    if (Number.isNaN(after) || isSpace(after)) return null;
    if (code === UNDERSCORE && at > 0 && isWordChar(s.charCodeAt(at - 1))) return null;
    const close = this.#closer(at, code, length);
    if (close < 0) return null;
    const children = new InlineScanner(s.slice(at + length, close), this.#depth + levels).run();
    const node: Inline =
      length === 1
        ? { kind: "em", children }
        : length === 2
          ? { kind: "strong", children }
          : { kind: "strong", children: [{ kind: "em", children }] };
    return { node, end: close + length };
  }

  run(): Inline[] {
    const s = this.#s;
    const out = new InlineOut();
    // The text since the last node or escape, sliced out when something else comes.
    let plain = 0;
    let i = 0;
    const emit = (node: Inline, end: number): void => {
      out.text(s.slice(plain, i));
      out.node(node);
      i = end;
      plain = end;
    };
    while (i < s.length) {
      const c = s.charCodeAt(i);
      if (c === BACKSLASH && i + 1 < s.length && isPunct(s.charCodeAt(i + 1))) {
        out.text(s.slice(plain, i));
        out.text(s[i + 1] ?? "");
        i += 2;
        plain = i;
      } else if (c === NEWLINE) {
        emit({ kind: "break" }, i + 1);
      } else if (c === BACKTICK) {
        const n = runLength(s, i, BACKTICK);
        const close = this.#spanClose(i, n);
        if (close >= 0) emit({ kind: "code", text: codeSpanText(s.slice(i + n, close)) }, close + n);
        else i += n;
      } else if (c === STAR || c === UNDERSCORE) {
        const found = this.#emphasis(i, c);
        if (found !== null) emit(found.node, found.end);
        else i += runLength(s, i, c);
      } else if (c === OPEN_BRACKET || (c === BANG && s.charCodeAt(i + 1) === OPEN_BRACKET)) {
        const image = c === BANG;
        const link = this.#link(image ? i + 1 : i);
        if (link !== null) emit({ kind: image ? "image" : "link", text: link.text, url: link.url }, link.end);
        else i += image ? 2 : 1;
      } else if (c === LESS) {
        const link = this.#autolink(i);
        if (link !== null) emit({ kind: "link", text: link.url, url: link.url }, link.end);
        else i++;
      } else if (c === LOWER_H) {
        const bare = this.#bareUrl(i);
        if (bare === null) i++;
        else if (bare.url === null) i = bare.end;
        else emit({ kind: "link", text: bare.url, url: bare.url }, bare.end);
      } else {
        i++;
      }
    }
    out.text(s.slice(plain));
    return out.done();
  }
}

function parseInlines(text: string): Inline[] {
  return new InlineScanner(text, 0).run();
}

/** Text with its line ends as breaks, and nothing else read. */
function plainInlines(text: string): Inline[] {
  const out = new InlineOut();
  text.split(/\r\n|\r|\n/).forEach((line, index) => {
    if (index > 0) out.node({ kind: "break" });
    out.text(line);
  });
  return out.done();
}

// Blocks: the text is read line by line; a list item's lines are read again as blocks of their own, one level deeper.

function isBlank(line: string): boolean {
  for (let i = 0; i < line.length; i++) {
    const code = line.charCodeAt(i);
    if (code !== 0x20 && code !== 0x09) return false;
  }
  return true;
}

function indentOf(line: string): number {
  let i = 0;
  while (i < line.length && line.charCodeAt(i) === 0x20) i++;
  return i;
}

/** The line with its leading tabs as spaces, to the next multiple of 4. */
function expandTabs(line: string): string {
  let i = 0;
  while (i < line.length && (line[i] === " " || line[i] === "\t")) i++;
  const lead = line.slice(0, i);
  if (!lead.includes("\t")) return line;
  let column = 0;
  let spaces = "";
  for (const ch of lead) {
    const width = ch === "\t" ? 4 - (column % 4) : 1;
    spaces += " ".repeat(width);
    column += width;
  }
  return spaces + line.slice(i);
}

interface Fence {
  indent: number;
  char: string;
  length: number;
  lang: string;
}

function fenceOpen(line: string): Fence | null {
  const indent = indentOf(line);
  if (indent > 3) return null;
  const char = line[indent];
  if (char !== "`" && char !== "~") return null;
  const length = runLength(line, indent, char.charCodeAt(0));
  if (length < 3) return null;
  const info = line.slice(indent + length);
  if (char === "`" && info.includes("`")) return null;
  const trimmed = info.trim();
  let cut = 0;
  while (cut < trimmed.length && !isSpace(trimmed.charCodeAt(cut))) cut++;
  return { indent, char, length, lang: trimmed.slice(0, cut) };
}

function fenceCloses(line: string, fence: Fence): boolean {
  const indent = indentOf(line);
  if (indent > 3 || line[indent] !== fence.char) return false;
  const length = runLength(line, indent, fence.char.charCodeAt(0));
  return length >= fence.length && isBlank(line.slice(indent + length));
}

/** A fenced code block from its opening line at `start`, verbatim, to its closing line or the end. */
function readFence(lines: readonly string[], start: number, fence: Fence): { block: Block; next: number } {
  const body: string[] = [];
  let i = start + 1;
  while (i < lines.length && !fenceCloses(lines[i] ?? "", fence)) {
    const line = lines[i] ?? "";
    body.push(line.slice(Math.min(fence.indent, indentOf(line))));
    i++;
  }
  return { block: { kind: "code", lang: fence.lang, text: body.join("\n") }, next: Math.min(i + 1, lines.length) };
}

/** The text of an ATX heading line, or null. */
function headingOf(line: string): string | null {
  const indent = indentOf(line);
  if (indent > 3) return null;
  const level = runLength(line, indent, 0x23);
  if (level < 1 || level > 6) return null;
  const after = line.charCodeAt(indent + level);
  if (!Number.isNaN(after) && after !== 0x20 && after !== 0x09) return null;
  let content = line.slice(indent + level).trim();
  // An optional closing run of `#`, after a space.
  let end = content.length;
  while (end > 0 && content[end - 1] === "#") end--;
  if (end < content.length && (end === 0 || content[end - 1] === " " || content[end - 1] === "\t")) {
    content = content.slice(0, end).trimEnd();
  }
  return content;
}

function isRule(line: string): boolean {
  const indent = indentOf(line);
  if (indent > 3) return false;
  const char = line[indent];
  if (char !== "*" && char !== "-" && char !== "_") return false;
  let count = 0;
  for (let i = indent; i < line.length; i++) {
    const ch = line[i];
    if (ch === char) count++;
    else if (ch !== " " && ch !== "\t") return false;
  }
  return count >= 3;
}

interface ListItem {
  ordered: boolean;
  /** The bullet (`-`, `*`, `+`) or the number's delimiter (`.`, `)`): a different one starts another list. */
  marker: string;
  start: number;
  /** Where the item's content starts: its continuation lines are indented at least this much. */
  offset: number;
  content: string;
}

function listItemOf(line: string): ListItem | null {
  const indent = indentOf(line);
  if (indent > 3) return null;
  let i = indent;
  let ordered = false;
  let marker = line[i] ?? "";
  let start = 1;
  if (marker === "-" || marker === "*" || marker === "+") {
    i++;
  } else {
    let digits = i;
    while (digits < line.length && digits - i < 9 && line.charCodeAt(digits) >= 0x30 && line.charCodeAt(digits) <= 0x39) {
      digits++;
    }
    marker = line[digits] ?? "";
    if (digits === i || (marker !== "." && marker !== ")")) return null;
    ordered = true;
    start = Number(line.slice(i, digits));
    i = digits + 1;
  }
  if (i < line.length && line[i] !== " " && line[i] !== "\t") return null;
  let spaces = 0;
  while (i + spaces < line.length && line[i + spaces] === " ") spaces++;
  const empty = i + spaces >= line.length;
  const offset = empty || spaces > 4 ? i + 1 : i + spaces;
  return { ordered, marker, start, offset, content: line.slice(Math.min(offset, line.length)) };
}

function sameList(a: ListItem, b: ListItem): boolean {
  return a.ordered === b.ordered && a.marker === b.marker;
}

/** Whether `line` ends a paragraph: it starts another block. */
function startsBlock(line: string, depth: number): boolean {
  return (
    fenceOpen(line) !== null ||
    headingOf(line) !== null ||
    isRule(line) ||
    (depth < MAX_LIST_DEPTH && listItemOf(line) !== null)
  );
}

/** A list from its first item at `start`: the items, each read as blocks one level deeper. */
function readList(lines: readonly string[], start: number, first: ListItem, depth: number): { block: Block; next: number } {
  const items: Block[][] = [];
  let i = start;
  while (i < lines.length) {
    let item = first;
    if (i > start) {
      // Blank lines may part two items of one list.
      let next = i;
      while (next < lines.length && isBlank(lines[next] ?? "")) next++;
      const sibling = next < lines.length ? listItemOf(lines[next] ?? "") : null;
      if (sibling === null || !sameList(sibling, first)) break;
      item = sibling;
      i = next;
    }
    const content = [item.content];
    let fence: Fence | null = fenceOpen(item.content);
    i++;
    while (i < lines.length) {
      const line = lines[i] ?? "";
      if (isBlank(line)) {
        let next = i + 1;
        while (next < lines.length && isBlank(lines[next] ?? "")) next++;
        if (next < lines.length && indentOf(lines[next] ?? "") >= item.offset) {
          for (; i < next; i++) content.push("");
          continue;
        }
        break;
      }
      let own: string;
      if (indentOf(line) >= item.offset) {
        own = line.slice(item.offset);
      } else if (fence === null && content.at(-1) !== "" && !startsBlock(line, depth)) {
        // A lazy continuation line of the item's paragraph.
        own = line.trim();
      } else {
        break;
      }
      if (fence === null) fence = fenceOpen(own);
      else if (fenceCloses(own, fence)) fence = null;
      content.push(own);
      i++;
    }
    items.push(parseBlocks(content, depth + 1));
  }
  return { block: { kind: "list", ordered: first.ordered, start: first.start, items }, next: i };
}

function parseBlocks(lines: readonly string[], depth: number): Block[] {
  const blocks: Block[] = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i] ?? "";
    if (isBlank(line)) {
      i++;
      continue;
    }
    const fence = fenceOpen(line);
    if (fence !== null) {
      const read = readFence(lines, i, fence);
      blocks.push(read.block);
      i = read.next;
      continue;
    }
    const heading = headingOf(line);
    if (heading !== null) {
      blocks.push({ kind: "heading", inlines: parseInlines(heading) });
      i++;
      continue;
    }
    if (isRule(line)) {
      blocks.push({ kind: "rule" });
      i++;
      continue;
    }
    const item = depth < MAX_LIST_DEPTH ? listItemOf(line) : null;
    if (item !== null) {
      const read = readList(lines, i, item, depth);
      blocks.push(read.block);
      i = read.next;
      continue;
    }
    const start = i;
    i++;
    while (i < lines.length && !isBlank(lines[i] ?? "") && !startsBlock(lines[i] ?? "", depth)) i++;
    const text = lines
      .slice(start, i)
      .map((l) => l.trim())
      .join("\n");
    blocks.push({ kind: "paragraph", inlines: parseInlines(text) });
  }
  return blocks;
}

/** The blocks of `source`. Text beyond MAX_MARKDOWN_CHARS is one last paragraph of plain text. */
export function parseMarkdown(source: string): Block[] {
  let cut = Math.min(source.length, MAX_MARKDOWN_CHARS);
  // Not between the two halves of a surrogate pair.
  const last = source.charCodeAt(cut - 1);
  if (cut < source.length && last >= 0xd800 && last <= 0xdbff) cut--;
  const blocks = parseBlocks(source.slice(0, cut).split(/\r\n|\r|\n/).map(expandTabs), 0);
  if (cut < source.length) blocks.push({ kind: "paragraph", inlines: plainInlines(source.slice(cut)) });
  return blocks;
}
