// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";

import {
  type Block,
  type Inline,
  MAX_EMPHASIS_DEPTH,
  MAX_LIST_DEPTH,
  MAX_MARKDOWN_CHARS,
  parseMarkdown,
} from "./parse";

function text(value: string): Inline {
  return { kind: "text", text: value };
}

function paragraph(...inlines: Inline[]): Block {
  return { kind: "paragraph", inlines };
}

/** Every text an inline tree holds, in order: what a reader would see. */
function plain(inlines: readonly Inline[]): string {
  return inlines
    .map((inline) => {
      switch (inline.kind) {
        case "text":
        case "code":
          return inline.text;
        case "break":
          return "\n";
        case "em":
        case "strong":
          return plain(inline.children);
        case "link":
        case "image":
          return inline.text;
      }
    })
    .join("");
}

/** The deepest nesting of lists in `blocks`. */
function listDepth(blocks: readonly Block[]): number {
  let deepest = 0;
  for (const block of blocks) {
    if (block.kind === "list") {
      for (const item of block.items) deepest = Math.max(deepest, 1 + listDepth(item));
    }
  }
  return deepest;
}

/** The deepest nesting of emphasis in `inlines`. */
function emphasisDepth(inlines: readonly Inline[]): number {
  let deepest = 0;
  for (const inline of inlines) {
    if (inline.kind === "em" || inline.kind === "strong") {
      deepest = Math.max(deepest, 1 + emphasisDepth(inline.children));
    }
  }
  return deepest;
}

describe("blocks", () => {
  it("splits paragraphs at blank lines and keeps single newlines as line breaks", () => {
    expect(parseMarkdown("one\ntwo\n\nthree")).toEqual([
      paragraph(text("one"), { kind: "break" }, text("two")),
      paragraph(text("three")),
    ]);
  });

  it("reads CRLF and CR line ends like LF", () => {
    expect(parseMarkdown("one\r\ntwo\r\rthree")).toEqual(parseMarkdown("one\ntwo\n\nthree"));
  });

  it("reads a fenced code block verbatim, with its language", () => {
    const source = "```js\nconst a = `*not emphasis*`;\n\n<b>x</b>\n```\nafter";
    expect(parseMarkdown(source)).toEqual([
      { kind: "code", lang: "js", text: "const a = `*not emphasis*`;\n\n<b>x</b>" },
      paragraph(text("after")),
    ]);
  });

  it("runs an unclosed fence to the end of the text", () => {
    expect(parseMarkdown("~~~\nline 1\nline 2")).toEqual([{ kind: "code", lang: "", text: "line 1\nline 2" }]);
  });

  it("closes a fence only with the same character, at least as many times", () => {
    expect(parseMarkdown("````\n```\n~~~~\n````")).toEqual([{ kind: "code", lang: "", text: "```\n~~~~" }]);
  });

  it("reads headings as headings, with their inline text", () => {
    expect(parseMarkdown("## Steps *now* ##\nbody")).toEqual([
      { kind: "heading", inlines: [text("Steps "), { kind: "em", children: [text("now")] }] },
      paragraph(text("body")),
    ]);
  });

  it("reads a thematic break", () => {
    expect(parseMarkdown("a\n\n---\n\nb")).toEqual([paragraph(text("a")), { kind: "rule" }, paragraph(text("b"))]);
  });

  it("reads bullet and numbered lists, with the first number", () => {
    expect(parseMarkdown("- one\n- two\n\n3. three\n4. four")).toEqual([
      { kind: "list", ordered: false, start: 1, items: [[paragraph(text("one"))], [paragraph(text("two"))]] },
      { kind: "list", ordered: true, start: 3, items: [[paragraph(text("three"))], [paragraph(text("four"))]] },
    ]);
  });

  it("nests a list by indentation, and keeps an item's continuation lines", () => {
    expect(parseMarkdown("1. first\n   more of it\n   - inner\n2. second")).toEqual([
      {
        kind: "list",
        ordered: true,
        start: 1,
        items: [
          [
            paragraph(text("first"), { kind: "break" }, text("more of it")),
            { kind: "list", ordered: false, start: 1, items: [[paragraph(text("inner"))]] },
          ],
          [paragraph(text("second"))],
        ],
      },
    ]);
  });

  it("keeps a code block inside a list item", () => {
    expect(parseMarkdown("- run:\n\n  ```sh\n  ls\n  ```\n- done")).toEqual([
      {
        kind: "list",
        ordered: false,
        start: 1,
        items: [[paragraph(text("run:")), { kind: "code", lang: "sh", text: "ls" }], [paragraph(text("done"))]],
      },
    ]);
  });

  it("returns nothing for empty or blank text", () => {
    expect(parseMarkdown("")).toEqual([]);
    expect(parseMarkdown(" \n\n\t\n")).toEqual([]);
  });
});

describe("inlines", () => {
  it("reads emphasis, strong emphasis and both", () => {
    expect(parseMarkdown("*a* _b_ **c** __d__ ***e***")).toEqual([
      paragraph(
        { kind: "em", children: [text("a")] },
        text(" "),
        { kind: "em", children: [text("b")] },
        text(" "),
        { kind: "strong", children: [text("c")] },
        text(" "),
        { kind: "strong", children: [text("d")] },
        text(" "),
        { kind: "strong", children: [{ kind: "em", children: [text("e")] }] },
      ),
    ]);
  });

  it("nests emphasis inside strong emphasis", () => {
    expect(parseMarkdown("**bold *and* more**")).toEqual([
      paragraph({
        kind: "strong",
        children: [text("bold "), { kind: "em", children: [text("and")] }, text(" more")],
      }),
    ]);
  });

  it("leaves unmatched and spaced-out delimiters as text", () => {
    expect(parseMarkdown("2 * 3 * 4 and *open")).toEqual([paragraph(text("2 * 3 * 4 and *open"))]);
  });

  it("does not read underscores inside words as emphasis", () => {
    expect(parseMarkdown("snake_case_name and _real_")).toEqual([
      paragraph(text("snake_case_name and "), { kind: "em", children: [text("real")] }),
    ]);
  });

  it("reads code spans verbatim, delimiters inside them included", () => {
    expect(parseMarkdown("use `a *b* [c](d)` or ``x ` y``")).toEqual([
      paragraph(text("use "), { kind: "code", text: "a *b* [c](d)" }, text(" or "), { kind: "code", text: "x ` y" }),
    ]);
  });

  it("does not end emphasis inside a code span", () => {
    expect(parseMarkdown("*a `*` b*")).toEqual([
      paragraph({ kind: "em", children: [text("a "), { kind: "code", text: "*" }, text(" b")] }),
    ]);
  });

  it("reads links, bare URLs and autolinks as links with their text and URL", () => {
    expect(parseMarkdown("[docs](https://example.invalid/a) and https://example.invalid/b. <https://example.invalid/c>")).toEqual([
      paragraph(
        { kind: "link", text: "docs", url: "https://example.invalid/a" },
        text(" and "),
        { kind: "link", text: "https://example.invalid/b", url: "https://example.invalid/b" },
        text(". "),
        { kind: "link", text: "https://example.invalid/c", url: "https://example.invalid/c" },
      ),
    ]);
  });

  it("reads an image as an image link, never as something to load", () => {
    expect(parseMarkdown("![a cat](https://example.invalid/cat.png)")).toEqual([
      paragraph({ kind: "image", text: "a cat", url: "https://example.invalid/cat.png" }),
    ]);
  });

  it("ignores a link title", () => {
    expect(parseMarkdown('[t](https://example.invalid "Title")')).toEqual([
      paragraph({ kind: "link", text: "t", url: "https://example.invalid" }),
    ]);
  });

  it("reads a link only when what follows its URL is a title, and otherwise loses no text", () => {
    for (const source of ["[x](java\tscript:alert(1))", "[x](a b)", "[x](a 'b' c)", '[x](a "b)']) {
      expect(parseMarkdown(source), source).toEqual([paragraph(text(source))]);
    }
    for (const title of ['"b"', "'b'", "(b)", '"b c"']) {
      expect(parseMarkdown(`[x](a ${title})`), title).toEqual([paragraph({ kind: "link", text: "x", url: "a" })]);
    }
  });

  it("keeps balanced parentheses in a link's URL", () => {
    expect(parseMarkdown("[w](https://example.invalid/a_(b)) end")).toEqual([
      paragraph({ kind: "link", text: "w", url: "https://example.invalid/a_(b)" }, text(" end")),
    ]);
  });

  it("ends a bare URL before trailing punctuation", () => {
    expect(parseMarkdown("see https://example.invalid/x, then (https://example.invalid/y).")).toEqual([
      paragraph(
        text("see "),
        { kind: "link", text: "https://example.invalid/x", url: "https://example.invalid/x" },
        text(", then ("),
        { kind: "link", text: "https://example.invalid/y", url: "https://example.invalid/y" },
        text(")."),
      ),
    ]);
  });

  it("takes a backslash-escaped character as itself", () => {
    expect(parseMarkdown("\\*not em\\* and \\[x](y)")).toEqual([paragraph(text("*not em* and [x](y)"))]);
  });
});

describe("hostile text (SI-H2-12)", () => {
  it("keeps HTML as text: no tag is read", () => {
    const source = '<script>alert(1)</script><img src=x onerror="alert(1)"><b>bold</b>';
    expect(parseMarkdown(source)).toEqual([paragraph(text(source))]);
  });

  it("does not decode HTML entities", () => {
    const source = "&lt;script&gt;alert(1)&lt;/script&gt; &#60;b&#62; &#x3C;i&#x3E; &amp;";
    expect(parseMarkdown(source)).toEqual([paragraph(text(source))]);
  });

  it("keeps a javascript: link as a link: whether it may be opened is the renderer's decision", () => {
    expect(parseMarkdown("[click](javascript:alert(1))")).toEqual([
      paragraph({ kind: "link", text: "click", url: "javascript:alert(1)" }),
    ]);
  });

  it("reads very long text in bounded time, and keeps all of it", () => {
    const line = "word *em* **strong** `code` [l](https://example.invalid) _u_ ";
    const source = line.repeat(Math.ceil(MAX_MARKDOWN_CHARS / line.length) * 3);
    const started = performance.now();
    const blocks = parseMarkdown(source);
    expect(performance.now() - started).toBeLessThan(5_000);
    const seen = blocks.map((block) => (block.kind === "paragraph" ? plain(block.inlines) : "")).join("");
    expect(seen.length).toBeGreaterThan(source.length / 2);
    // What is beyond the limit is shown as it is, as text.
    expect(blocks.at(-1)).toEqual(paragraph(text(source.slice(MAX_MARKDOWN_CHARS))));
  });

  it("reads many unclosed delimiters in bounded time", () => {
    for (const unit of ["*a ", "_a ", "`a ", "[a ", "![a ", "**a ", "``a ", "<https://a ", "https://"]) {
      const source = unit.repeat(Math.floor(MAX_MARKDOWN_CHARS / unit.length));
      const started = performance.now();
      const blocks = parseMarkdown(source);
      expect(performance.now() - started, unit).toBeLessThan(5_000);
      expect(blocks.length, unit).toBeGreaterThan(0);
    }
  });

  it("reads many link openers before one long parenthesis in bounded time", () => {
    for (const inside of ["a ".repeat(1_400), "a".repeat(2_900), `a ${"'b".repeat(1_400)}`]) {
      const unit = `${"[".repeat(1_000)}](${inside})`;
      const source = unit.repeat(Math.floor(MAX_MARKDOWN_CHARS / unit.length));
      const started = performance.now();
      const blocks = parseMarkdown(source);
      expect(performance.now() - started).toBeLessThan(5_000);
      expect(plain((blocks[0]?.kind === "paragraph" && blocks[0].inlines) || [])).toBe(source);
    }
  });

  it("caps the nesting of lists, and keeps the deeper lines as text", () => {
    const levels = 200;
    const source = Array.from({ length: levels }, (_, depth) => `${"  ".repeat(depth)}- level ${depth}`).join("\n");
    expect(source.length).toBeLessThan(MAX_MARKDOWN_CHARS);
    const blocks = parseMarkdown(source);
    expect(listDepth(blocks)).toBe(MAX_LIST_DEPTH);
    expect(JSON.stringify(blocks)).toContain(`level ${levels - 1}`);
  });

  it("caps the nesting of emphasis, and keeps the text inside", () => {
    // Six kinds of delimiter, each inside the last: eight levels without the cap.
    const source = "*a **b _c __d ***e ___f x f___ e*** d__ c_ b** a*";
    const first = parseMarkdown(source)[0];
    expect(first?.kind).toBe("paragraph");
    if (first?.kind !== "paragraph") return;
    expect(emphasisDepth(first.inlines)).toBe(MAX_EMPHASIS_DEPTH);
    expect(plain(first.inlines)).toContain("x");
  });

  it("reads thousands of nested-looking delimiters without running out of stack", () => {
    const depth = 10_000;
    for (const source of [`${"*_".repeat(depth)}x${"_*".repeat(depth)}`, `${"[".repeat(depth)}x${"]".repeat(depth)}`]) {
      const blocks = parseMarkdown(source);
      expect(JSON.stringify(blocks)).toContain("x");
    }
  });

  it("reads deep block quotes and many list markers without running out of stack", () => {
    for (const source of [">".repeat(100_000), "- ".repeat(50_000), "1. ".repeat(30_000), "#".repeat(100_000)]) {
      expect(() => parseMarkdown(source)).not.toThrow();
    }
  });
});
