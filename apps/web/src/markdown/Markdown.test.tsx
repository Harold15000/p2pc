// SPDX-License-Identifier: Apache-2.0
// @vitest-environment happy-dom

import { options, render } from "preact";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { buttonIn, buttonsIn, until } from "../testing/dom-wait";
import { Markdown } from "./Markdown";
import { MAX_LIST_DEPTH, MAX_MARKDOWN_CHARS } from "./parse";

const HOSTILE =
  `<img src=x onerror="globalThis.pwned=1"><script>globalThis.pwned=1</script>` +
  `<a href="javascript:globalThis.pwned=1">x</a><iframe srcdoc="<script>globalThis.pwned=1</script>"></iframe>` +
  `<svg onload="globalThis.pwned=1"></svg><style>*{display:none}</style>`;

let root: HTMLElement;

beforeEach(() => {
  root = document.createElement("div");
  document.body.append(root);
});

afterEach(() => {
  render(null, root);
  root.remove();
  Reflect.deleteProperty(globalThis, "pwned");
});

function show(text: string): void {
  render(<Markdown text={text} />, root);
}

function text(): string {
  return root.textContent ?? "";
}

/** Nothing on the page can run or load anything: no such element, no such attribute, no link but http(s). */
function expectInert(): void {
  const active = "script, img, iframe, object, embed, svg, math, style, link, form, input, video, audio, source, base";
  expect(root.querySelector(active)).toBeNull();
  for (const element of root.querySelectorAll("*")) {
    for (const name of element.getAttributeNames()) {
      // Event handlers, and every src… attribute.
      expect(name.startsWith("on") || name.startsWith("src"), `${element.tagName} ${name}`).toBe(false);
      expect(["style", "action", "formaction", "background", "poster", "data"]).not.toContain(name);
    }
  }
  for (const anchor of root.querySelectorAll("a")) expect(new URL(anchor.href).protocol).toMatch(/^https?:$/);
  expect((globalThis as { pwned?: unknown }).pwned).toBeUndefined();
}

describe("structure", () => {
  it("builds paragraphs, emphasis, code, lists and rules as elements", () => {
    show("Hello *there* **you** `x < y`\n\n- one\n- two\n\n3. three\n\n```\nfn main() {}\n```\n\n---");
    expect(root.querySelector("em")?.textContent).toBe("there");
    expect(root.querySelector("strong")?.textContent).toBe("you");
    expect(root.querySelector("p code")?.textContent).toBe("x < y");
    expect([...root.querySelectorAll("ul > li")].map((li) => li.textContent)).toEqual(["one", "two"]);
    expect(root.querySelector("ol")?.getAttribute("start")).toBe("3");
    expect(root.querySelector("ol > li")?.textContent).toBe("three");
    expect(root.querySelector("pre > code")?.textContent).toBe("fn main() {}");
    expect(root.querySelector("hr")).not.toBeNull();
  });

  it("keeps the line breaks of a paragraph", () => {
    show("one\ntwo");
    expect(root.querySelectorAll("p br")).toHaveLength(1);
  });

  it("shows a heading as a strong line, not as a heading of the page", () => {
    show("## Title\n\nbody");
    expect(root.querySelector("h1, h2, h3, h4, h5, h6")).toBeNull();
    expect(root.querySelector("p strong")?.textContent).toBe("Title");
  });

  it("follows text that grows, as a streamed answer does", () => {
    show("Hel");
    show("Hello *wor");
    expect(root.querySelector("em")).toBeNull();
    show("Hello *world*");
    expect(root.querySelector("em")?.textContent).toBe("world");
  });

  it("renders again only when its text changes", () => {
    // Each element the renderer makes for the text's emphasis.
    let made = 0;
    const previous = options.vnode;
    options.vnode = (vnode) => {
      if (vnode.type === "strong") made++;
      previous?.(vnode);
    };
    try {
      show("**same**");
      show("**same**");
      expect(made).toBe(1);
      show("**other**");
      expect(made).toBe(2);
    } finally {
      options.vnode = previous;
    }
    expect(text()).toBe("other");
  });
});

describe("hostile text (SI-H2-12)", () => {
  it("shows HTML as text and makes no element of it", () => {
    show(HOSTILE);
    expectInert();
    expect(text()).toBe(HOSTILE);
  });

  it("shows HTML as text inside every construct", () => {
    const inside = [
      `*${HOSTILE}*`,
      `**${HOSTILE}**`,
      `\`${HOSTILE}\``,
      `\`\`\`html\n${HOSTILE}\n\`\`\``,
      `- ${HOSTILE}`,
      `1. ${HOSTILE}`,
      `# ${HOSTILE}`,
      `[${HOSTILE}](https://example.invalid)`,
      `![${HOSTILE}](https://example.invalid/x.png)`,
    ];
    for (const source of inside) {
      show(source);
      expectInert();
      expect(text(), source).toContain(`<script>globalThis.pwned=1</script>`);
    }
  });

  it("does not decode HTML entities", () => {
    const source = "&lt;script&gt;alert(1)&lt;/script&gt; &#60;img src=x onerror=alert(1)&#62; &#x3C;b&#x3E; &amp;";
    show(source);
    expectInert();
    expect(text()).toBe(source);
  });

  it("never offers to open a link that is not http or https, however it is spelled", () => {
    const urls = [
      "javascript:globalThis.pwned=1",
      "JaVaScRiPt:globalThis.pwned=1",
      "javascript:globalThis.pwned=1//https://example.invalid",
      "\u0001javascript:globalThis.pwned=1",
      "java\tscript:globalThis.pwned=1",
      "&#106;avascript:globalThis.pwned=1",
      "%6Aavascript:globalThis.pwned=1",
      "data:text/html,<script>globalThis.pwned=1</script>",
      "vbscript:msgbox(1)",
      "file:///etc/passwd",
      "blob:https://example.invalid/00000000-0000-0000-0000-000000000000",
      "//example.invalid/no-scheme",
      "/relative",
      "mailto:someone@example.invalid",
    ];
    for (const url of urls) {
      for (const source of [`[x](${url})`, `![x](${url})`]) {
        show(source);
        expectInert();
        expect(root.querySelector("a"), source).toBeNull();
        expect(buttonsIn(root, "Open"), source).toHaveLength(0);
        expect(text(), source).toContain(url);
      }
    }
  });

  it("offers to open only the http or https URLs inside a hostile autolink", async () => {
    // The bare https URL at the end of the first one is a URL of its own, and may be offered.
    const cases = [
      { url: "javascript:globalThis.pwned=1//https://example.invalid", offered: 1 },
      { url: "javascript:globalThis.pwned=1", offered: 0 },
    ];
    for (const { url, offered } of cases) {
      show(`<${url}>`);
      const opens = buttonsIn(root, "Open");
      expect(opens, url).toHaveLength(offered);
      for (const open of opens) open.click();
      await until(() => root.querySelectorAll(".md-confirm").length === offered, "the confirmations", root);
      expectInert();
      for (const anchor of root.querySelectorAll("a")) expect(anchor.getAttribute("href")).toBe("https://example.invalid/");
    }
  });

  it("shows a link as text with an Open button, and makes a link only once the user confirms", async () => {
    show("Read [the docs](https://example.invalid/a?b=1#c) first.");
    expect(text()).toContain("Read the docs");
    expect(root.querySelector("a")).toBeNull();

    buttonIn(root, "Open").click();
    await until(() => root.querySelector("a") !== null, "the confirmation", root);
    expect(text()).toContain("example.invalid");
    expect(text()).toContain("https://example.invalid/a?b=1#c");
    const anchor = root.querySelector("a") as HTMLAnchorElement;
    expect(anchor.getAttribute("href")).toBe("https://example.invalid/a?b=1#c");
    expect(anchor.getAttribute("target")).toBe("_blank");
    expect(anchor.getAttribute("rel")?.split(" ").sort()).toEqual(["noopener", "noreferrer"]);
    expectInert();

    buttonIn(root, "Cancel").click();
    await until(() => root.querySelector("a") === null, "the confirmation to close", root);
    expect(buttonsIn(root, "Open")).toHaveLength(1);
  });

  it("shows the host a link really goes to, whatever its text says", async () => {
    show("[https://bank.example.invalid/](https://evil.example.invalid/login)");
    buttonIn(root, "Open").click();
    await until(() => root.querySelector("a") !== null, "the confirmation", root);
    expect(root.querySelector(".md-host")?.textContent).toBe("evil.example.invalid");
  });

  it("shows a look-alike host as it really is spelled", async () => {
    // A Cyrillic "а" in place of the Latin "a".
    const url = "https://exаmple.invalid/";
    show(`[example.invalid](${url})`);
    buttonIn(root, "Open").click();
    await until(() => root.querySelector("a") !== null, "the confirmation", root);
    const host = root.querySelector(".md-host")?.textContent ?? "";
    expect(host.startsWith("xn--")).toBe(true);
    expect(root.querySelector("a")?.getAttribute("href")).toBe(new URL(url).href);
  });

  it("never loads an image: shows its text, and asks before opening it", async () => {
    show("![a cat](https://example.invalid/cat.png)");
    expectInert();
    expect(text()).toContain("a cat");
    buttonIn(root, "Open").click();
    await until(() => root.querySelector("a") !== null, "the confirmation", root);
    expect(root.querySelector("a")?.getAttribute("href")).toBe("https://example.invalid/cat.png");
    expectInert();
  });

  it("keeps a code block's text exactly as written", () => {
    show("```\n<script>alert(1)</script>\n  indented &amp; *not em*\n```");
    expect(root.querySelector("pre > code")?.textContent).toBe("<script>alert(1)</script>\n  indented &amp; *not em*");
    expectInert();
  });
});

describe("bounds", () => {
  it("renders very long text in bounded time, and shows all of it", () => {
    const source = "word *em* ".repeat(Math.ceil((MAX_MARKDOWN_CHARS * 2) / 10));
    const started = performance.now();
    show(source);
    expect(performance.now() - started).toBeLessThan(10_000);
    // The part beyond the limit is plain text, its asterisks included.
    expect(text().endsWith("word *em* ")).toBe(true);
    expect(root.querySelectorAll("em").length).toBeGreaterThan(1_000);
  });

  it("renders a very deep list down to the depth limit, and the rest as text", () => {
    const levels = 200;
    show(Array.from({ length: levels }, (_, depth) => `${"  ".repeat(depth)}- level ${depth}`).join("\n"));
    const deepest = "ul ".repeat(MAX_LIST_DEPTH).trim();
    expect(root.querySelector(deepest)).not.toBeNull();
    expect(root.querySelector(`${deepest} ul`)).toBeNull();
    expect(text()).toContain(`level ${levels - 1}`);
  });

  it("renders thousands of nested-looking delimiters without running out of stack", () => {
    const depth = 10_000;
    for (const source of [
      `${"*_".repeat(depth)}x${"_*".repeat(depth)}`,
      `${"[".repeat(depth)}x${"](https://example.invalid)".repeat(depth)}`,
      ">".repeat(100_000),
      "+ ".repeat(30_000),
    ]) {
      expect(() => show(source)).not.toThrow();
      expectInert();
    }
  });
});
