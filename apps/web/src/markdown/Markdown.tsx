// SPDX-License-Identifier: Apache-2.0
//
// The Markdown-subset renderer of H2 §9.5. It builds DOM nodes from the tree of parse.ts, through Preact, which puts
// every string into a text node: no HTML is ever made from text. Headings are strong lines, not headings of the page.
//
// A link is shown as its text and an "Open" button. "Open" asks first: it shows the host the link really goes to (as
// the URL parser spells it, so a look-alike host shows as `xn--…`) and the whole URL, and only then shows a real link,
// which opens in a new tab with neither opener nor referrer. Only http and https URLs can be opened (links.ts); any other
// link is text. An image is never loaded: it is shown as a link to it.

import { Component, type ComponentChild, type JSX } from "preact";
import { useState } from "preact/hooks";

import { openableUrl } from "./links";
import { type Block, type Inline, parseMarkdown } from "./parse";

/** `text` as Markdown (parse.ts). It is parsed and rendered again only when the text changes (a memo). */
export class Markdown extends Component<{ text: string }> {
  override shouldComponentUpdate(next: { text: string }): boolean {
    return next.text !== this.props.text;
  }

  override render(): JSX.Element {
    return <div class="markdown">{parseMarkdown(this.props.text).map(block)}</div>;
  }
}

function block(node: Block, key: number): JSX.Element {
  switch (node.kind) {
    case "paragraph":
      return <p key={key}>{node.inlines.map(inline)}</p>;
    case "heading":
      return (
        <p key={key} class="md-heading">
          <strong>{node.inlines.map(inline)}</strong>
        </p>
      );
    case "code":
      return (
        <pre key={key} class="md-code">
          <code>{node.text}</code>
        </pre>
      );
    case "list": {
      const items = node.items.map((item, index) => <li key={index}>{item.map(block)}</li>);
      return node.ordered ? (
        <ol key={key} start={node.start}>
          {items}
        </ol>
      ) : (
        <ul key={key}>{items}</ul>
      );
    }
    case "rule":
      return <hr key={key} />;
  }
}

function inline(node: Inline, key: number): ComponentChild {
  switch (node.kind) {
    case "text":
      return node.text;
    case "break":
      return <br key={key} />;
    case "em":
      return <em key={key}>{node.children.map(inline)}</em>;
    case "strong":
      return <strong key={key}>{node.children.map(inline)}</strong>;
    case "code":
      return <code key={key}>{node.text}</code>;
    case "link":
      return <Link key={key} label={node.text === "" ? node.url : node.text} url={node.url} />;
    case "image":
      return <Link key={key} label={node.text === "" ? "Image" : `Image: ${node.text}`} url={node.url} />;
  }
}

function Link({ label, url }: { label: string; url: string }): JSX.Element {
  const [asking, setAsking] = useState(false);
  const target = openableUrl(url);
  if (target === null) {
    // Not a link that may be opened: its text, and its URL as text when the text does not show it.
    return (
      <span class="md-link md-dead">
        {label}
        {label === url ? "" : ` (${url})`}
      </span>
    );
  }
  if (!asking) {
    return (
      <span class="md-link">
        <span class="md-label">{label}</span>{" "}
        <button type="button" class="plain md-open" aria-label={`Open ${label}`} onClick={() => setAsking(true)}>
          Open
        </button>
      </span>
    );
  }
  return (
    <span class="md-link">
      <span class="md-label">{label}</span>
      <span class="md-confirm" role="group" aria-label="Open this link?">
        <span>
          This opens <strong class="md-host">{target.host}</strong> in a new tab:
        </span>
        <code class="md-url">{target.href}</code>
        <span class="md-actions">
          <a class="md-go" href={target.href} target="_blank" rel="noopener noreferrer" onClick={() => setAsking(false)}>
            Open in a new tab
          </a>
          <button type="button" class="secondary" onClick={() => setAsking(false)}>
            Cancel
          </button>
        </span>
      </span>
    </span>
  );
}
