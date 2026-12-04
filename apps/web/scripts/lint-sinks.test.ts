// SPDX-License-Identifier: Apache-2.0

import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { describe, expect, it } from "vitest";

import { findSinks, lintProject } from "./lint-sinks.mjs";

/** Each case is its own module; the value is the one sink it must report, or `null` for none. */
const CASES: Record<string, string | null> = {
  "declare const el: HTMLElement; el.innerHTML = 'x';": "innerHTML",
  "declare const el: Element; el.outerHTML = 'x';": "outerHTML",
  "declare const el: Element; el.insertAdjacentHTML('beforeend', 'x');": "insertAdjacentHTML",
  "document.write('x');": "document.write",
  "document.writeln('x');": "document.writeln",
  "const d = window.document; d.write('x');": "document.write",
  "eval('1');": "eval",
  "window.eval('1');": "eval",
  "(0, eval)('1');": "eval",
  "new Function('return 1');": "Function",
  "Function('return 1');": "Function",
  "globalThis.Function('return 1');": "Function",
  // By a computed name, or under another name.
  "window['eval']('1');": "eval",
  "new globalThis['Function']('return 1');": "Function",
  "const F = Function; new F('return 1');": "Function",
  // Without the name: a function's (or a class's) `constructor` is the Function constructor, or its async or
  // generator form, and TypeScript lets a value of type `Function` be called.
  "(() => 0).constructor('return 1');": "Function",
  "(async () => 0).constructor('return 1');": "Function",
  "(function* () {}).constructor('yield 1');": "Function",
  "new (async function () {}).constructor('return 1');": "Function",
  "(() => 0)['constructor']('return 1');": "Function",
  "class A {}\nA.constructor('return 1');": "Function",
  "const { constructor: C } = () => 0; void C;": "Function",
  "declare const f: Function; f('return 1');": "Function",
  // A value typed `any` may be a function too.
  "Object.getPrototypeOf(async function () {}).constructor('return 1');": "Function",
  "declare const x: any; x['constructor']('return 1');": "Function",
  "setTimeout('alert(1)', 1);": "setTimeout",
  "const s: string = 'x'; setInterval(s, 1);": "setInterval",
  "const x = 'y'; export const a = <div dangerouslySetInnerHTML={{ __html: x }} />;": "dangerouslySetInnerHTML",
  "export const a = <div innerHTML={'x'} />;": "innerHTML",
  "export const a = <iframe srcdoc='x' />;": "srcdoc",
  "declare const el: HTMLElement; (el as unknown as Record<string, string>)['innerHTML'] = 'x';": "innerHTML",
  "declare const el: HTMLElement; Object.assign(el, { innerHTML: 'x' });": "innerHTML",
  "declare const r: Range; r.createContextualFragment('x');": "createContextualFragment",
  "new DOMParser().parseFromString('x', 'text/html');": "parseFromString",
  "declare const el: Element; el.setHTMLUnsafe('x');": "setHTMLUnsafe",
  // Text, functions and other writers are fine.
  "declare const el: HTMLElement; el.textContent = '<b>x</b>';": null,
  "setTimeout(() => undefined, 1);": null,
  "declare const w: WritableStreamDefaultWriter<Uint8Array>; void w.write(new Uint8Array());": null,
  "const csp = \"script-src 'self' 'wasm-unsafe-eval'\"; const evaluate = csp;": null,
  "// el.innerHTML = x is banned\nconst f: Function = () => undefined; void f;": null,
  // A class's own constructor, an object's `constructor`, and a call of a typed function are fine.
  "class B { constructor(readonly x: number) {} }\nexport const b = new B(1);": null,
  "const o: object = {}; export const same = o.constructor === Object;": null,
  "declare const g: () => number; g();": null,
};

describe("findSinks (SI-H2-12)", () => {
  it("finds every way to turn text into HTML or code, and nothing else", () => {
    const names = Object.keys(CASES);
    const files = Object.fromEntries(names.map((code, i) => [`src/case${i}.tsx`, `export {};\n${code}\n`]));
    const findings = findSinks(files);
    names.forEach((code, i) => {
      const found = findings.filter((finding) => finding.file === `src/case${i}.tsx`).map((finding) => finding.sink);
      const expected = CASES[code];
      expect(found, code).toEqual(expected === null || expected === undefined ? [] : [expected]);
    });
  });

  it("says where each one is", () => {
    expect(findSinks({ "src/a.ts": "export {};\ndeclare const el: Element;\nel.outerHTML = '';\n" })).toEqual([
      { file: "src/a.ts", line: 3, column: 4, sink: "outerHTML" },
    ]);
  });
});

describe("lintProject", () => {
  it("lints the given directories of a project, and skips declarations and node_modules", () => {
    const project = mkdtempSync(join(tmpdir(), "p2pc-lint-sinks-"));
    try {
      writeFileSync(join(project, "tsconfig.json"), JSON.stringify({ compilerOptions: { strict: true, noEmit: true } }));
      mkdirSync(join(project, "src", "node_modules"), { recursive: true });
      mkdirSync(join(project, "other"));
      writeFileSync(join(project, "src", "page.ts"), "export function show(el: Element, text: string) {\n  el.innerHTML = text;\n}\n");
      writeFileSync(join(project, "src", "types.d.ts"), "declare const innerHTML: string;\n");
      writeFileSync(join(project, "src", "node_modules", "lib.js"), "eval('1');\n");
      writeFileSync(join(project, "other", "x.js"), "eval('1');\n");
      expect(lintProject(project, ["src"])).toEqual([{ file: "src/page.ts", line: 2, column: 6, sink: "innerHTML" }]);
    } finally {
      rmSync(project, { recursive: true, force: true });
    }
  });
});
