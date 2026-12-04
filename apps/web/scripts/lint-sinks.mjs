// SPDX-License-Identifier: Apache-2.0
//
// The lint rule of SI-H2-12: the web app never turns text into HTML or into code. The spec's list is `innerHTML`,
// `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval` and `new Function`; the other ways to the same place are
// Preact's `dangerouslySetInnerHTML` (and an `innerHTML` prop, which Preact sets as a property), `srcdoc`,
// `createContextualFragment`, `parseFromString`, the `*HTMLUnsafe` methods, `Function(...)` and a timer given a string.
// It reads the code with TypeScript's checker, and reports exactly:
// - an HTML sink's name wherever it appears: a property, a JSX prop, an object key or a string;
// - `eval` and `Function` by name or as a string, wherever they appear but as a type (`f: Function`), so
//   `window["eval"]` and an alias (`const F = Function`) are found too;
// - the Function constructor reached without its name: a call or `new` of a value whose type is `Function`, and a
//   `constructor` read by a fixed key (`f.constructor`, `f["constructor"]`, `const { constructor } = f`) from a
//   function, a class or a value typed `any`, which is the Function constructor or its async or generator form;
// - `write` and `writeln` on a value whose type is `Document`, so `const d = document; d.write()` is found and a
//   stream's `write()` is not;
// - `setTimeout` and `setInterval` given a string.
// It does not follow a key computed at run time (`f[key]`, `Reflect.get(f, key)`). The CSP refuses all of these at
// run time too: the code sinks for want of 'unsafe-eval', and the HTML sinks through Trusted Types where the browser
// has them.
//
// Usage: node scripts/lint-sinks.mjs [dir...]   (from apps/web; default: src)

import { readdirSync, realpathSync } from "node:fs";
import { dirname, join, posix, relative, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import ts from "typescript";

/** Names that turn text into HTML wherever they appear: as a property, a JSX prop, a key, or a string. */
const HTML_SINKS = new Set([
  "innerHTML",
  "outerHTML",
  "insertAdjacentHTML",
  "dangerouslySetInnerHTML",
  "srcdoc",
  "createContextualFragment",
  "parseFromString",
  "setHTMLUnsafe",
  "parseHTMLUnsafe",
]);
/** Names that turn text into code, found as a value or a string, not as a type. */
const CODE_SINKS = new Set(["eval", "Function"]);
const DOCUMENT_WRITERS = new Set(["write", "writeln"]);
const TIMERS = new Set(["setTimeout", "setInterval"]);
const SOURCE = /\.(?:[cm]?[jt]s|[jt]sx)$/;

/**
 * @typedef {{ file: string; line: number; column: number; sink: string }} Finding
 */

/** @param {ts.Node} node */
function calleeName(node) {
  if (ts.isIdentifier(node)) return node.text;
  if (ts.isPropertyAccessExpression(node)) return node.name.text;
  return null;
}

/**
 * @param {ts.TypeChecker} checker
 * @param {ts.Expression} receiver
 */
function isDocument(checker, receiver) {
  if (ts.isIdentifier(receiver) && receiver.text === "document") return true;
  const name = checker.getTypeAtLocation(receiver).getSymbol()?.getName();
  return name === "Document" || name === "HTMLDocument";
}

/**
 * @typedef {{ checker: ts.TypeChecker; program: ts.Program }} Lint
 */

/**
 * Whether `type` is the global type `name` that TypeScript's own lib files declare (`Function`), and not a type of
 * this code base that happens to have the same name.
 * @param {Lint} lint
 * @param {ts.Type} type
 * @param {string} name
 */
function isLibType(lint, type, name) {
  const symbol = type.getSymbol();
  if (symbol === undefined || symbol.getName() !== name) return false;
  return (symbol.getDeclarations() ?? []).some((declaration) =>
    lint.program.isSourceFileDefaultLibrary(declaration.getSourceFile()),
  );
}

/**
 * Whether a value of `type` may be a function or a class, whose `constructor` is the Function constructor (or its
 * async or generator form). A value typed `any` may be anything, so it may be one too.
 * @param {Lint} lint
 * @param {ts.Type} type
 */
function isFunctionLike(lint, type) {
  const types = type.isUnion() ? type.types : [type];
  return types.some(
    (member) =>
      (member.flags & ts.TypeFlags.Any) !== 0 ||
      member.getCallSignatures().length > 0 ||
      member.getConstructSignatures().length > 0 ||
      isLibType(lint, member, "Function"),
  );
}

/**
 * The text of a property key, when it is a fixed name: `constructor`, `"constructor"`, `["constructor"]`.
 * @param {ts.Node | undefined} key
 * @returns {string | null}
 */
function keyText(key) {
  if (key === undefined) return null;
  if (ts.isIdentifier(key) || ts.isStringLiteral(key) || ts.isNoSubstitutionTemplateLiteral(key)) return key.text;
  if (ts.isComputedPropertyName(key)) return keyText(key.expression);
  return null;
}

/**
 * Where a call's callee is named: the property of `a.b`, the key of `a[b]`, or the callee itself.
 * @param {ts.Expression} callee
 * @returns {ts.Node}
 */
function calleeAnchor(callee) {
  if (ts.isPropertyAccessExpression(callee)) return callee.name;
  if (ts.isElementAccessExpression(callee)) return callee.argumentExpression;
  return callee;
}

/**
 * `node` reads `constructor` from a function or a class: `f.constructor`, `f["constructor"]`, or
 * `const { constructor } = f`. Returns where, or `null`.
 * @param {Lint} lint
 * @param {ts.Node} node
 * @returns {ts.Node | null}
 */
function functionConstructorRead(lint, node) {
  const typeOf = (/** @type {ts.Node} */ at) => lint.checker.getTypeAtLocation(at);
  if (ts.isPropertyAccessExpression(node) && node.name.text === "constructor") {
    return isFunctionLike(lint, typeOf(node.expression)) ? node.name : null;
  }
  if (ts.isElementAccessExpression(node) && keyText(node.argumentExpression) === "constructor") {
    return isFunctionLike(lint, typeOf(node.expression)) ? node.argumentExpression : null;
  }
  if (ts.isBindingElement(node) && ts.isObjectBindingPattern(node.parent)) {
    const key = node.propertyName ?? node.name;
    if (keyText(key) === "constructor" && isFunctionLike(lint, typeOf(node.parent))) return key;
  }
  return null;
}

/**
 * The sink at `node`, if it is one, and where to report it.
 * @param {Lint} lint
 * @param {ts.Node} node
 * @returns {{ sink: string; at: ts.Node } | null}
 */
function sinkAt(lint, node) {
  const { checker } = lint;
  if (ts.isIdentifier(node) || ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
    if (HTML_SINKS.has(node.text)) return { sink: node.text, at: node };
    // `f: Function` names a type, which runs nothing.
    const isType = node.parent !== undefined && ts.isTypeReferenceNode(node.parent);
    if (CODE_SINKS.has(node.text) && !isType) return { sink: node.text, at: node };
    return null;
  }
  if (ts.isPropertyAccessExpression(node) && DOCUMENT_WRITERS.has(node.name.text)) {
    return isDocument(checker, node.expression) ? { sink: `document.${node.name.text}`, at: node.name } : null;
  }
  if (ts.isCallExpression(node) || ts.isNewExpression(node)) {
    // TypeScript lets a value of type `Function` be called with anything: it may be the Function constructor.
    if (isLibType(lint, checker.getTypeAtLocation(node.expression), "Function")) {
      return { sink: "Function", at: calleeAnchor(node.expression) };
    }
  }
  if (ts.isCallExpression(node)) {
    const name = calleeName(node.expression);
    const first = node.arguments[0];
    if (name !== null && TIMERS.has(name) && first !== undefined) {
      if (checker.getTypeAtLocation(first).flags & ts.TypeFlags.StringLike) return { sink: name, at: node };
    }
  }
  const read = functionConstructorRead(lint, node);
  return read === null ? null : { sink: "Function", at: read };
}

/**
 * @param {ts.Program} program
 * @param {(fileName: string) => string | null} nameOf  the name to report a file by, or `null` to skip it
 * @returns {Finding[]}
 */
function lintProgram(program, nameOf) {
  /** @type {Lint} */
  const lint = { checker: program.getTypeChecker(), program };
  /** @type {Finding[]} */
  const findings = [];
  for (const sourceFile of program.getSourceFiles()) {
    // Declarations run nothing, and dependencies are not this code base.
    if (sourceFile.isDeclarationFile || sourceFile.fileName.includes("/node_modules/")) continue;
    const file = nameOf(sourceFile.fileName);
    if (file === null) continue;
    // One finding per place: `f.constructor("…")` is both a call of a `Function` and a read of a constructor.
    const reported = new Set();
    /** @param {ts.Node} node */
    const visit = (node) => {
      const found = sinkAt(lint, node);
      if (found !== null) {
        const start = found.at.getStart(sourceFile);
        if (!reported.has(start)) {
          reported.add(start);
          const { line, character } = sourceFile.getLineAndCharacterOfPosition(start);
          findings.push({ file, line: line + 1, column: character + 1, sink: found.sink });
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(sourceFile);
  }
  return findings;
}

/** @type {Map<string, ts.SourceFile | undefined>} */
const libraries = new Map();

/** @param {string} name */
function scriptKind(name) {
  if (name.endsWith(".tsx")) return ts.ScriptKind.TSX;
  if (name.endsWith(".jsx")) return ts.ScriptKind.JSX;
  if (/\.[cm]?js$/.test(name)) return ts.ScriptKind.JS;
  return ts.ScriptKind.TS;
}

/**
 * Lints sources given as text, by their names (for tests).
 * @param {Record<string, string>} files
 * @returns {Finding[]}
 */
export function findSinks(files) {
  /** @type {ts.CompilerOptions} */
  const options = {
    target: ts.ScriptTarget.ES2022,
    module: ts.ModuleKind.ESNext,
    moduleResolution: ts.ModuleResolutionKind.Bundler,
    lib: ["lib.es2023.d.ts", "lib.dom.d.ts", "lib.dom.iterable.d.ts"],
    jsx: ts.JsxEmit.Preserve,
    strict: true,
    allowJs: true,
    noEmit: true,
    types: [],
  };
  const root = "/lint-sinks/";
  const byPath = new Map(Object.entries(files).map(([name, text]) => [posix.join(root, name), { name, text }]));
  const host = ts.createCompilerHost(options, true);
  const getSourceFile = host.getSourceFile.bind(host);
  host.getSourceFile = (fileName, languageVersion, onError, shouldCreate) => {
    const own = byPath.get(fileName);
    if (own !== undefined) return ts.createSourceFile(fileName, own.text, languageVersion, true, scriptKind(fileName));
    if (!libraries.has(fileName)) libraries.set(fileName, getSourceFile(fileName, languageVersion, onError, shouldCreate));
    return libraries.get(fileName);
  };
  const fileExists = host.fileExists.bind(host);
  const readFile = host.readFile.bind(host);
  host.fileExists = (fileName) => byPath.has(fileName) || fileExists(fileName);
  host.readFile = (fileName) => byPath.get(fileName)?.text ?? readFile(fileName);
  const program = ts.createProgram({ rootNames: [...byPath.keys()], options, host });
  return lintProgram(program, (fileName) => byPath.get(fileName)?.name ?? null);
}

/**
 * @param {string} dir
 * @returns {string[]}
 */
function sourcesIn(dir) {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    if (entry.name === "node_modules" || entry.name.startsWith(".")) return [];
    const path = join(dir, entry.name);
    if (entry.isDirectory()) return sourcesIn(path);
    return SOURCE.test(entry.name) && !entry.name.endsWith(".d.ts") ? [path] : [];
  });
}

/**
 * Lints the given directories of a project, with its tsconfig.json.
 * @param {string} project  the directory of tsconfig.json
 * @param {string[]} dirs   relative to `project`
 * @returns {Finding[]}
 */
export function lintProject(project, dirs) {
  const config = ts.getParsedCommandLineOfConfigFile(join(project, "tsconfig.json"), {}, {
    ...ts.sys,
    onUnRecoverableConfigFileDiagnostic(diagnostic) {
      throw new Error(ts.flattenDiagnosticMessageText(diagnostic.messageText, "\n"));
    },
  });
  if (config === undefined) throw new Error(`cannot read ${join(project, "tsconfig.json")}`);
  const roots = dirs.map((dir) => resolve(project, dir));
  const files = roots.flatMap(sourcesIn).map((file) => file.replaceAll("\\", "/"));
  const prefixes = roots.map((dir) => `${dir.replaceAll("\\", "/")}/`);
  const program = ts.createProgram({ rootNames: [...new Set([...config.fileNames, ...files])], options: config.options });
  return lintProgram(program, (fileName) =>
    prefixes.some((prefix) => fileName.startsWith(prefix)) ? relative(project, fileName).replaceAll("\\", "/") : null,
  );
}

/** @param {string} sink */
function why(sink) {
  return HTML_SINKS.has(sink) || sink.startsWith("document.") ? "turns text into HTML" : "turns text into code";
}

function main() {
  const project = resolve(dirname(fileURLToPath(import.meta.url)), "..");
  const dirs = process.argv.slice(2);
  const targets = dirs.length > 0 ? dirs : ["src"];
  const findings = lintProject(project, targets);
  for (const finding of findings) {
    console.error(`${finding.file}:${finding.line}:${finding.column}: ${finding.sink} ${why(finding.sink)} (SI-H2-12)`);
  }
  if (findings.length > 0) {
    console.error(`${findings.length} banned sink(s); show untrusted text with textContent or as JSX text instead.`);
    process.exit(1);
  }
  console.log(`lint-sinks: no HTML or code sinks in ${targets.join(", ")}`);
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href) main();
