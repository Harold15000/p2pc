// SPDX-License-Identifier: Apache-2.0
//
// The lint rule of SI-H2-12: the web app never turns text into HTML or into code. It reports every use of
// `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval` and `new Function` (the spec's list), and of
// the other ways to the same place: Preact's `dangerouslySetInnerHTML` (and an `innerHTML` prop, which Preact sets as
// a property), `srcdoc`, `createContextualFragment`, `parseFromString`, the `*HTMLUnsafe` methods, `Function(...)`
// and a timer given a string. `eval` and `Function` are found by name wherever they appear but as a type
// (`f: Function`), and as strings, so `window["eval"]` and an alias (`const F = Function`) are found too. It reads the
// code with TypeScript's checker, so `const d = document; d.write()` is found and a stream's `write()` is not. The CSP
// (no 'unsafe-eval', Trusted Types) refuses most of these at run time too.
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
/** Names that turn text into code, under any name they are reached by: as a value or a string, not as a type. */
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
 * The sink at `node`, if it is one.
 * @param {ts.TypeChecker} checker
 * @param {ts.Node} node
 * @returns {string | null}
 */
function sinkAt(checker, node) {
  if (ts.isIdentifier(node) || ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
    if (HTML_SINKS.has(node.text)) return node.text;
    // `f: Function` names a type, which runs nothing.
    const isType = node.parent !== undefined && ts.isTypeReferenceNode(node.parent);
    if (CODE_SINKS.has(node.text) && !isType) return node.text;
    return null;
  }
  if (ts.isPropertyAccessExpression(node) && DOCUMENT_WRITERS.has(node.name.text)) {
    return isDocument(checker, node.expression) ? `document.${node.name.text}` : null;
  }
  if (ts.isCallExpression(node)) {
    const name = calleeName(node.expression);
    const first = node.arguments[0];
    if (name !== null && TIMERS.has(name) && first !== undefined) {
      if (checker.getTypeAtLocation(first).flags & ts.TypeFlags.StringLike) return name;
    }
  }
  return null;
}

/**
 * @param {ts.Program} program
 * @param {(fileName: string) => string | null} nameOf  the name to report a file by, or `null` to skip it
 * @returns {Finding[]}
 */
function lintProgram(program, nameOf) {
  const checker = program.getTypeChecker();
  /** @type {Finding[]} */
  const findings = [];
  for (const sourceFile of program.getSourceFiles()) {
    // Declarations run nothing, and dependencies are not this code base.
    if (sourceFile.isDeclarationFile || sourceFile.fileName.includes("/node_modules/")) continue;
    const file = nameOf(sourceFile.fileName);
    if (file === null) continue;
    /** @param {ts.Node} node */
    const visit = (node) => {
      const sink = sinkAt(checker, node);
      if (sink !== null) {
        const at = ts.isPropertyAccessExpression(node) ? node.name : node;
        const { line, character } = sourceFile.getLineAndCharacterOfPosition(at.getStart(sourceFile));
        findings.push({ file, line: line + 1, column: character + 1, sink });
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
