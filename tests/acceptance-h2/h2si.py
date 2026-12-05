# SPDX-License-Identifier: Apache-2.0
"""The security invariants of AC-H2-11: SI-H2-1 to SI-H2-22 (spec H2 §15.1) and H1's SI-1 to SI-13.

**Which tests belong to an invariant** is read from the code, not kept here:

* a Rust test (``#[test]``, ``#[tokio::test]``…) whose doc comment, attributes or body cites ``SI-H2-<N>`` belongs to
  that row; the same for H1's ``SI-<N>``, plus H1's naming convention (a test named ``si<N>_…``) and the patterns of
  the H1 suite's AC-11 (``tests/acceptance/ac11_security_invariants.py``), so that both suites agree on what H1's tests
  are;
* a web test (vitest) belongs to a row when its ``describe``/``it``/``test`` title cites it; SI-H2-12 also includes the
  sink lint (``npm run lint``).

**Running them**: one ``cargo test`` of the root workspace, one of the desktop app's own workspace
(``apps/desktop/src-tauri``, outside the root one) and, when ``apps/web/node_modules`` is installed, the web app's
vitest run and its lint. The results are matched to the cited tests by package, test binary (the file's own, for a
crate root) and exact module path (the file layout's, or the one a ``#[path]`` mount gives the file): a test of the same
name in another module never counts for a cited one.

A row passes only when it has at least one test and every one of them ran and passed. A failed test, or one that is
missing from the run with no ``#[cfg]`` to explain it, fails the row. A test left out by a ``#[cfg]`` (Windows, a
feature), an ``#[ignore]``d one (it needs a test node: run with ``--include-ignored`` there) or a suite that could not
run makes the row a ``skip``, never a pass.
"""

from __future__ import annotations

import importlib
import json
import os
import re
import sys
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Iterable

import h2core

# -- citations --------------------------------------------------------------------------------------------------

_CITE_H2_RE = re.compile(r"SI-H2-(\d+)(?!\w)")
_CITE_H1_RE = re.compile(r"(?<![\w-])SI-(\d+)(?!\w)")


def cites_in(text: str) -> frozenset[str]:
    """The rows ``text`` cites: ``SI-H2-<N>`` and H1's ``SI-<N>``."""
    return frozenset({f"SI-H2-{n}" for n in _CITE_H2_RE.findall(text)} | {f"SI-{n}" for n in _CITE_H1_RE.findall(text)})


def spec_rows(spec_text: str, prefix: str) -> list[str]:
    """The IDs of a spec's invariant table, in order: ``prefix`` is ``SI-H2-`` (H2 §15.1) or ``SI-`` (H1 §13)."""
    return re.findall(rf"^\| ({re.escape(prefix)}\d+) \|", spec_text, re.M)


# -- Rust sources -----------------------------------------------------------------------------------------------

_FN_RE = re.compile(
    r"^(\s*)(?:pub(?:\([^)]*\))?\s+)?(?:const\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)"
)
_MOD_RE = re.compile(r"^(\s*)(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{\s*$")
_TEST_ATTR_RE = re.compile(r"^\s*#\[(?:[A-Za-z_][A-Za-z0-9_]*::)*test(?:_case)?\b")
_IGNORE_RE = re.compile(r"^\s*#\[(?:ignore\b|cfg_attr\(.*\bignore\b)")
_CFG_RE = re.compile(r"^\s*#\[cfg\((.*)\)\]\s*$")


@dataclass(frozen=True)
class RustTest:
    file: str  # repo-relative
    package: str  # the package's directory, repo-relative ("crates/p2pc-agent")
    name: str  # the function's name
    line: int
    cites: frozenset[str]
    ignored: bool = False
    cfg: str | None = None  # the #[cfg(...)] that leaves it out of some builds (on it or its inline modules)
    inline_modules: tuple[str, ...] = ()
    mounted_at: tuple[str, ...] | None = None  # the file's module path, when a #[path] mount gives it

    @property
    def label(self) -> str:
        return f"{self.file}:{self.line} {self.name}"


def _header(lines: list[str], i: int) -> list[str]:
    """The attributes and comments right above line ``i`` (a ``fn`` or a ``mod``), up to a blank line or code."""
    out: list[str] = []
    j = i - 1
    while j >= 0:
        s = lines[j].strip()
        if not s:
            break
        if s.startswith(("#[", "#![", "//")) or s.endswith(")]"):
            out.append(lines[j])
        elif not s.endswith((";", "{", "}")):
            out.append(lines[j])  # the middle of an attribute written over several lines
        else:
            break
        j -= 1
    out.reverse()
    return out


def _cfgs(header: list[str]) -> list[str]:
    found = []
    for line in header:
        m = _CFG_RE.match(line)
        if m and m.group(1).strip() != "test":
            found.append(m.group(1).strip())
    return found


def scan_rust(text: str, relpath: str, package: str = "") -> list[RustTest]:
    """The test functions of one Rust file, with what they cite."""
    lines = text.split("\n")
    out: list[RustTest] = []
    modules: list[tuple[str, str, list[str]]] = []  # (indent, name, cfgs) of the inline modules we are in
    for i, line in enumerate(lines):
        while modules and line == modules[-1][0] + "}":
            modules.pop()
        m = _MOD_RE.match(line)
        if m:
            modules.append((m.group(1), m.group(2), _cfgs(_header(lines, i))))
            continue
        f = _FN_RE.match(line)
        if not f:
            continue
        header = _header(lines, i)
        if not any(_TEST_ATTR_RE.match(h) for h in header):
            continue
        indent = f.group(1)
        body = [line]
        if not (line.rstrip().endswith("}") and "{" in line):
            for k in range(i + 1, len(lines)):
                body.append(lines[k])
                if lines[k] == indent + "}":
                    break
        cfgs = [c for _, _, mc in modules for c in mc] + _cfgs(header)
        out.append(
            RustTest(
                file=relpath,
                package=package,
                name=f.group(2),
                line=i + 1,
                cites=cites_in("\n".join(header + body)),
                ignored=any(_IGNORE_RE.match(h) for h in header),
                cfg=" and ".join(cfgs) or None,
                inline_modules=tuple(name for _, name, _ in modules),
            )
        )
    return out


def file_module(path_in_package: str) -> tuple[str, ...]:
    """The module path of a file inside its package: ``src/connection/watchdog.rs`` is ``connection::watchdog``; a
    crate root (``src/lib.rs``, ``src/main.rs``, ``src/bin/x.rs``, ``tests/x.rs``) is the empty path."""
    parts = Path(path_in_package).with_suffix("").parts
    if not parts:
        return ()
    if parts[0] == "tests" or parts[:2] == ("src", "bin"):
        return ()
    if parts[0] == "src":
        parts = parts[1:]
    if parts in (("lib",), ("main",)):
        return ()
    if parts and parts[-1] == "mod":
        parts = parts[:-1]
    return tuple(parts)


_PATH_ATTR_RE = re.compile(r'^#\[path\s*=\s*"([^"]+)"\]\s*$')
_MOD_DECL_RE = re.compile(r"^(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;")


def path_mounts(text: str) -> list[tuple[str, str]]:
    """The modules that a Rust file mounts from another file at its top level, ``#[path = "x.rs"] mod name;``, as
    (the path as written, the module's name). Other attributes may stand between the two."""
    lines = text.split("\n")
    out = []
    for i, line in enumerate(lines):
        m = _PATH_ATTR_RE.match(line)
        if not m:
            continue
        for nxt in lines[i + 1 :]:
            if nxt.startswith("#["):
                continue
            decl = _MOD_DECL_RE.match(nxt)
            if decl:
                out.append((m.group(1), decl.group(1)))
            break
    return out


def _in_package(file: str, package: str) -> str:
    return Path(file).relative_to(package).as_posix() if package else file


def module_path(test: RustTest) -> tuple[str, ...]:
    """The module path of ``test`` in its crate: its file's (from a ``#[path]`` mount, or from the file layout), then
    the inline modules around it."""
    base = test.mounted_at if test.mounted_at is not None else file_module(_in_package(test.file, test.package))
    return (*base, *test.inline_modules)


def _crate_root(path_in_package: str) -> bool:
    """Whether a file is the root of a crate of its package, built into a test binary of its own: ``src/lib.rs``,
    ``src/main.rs``, ``src/bin/x.rs``, ``src/bin/x/main.rs``, ``tests/x.rs`` or ``tests/x/main.rs``."""
    parts = Path(path_in_package).parts
    return (
        parts in (("src", "lib.rs"), ("src", "main.rs"))
        or (parts[:2] == ("src", "bin") and (len(parts) == 3 or (len(parts) == 4 and parts[3] == "main.rs")))
        or (parts[:1] == ("tests",) and (len(parts) == 2 or (len(parts) == 3 and parts[2] == "main.rs")))
    )


# -- web sources ------------------------------------------------------------------------------------------------

_WEB_TITLE_RE = re.compile(r"""\b(?:describe|it|test)(?:\.\w+)*(?:\([^()]*\))?\(\s*(["'`])((?:\\.|(?!\1).)*)\1""")


def scan_web_titles(text: str) -> set[str]:
    """The rows that the titles of a test file's ``describe``/``it``/``test`` calls cite (comments do not count)."""
    return {c for m in _WEB_TITLE_RE.finditer(text) for c in cites_in(m.group(2))}


# -- the inventory ----------------------------------------------------------------------------------------------

RUST_ROOTS = ("crates", "scripts", "apps/desktop/src-tauri")
WEB_ROOT = "apps/web"
_SKIP_DIRS = {"target", "node_modules", "dist", "dist-desktop", "gen"}
_WEB_TEST_RE = re.compile(r"\.test\.(?:ts|tsx|mts|js|mjs)$")


@dataclass
class Inventory:
    rust: list[RustTest]
    web: dict[str, set[str]]  # web test file -> the rows its titles cite

    def cited(self, row: str) -> tuple[list[RustTest], list[str]]:
        return [t for t in self.rust if row in t.cites], sorted(f for f, rows in self.web.items() if row in rows)


def _walk(base: Path) -> Iterable[Path]:
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS and not d.startswith("."))
        for name in sorted(filenames):
            yield Path(dirpath) / name


def _package_of(repo: Path, file: Path, cache: dict[Path, str]) -> str:
    d = file.parent
    while d != repo and repo in d.parents:
        if d not in cache:
            manifest = d / "Cargo.toml"
            cache[d] = (
                d.relative_to(repo).as_posix()
                if manifest.is_file() and "[package]" in manifest.read_text(encoding="utf-8", errors="replace")
                else ""
            )
        if cache[d]:
            return cache[d]
        d = d.parent
    return ""


def _mounted_at(file: str, mounts: dict[str, tuple[str, str]], package_of: dict[str, str]) -> tuple[str, ...]:
    """The module path that ``#[path]`` mounts give ``file``: the mounting file's own (itself perhaps mounted), then
    the module's name."""
    names: list[str] = []
    seen = {file}
    while file in mounts:
        file, name = mounts[file]
        names.append(name)
        if file in seen:  # a cycle: no module path
            break
        seen.add(file)
    return (*file_module(_in_package(file, package_of.get(file, ""))), *reversed(names))


def inventory(repo: Path) -> Inventory:
    repo = Path(repo)
    rust: list[RustTest] = []
    packages: dict[Path, str] = {}
    package_of: dict[str, str] = {}
    mounts: dict[str, tuple[str, str]] = {}  # a mounted file -> (the file that mounts it, the module's name)
    for root in RUST_ROOTS:
        base = repo / root
        if not base.is_dir():
            continue
        for path in _walk(base):
            if path.suffix != ".rs":
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            rel = path.relative_to(repo).as_posix()
            package_of[rel] = _package_of(repo, path, packages)
            rust += scan_rust(text, rel, package_of[rel])
            # A build script (build.rs) is a crate of its own: what it mounts says nothing of the package's modules.
            if _in_package(rel, package_of[rel]).split("/", 1)[0] in ("src", "tests"):
                for target, name in path_mounts(text):
                    mounted = os.path.normpath(os.path.join(os.path.dirname(rel), target)).replace(os.sep, "/")
                    mounts.setdefault(mounted, (rel, name))
    rust = [replace(t, mounted_at=_mounted_at(t.file, mounts, package_of)) if t.file in mounts else t for t in rust]
    web: dict[str, set[str]] = {}
    base = repo / WEB_ROOT
    if base.is_dir():
        for path in _walk(base):
            if _WEB_TEST_RE.search(path.name):
                cited = scan_web_titles(path.read_text(encoding="utf-8", errors="replace"))
                if cited:
                    web[path.relative_to(repo).as_posix()] = cited
    return Inventory(rust=rust, web=web)


# -- cargo test output ------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Binary:
    package: str  # repo-relative directory
    src_path: str  # repo-relative root file of the target
    kind: str  # lib, bin, test…


@dataclass(frozen=True)
class TestResult:
    binary: str  # the test binary, as cargo printed it ("target/debug/deps/x-hash")
    target: str  # "unittests src/lib.rs", "tests/jobs.rs"
    name: str  # "module::path::name"
    status: str  # ok, failed, ignored

    __test__ = False  # not a pytest class


@dataclass
class CargoRun:
    binaries: dict[str, Binary] = field(default_factory=dict)
    results: list[TestResult] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


_RUNNING_RE = re.compile(r"^\s*Running (.+?) \((.+)\)\s*$")
_DOC_RE = re.compile(r"^\s*Doc-tests ")
_TEST_LINE_RE = re.compile(r"^test (\S+) \.\.\. (ok|FAILED|ignored)\b")


def _rel(path: str, base: Path) -> str:
    p = Path(path)
    if p.is_absolute():
        try:
            return p.relative_to(base).as_posix()
        except ValueError:
            return p.as_posix()
    return p.as_posix()


def parse_cargo(text: str, cwd: Path, repo: Path) -> CargoRun:
    """The test binaries (from ``--message-format=json``), the results and the compile errors of a ``cargo test`` run
    whose stderr was merged into its stdout."""
    run = CargoRun()
    current: str | None = None
    in_failures = False
    for line in text.splitlines():
        if line.startswith("{"):
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            reason = msg.get("reason")
            if reason == "compiler-artifact" and msg.get("executable") and (msg.get("profile") or {}).get("test"):
                target = msg.get("target") or {}
                run.binaries[_rel(msg["executable"], cwd)] = Binary(
                    package=_rel(str(Path(msg.get("manifest_path", "")).parent), repo),
                    src_path=_rel(target.get("src_path", ""), repo),
                    kind=",".join(target.get("kind", [])),
                )
            elif reason == "compiler-message" and (msg.get("message") or {}).get("level") == "error":
                rendered = (msg["message"].get("rendered") or msg["message"].get("message") or "").strip()
                run.errors.append(rendered.splitlines()[0] if rendered else "a compile error")
            continue
        if line.startswith("error: could not compile"):
            run.errors.append(line.strip())
            continue
        m = _RUNNING_RE.match(line)
        if m:
            current, target_label, in_failures = _rel(m.group(2), cwd), m.group(1), False
            current_target = target_label
            continue
        if _DOC_RE.match(line):
            current = None
            continue
        if line.startswith("failures:"):
            in_failures = True
            continue
        if line.startswith("test result:"):
            in_failures = False
            continue
        t = _TEST_LINE_RE.match(line)
        if t and current is not None and not in_failures:
            status = {"ok": "ok", "FAILED": "failed", "ignored": "ignored"}[t.group(2)]
            run.results.append(TestResult(current, current_target, t.group(1), status))
    return run


def find_results(test: RustTest, run: CargoRun) -> list[TestResult]:
    """The results of ``test`` in ``run``: from a test binary of its package (the one built from its file, when that
    file is a crate root; otherwise one built from the same part of the package, ``src/`` or ``tests/``), under exactly
    its module path (``module_path``). A test of the same name in another module never stands in for it: a test that
    is not in the run, left out by a ``#[cfg]`` say, has no result."""
    in_package = _in_package(test.file, test.package)

    def binary_fits(b: Binary) -> bool:
        if b.package != test.package:
            return False
        if _crate_root(in_package):
            return b.src_path == test.file
        part = "tests" if in_package.startswith("tests/") else "src"
        return b.src_path.startswith(f"{test.package}/{part}/")

    fitting = {exe for exe, b in run.binaries.items() if binary_fits(b)}
    full = "::".join((*module_path(test), test.name))
    return [r for r in run.results if r.binary in fitting and r.name == full]


# -- web test output --------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class WebResult:
    file: str
    titles: tuple[str, ...]
    status: str  # passed, failed, skipped, pending, todo…


def parse_vitest(data: dict, repo: Path) -> list[WebResult]:
    """The tests of a vitest JSON report (``--reporter=json``, Jest's format)."""
    out: list[WebResult] = []
    for file_result in data.get("testResults") or []:
        file = _rel(file_result.get("name", ""), Path(repo))
        for a in file_result.get("assertionResults") or []:
            titles = tuple(a.get("ancestorTitles") or []) + (a.get("title", ""),)
            out.append(WebResult(file, titles, str(a.get("status", ""))))
    return out


# -- the verdict of a row ---------------------------------------------------------------------------------------


@dataclass
class Suites:
    root: CargoRun | None
    desktop: CargoRun | None
    web: list[WebResult] | None
    root_skip: str = "the root workspace's tests were not run"
    desktop_skip: str = "the desktop app's tests were not run"
    web_skip: str = "the web app's tests were not run"
    web_lint_ok: bool | None = None
    include_ignored: bool = False

    def cargo_for(self, test: RustTest) -> tuple[CargoRun | None, str]:
        if test.package.startswith("apps/desktop/"):
            return self.desktop, self.desktop_skip
        return self.root, self.root_skip


@dataclass
class Verdict:
    status: str
    reason: str
    evidence: dict[str, Any]


_SHOW = 5


def _names(items: list[str]) -> str:
    shown = ", ".join(items[:_SHOW])
    return shown + (f" and {len(items) - _SHOW} more" if len(items) > _SHOW else "")


class _Tally:
    def __init__(self) -> None:
        self.passed: list[str] = []
        self.failed: list[str] = []
        self.missing: list[str] = []
        self.ignored: list[str] = []
        self.left_out: list[str] = []  # by a #[cfg]
        self.not_run: list[str] = []  # reasons a suite did not run
        self.problems: list[str] = []  # other failures (the lint)

    def add_rust(self, test: RustTest, results: list[TestResult]) -> None:
        if not results:
            (self.left_out if test.cfg else self.missing).append(
                f"{test.label} (#[cfg({test.cfg})])" if test.cfg else test.label
            )
            return
        statuses = {r.status for r in results}
        if "failed" in statuses:
            self.failed.append(test.label)
        elif "ignored" in statuses:
            self.ignored.append(test.label)
        else:
            self.passed.append(test.label)

    def verdict(self, row: str, tests_seen: int) -> Verdict:
        evidence = {
            "passed": len(self.passed),
            "failed": self.failed,
            "missing": self.missing,
            "ignored": self.ignored,
            "left_out_by_cfg": self.left_out,
            "not_run": self.not_run,
            "tests": self.passed[:40],
        }
        if not tests_seen:
            return Verdict(h2core.FAIL, f"no test cites {row} (spec §15.1: each invariant MUST have a test)", evidence)
        fails = []
        if self.failed:
            fails.append(f"failed: {_names(self.failed)}")
        if self.missing:
            fails.append(f"not in the output of the test run (did it compile?): {_names(self.missing)}")
        fails += self.problems
        if fails:
            return Verdict(h2core.FAIL, "; ".join(fails), evidence)
        skips = []
        if self.ignored:
            skips.append(
                f"{len(self.ignored)} ignored test(s) need a test node (Podman): run there with --include-ignored: "
                f"{_names(self.ignored)}"
            )
        if self.left_out:
            skips.append(f"left out of this build by #[cfg]: {_names(self.left_out)}")
        skips += sorted(set(self.not_run))
        if skips:
            return Verdict(h2core.SKIP, f"{len(self.passed)} passed; not shown here: " + "; ".join(skips), evidence)
        return Verdict(h2core.PASS, "", evidence)


def _add_web(tally: _Tally, row: str, files: list[str], suites: Suites) -> int:
    """Adds the web tests of ``row``; returns how many tests (or checks) count for it."""
    if not files and row != "SI-H2-12":
        return 0
    if suites.web is None:
        tally.not_run.append(suites.web_skip)
        return len(files) + (1 if row == "SI-H2-12" else 0)
    seen = 0
    mine = [r for r in suites.web if row in cites_in(" ".join(r.titles))]
    for r in mine:
        label = f"{r.file}: {' > '.join(r.titles)}"
        if r.status == "passed":
            tally.passed.append(label)
        elif r.status == "failed":
            tally.failed.append(label)
        else:
            tally.ignored.append(label)
        seen += 1
    if files and not mine:
        tally.problems.append(f"no web test titled with {row} ran (expected in {_names(files)})")
    if row == "SI-H2-12":
        seen += 1
        if suites.web_lint_ok is None:
            tally.not_run.append("the sink lint (npm --prefix apps/web run lint) was not run")
        elif not suites.web_lint_ok:
            tally.problems.append("the sink lint (npm --prefix apps/web run lint) failed")
        else:
            tally.passed.append("apps/web: npm run lint (the sink lint)")
    return seen


def judge_row(row: str, inv: Inventory, suites: Suites) -> Verdict:
    """The verdict of one SI-H2 row."""
    tests, web_files = inv.cited(row)
    tally = _Tally()
    for test in tests:
        run, why = suites.cargo_for(test)
        if run is None:
            tally.not_run.append(why)
            continue
        tally.add_rust(test, find_results(test, run))
    seen = len(tests) + _add_web(tally, row, web_files, suites)
    return tally.verdict(row, seen)


def judge_selected(inv: Inventory, suites: Suites, selectors: Iterable[str]) -> Verdict:
    """The verdict of a set of tests a criterion names: ``path::function`` for one test, ``path`` for every test of
    that file. A selector that names no test of the sources fails (it was renamed or deleted)."""
    tally = _Tally()
    seen = 0
    for sel in selectors:
        path, _, name = sel.partition("::")
        tests = [t for t in inv.rust if t.file == path and (not name or t.name == name)]
        if not tests:
            tally.problems.append(f"no test {sel} in the sources (renamed or deleted?)")
            seen += 1
            continue
        for test in tests:
            run, why = suites.cargo_for(test)
            seen += 1
            if run is None:
                tally.not_run.append(why)
                continue
            tally.add_rust(test, find_results(test, run))
    return tally.verdict("these tests", seen)


# -- running the suites -----------------------------------------------------------------------------------------

DESKTOP_MANIFEST = "apps/desktop/src-tauri/Cargo.toml"
CARGO_TIMEOUT_S = 3 * 3600
DESKTOP_TIMEOUT_S = 3600
WEB_TIMEOUT_S = 1800
NO_NODE_MODULES = (
    "apps/web/node_modules is missing: install it with `npm --prefix apps/web ci --ignore-scripts` (it needs the npm "
    "registry), then run again"
)


def _cargo(ctx, label: str, argv: list[str], env: dict[str, str] | None, timeout: float) -> tuple[CargoRun | None, str]:
    step = ctx.exec(argv, label=label, timeout=timeout, env=env, cwd=ctx.repo, merge_stderr=True)
    if step.error:
        return None, f"cargo did not run ({step.error})"
    run = parse_cargo(step.stdout, cwd=Path(ctx.repo), repo=Path(ctx.repo))
    if step.timed_out:
        run.errors.append(f"{label} timed out after {timeout:.0f} s")
    return run, ""


def _web(ctx, suites: Suites) -> None:
    web_dir = Path(ctx.repo) / "apps" / "web"
    if not (web_dir / "node_modules").is_dir():
        suites.web_skip = NO_NODE_MODULES
        return
    report = ctx.temp_dir("p2pc-h2-vitest-") / "vitest.json"
    npm = ["npm", "--prefix", str(web_dir), "run"]
    step = ctx.exec(
        [*npm, "test", "--", "--reporter=json", f"--outputFile={report}"],
        label="the web app's tests (vitest)",
        timeout=WEB_TIMEOUT_S,
        cwd=ctx.repo,
        merge_stderr=True,
    )
    if step.error:
        suites.web_skip = f"npm did not run ({step.error})"
        return
    try:
        suites.web = parse_vitest(json.loads(report.read_text(encoding="utf-8")), Path(ctx.repo))
    except (OSError, ValueError):
        suites.web = []  # every web row then fails: no titled test ran
    lint = ctx.exec([*npm, "lint"], label="the web app's sink lint", timeout=600, cwd=ctx.repo, merge_stderr=True)
    suites.web_lint_ok = lint.ok


def run_suites(ctx) -> Suites:
    """Runs the root workspace's tests, the desktop app's and (with ``apps/web/node_modules``) the web app's, once per
    harness run: the criteria that need them share the result (``ctx.state``)."""
    if "si_suites" in ctx.state:
        return ctx.state["si_suites"]
    opts = ctx.options
    suites = Suites(root=None, desktop=None, web=None, include_ignored=bool(opts.include_ignored))
    if not opts.cargo:
        suites.root_skip = suites.desktop_skip = suites.web_skip = "the test suites were not run (--no-cargo)"
    else:
        repo = Path(ctx.repo)
        tail = ["--", "--include-ignored"] if opts.include_ignored else []
        flags = ["--no-fail-fast", "--message-format=json"]
        suites.root, why = _cargo(
            ctx,
            "cargo test of the root workspace",
            ["cargo", "test", "--locked", "--workspace", "--all-features", *flags, *tail],
            None,
            CARGO_TIMEOUT_S,
        )
        suites.root_skip = why or suites.root_skip
        suites.desktop, why = _cargo(
            ctx,
            "cargo test of the desktop app (its own workspace)",
            ["cargo", "test", "--locked", "--manifest-path", str(repo / DESKTOP_MANIFEST), *flags, *tail],
            {"CARGO_TARGET_DIR": str(repo / "target" / "desktop")},
            DESKTOP_TIMEOUT_S,
        )
        suites.desktop_skip = why or suites.desktop_skip
        _web(ctx, suites)
    ctx.state["si_suites"] = suites
    return suites


def cached_inventory(ctx) -> Inventory:
    if "si_inventory" not in ctx.state:
        ctx.state["si_inventory"] = inventory(ctx.repo)
    return ctx.state["si_inventory"]


def add_test_check(res: h2core.Result, ctx, name: str, *, rows: Iterable[str] = (), selectors: Iterable[str] = ()) -> None:
    """One check of ``res``: the tests of the SI-H2 ``rows`` and the ``selectors`` (see ``judge_selected``) pass, in the
    run shared by every criterion."""
    with res.check(name) as c:
        suites = run_suites(ctx)
        inv = cached_inventory(ctx)
        verdicts = [(row, judge_row(row, inv, suites)) for row in rows]
        selectors = list(selectors)
        if selectors:
            verdicts.append(("named tests", judge_selected(inv, suites, selectors)))
        c.evidence.update({label: {"status": v.status, "passed": v.evidence["passed"]} for label, v in verdicts})
        status = h2core.aggregate(v.status for _, v in verdicts)
        reason = "; ".join(f"{label}: {v.reason}" for label, v in verdicts if v.status != h2core.PASS)
        if status == h2core.FAIL:
            raise h2core.CheckFailed(reason)
        if status != h2core.PASS:
            raise h2core.Skipped(reason)


# -- H1's invariants --------------------------------------------------------------------------------------------


def h1_patterns(repo: Path) -> dict[str, tuple]:
    """The expected test patterns of the H1 suite's AC-11 (``Pat`` objects), by H1 row. Imported from
    ``tests/acceptance`` so that both suites agree on what H1's SI tests are."""
    h1_dir = str(Path(repo) / "tests" / "acceptance")
    if h1_dir not in sys.path:
        sys.path.insert(1, h1_dir)
    mod = importlib.import_module("ac11_security_invariants")
    return {inv.id: tuple(inv.pats) for inv in mod.INVARIANTS}


def _h1_listed(name: str, target: str):
    import product  # the H1 suite's module, on the path once h1_patterns ran

    return product.ListedTest(name, target)


def _convention(row: str) -> re.Pattern:
    return re.compile(rf"(^|::)si{row[3:]}_")


def judge_h1_row(row: str, inv: Inventory, suites: Suites, patterns: tuple) -> Verdict:
    """The verdict of one H1 row: the tests its H1 patterns, the ``si<N>_`` convention and citations name, in the
    root workspace's run."""
    tally = _Tally()
    if suites.root is None:
        tally.not_run.append(suites.root_skip)
        return tally.verdict(row, 1)
    conv = _convention(row)
    by_binary: dict[str, list[TestResult]] = {}
    chosen: dict[tuple[str, str], TestResult] = {}
    for r in suites.root.results:
        by_binary.setdefault(r.binary, []).append(r)
        if conv.search(r.name):
            chosen[(r.binary, r.name)] = r
    unmatched = []
    for pat in patterns:
        hits = [r for r in suites.root.results if pat.matches(_h1_listed(r.name, r.target))]
        if not hits:
            unmatched.append(pat.label())
        for r in hits:
            chosen[(r.binary, r.name)] = r
    for test in inv.rust:
        if row in test.cites and not test.package.startswith("apps/desktop/"):
            for r in find_results(test, suites.root):
                chosen[(r.binary, r.name)] = r
    for r in sorted(chosen.values(), key=lambda r: (r.binary, r.name)):
        label = f"{r.target}: {r.name}"
        {"ok": tally.passed, "failed": tally.failed, "ignored": tally.ignored}[r.status].append(label)
    if unmatched:
        tally.problems.append(f"the H1 suite's AC-11 expects a test that does not exist: {_names(unmatched)}")
    return tally.verdict(row, len(chosen) + len(unmatched))


def h1_static_candidates(row: str, inv: Inventory, patterns: tuple) -> list[RustTest]:
    """The Rust tests of this checkout that would count for an H1 row, read from the sources only."""
    conv = _convention(row)
    out = []
    for t in inv.rust:
        in_package = _in_package(t.file, t.package)
        full = "::".join((*module_path(t), t.name))
        target = in_package if in_package.startswith("tests/") else "unittests src/lib.rs"
        if row in t.cites or conv.search(full) or any(p.matches(_h1_listed(full, target)) for p in patterns):
            out.append(t)
    return out
