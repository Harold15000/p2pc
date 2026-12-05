# SPDX-License-Identifier: Apache-2.0
"""The recorder of the manual protocols: ``record.py``'s commands (see README.md, "Manual protocols").

    record.py template SHEET [--only IDS] [--release V] [--commit SHA]   an empty sheet (never over an existing one)
    record.py set SHEET ID PROTOCOL [key=value ...] [--date D] [--tester ROLE] [--lab TEXT] [--notes TEXT]
    record.py check SHEET                                                 one line per protocol, and its verdict
    record.py steps [ID [PROTOCOL]]                                       the protocols' steps, as MANUAL.md has them
    record.py checklist [--write | --check] [FILE]                        MANUAL.md, generated from the modules

``set`` reads each value as its measure's kind (seconds and numbers: ``74`` or ``74.5``; counts: ``2``; yes/no:
``yes`` or ``no``; text as it is; a file: its path next to the sheet, which is recorded with its SHA-256), checks the
whole sheet (names, types, and no private data: the sheet goes into the public release PR), and writes it only when it
is valid. Without ``--date``, a protocol's first value records today's date. Exit codes: 0 done, 1 ``check`` found a
failing protocol or ``checklist --check`` a stale file, 2 a usage error or an invalid sheet.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import tempfile
from datetime import date
from pathlib import Path
from typing import Any, Sequence, TextIO

import h2core
import h2criteria
import h2manual

HERE = Path(__file__).resolve().parent
MANUAL_MD = HERE / "MANUAL.md"

_YES = {"yes", "y", "true"}
_NO = {"no", "n", "false"}


class UsageError(Exception):
    """A command that cannot be done: each problem is listed."""

    def __init__(self, problems: list[str] | str):
        self.problems = [problems] if isinstance(problems, str) else list(problems)
        super().__init__("; ".join(self.problems))


def parse_value(m: h2manual.Measure, text: str, sheet_dir: Path) -> Any:
    """``text`` as a value of ``m``. Raises ``ValueError`` with what was expected."""
    if m.kind in ("seconds", "number", "count"):
        try:
            value: float | int = float(text)
        except ValueError:
            expected = "a whole number, such as 2" if m.kind == "count" else "a number, such as 74 or 74.5"
            raise ValueError(f"{m.key}: {expected}") from None
        if float(value).is_integer():
            value = int(value)
    elif m.kind == "yes_no":
        word = text.strip().lower()
        if word not in _YES | _NO:
            raise ValueError(f"{m.key}: yes or no")
        value = word in _YES
    elif m.kind == "text":
        value = text
    else:  # file
        value = _file_value(m, text, sheet_dir)
    problem = m.type_problem(value)
    if problem:
        raise ValueError(f"{m.key}: {problem}")
    return value


def _file_value(m: h2manual.Measure, text: str, sheet_dir: Path) -> dict:
    root = Path(sheet_dir).resolve()
    path = (root / text).resolve()
    if not path.is_relative_to(root):
        raise ValueError(f"{m.key}: a file in the sheet's folder (or below it)")
    if not path.is_file():
        raise ValueError(f"{m.key}: no such file next to the sheet")
    return {"path": path.relative_to(root).as_posix(), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}


def _is_date(text: str) -> bool:
    try:
        return len(text) == 10 and date.fromisoformat(text).isoformat() == text
    except ValueError:
        return False


def _module(modules, token: str):
    ident = h2criteria.canonical_id(token)
    mod = next((m for m in modules if m.ID == ident), None)
    if mod is None:
        known = ", ".join(m.ID for m in modules if m.PROTOCOLS)
        raise UsageError(f"no criterion {ident or token} with manual protocols (known: {known})")
    return mod


def _protocol(mod, key: str) -> h2manual.Protocol:
    p = next((p for p in mod.PROTOCOLS if p.key == key), None)
    if p is None:
        raise UsageError(f"{mod.ID}: no such protocol {key!r} (known: {', '.join(p.key for p in mod.PROTOCOLS)})")
    return p


def _read(path: Path) -> dict:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as e:
        raise UsageError(f"cannot read {Path(path).name}: {e.strerror or e}") from None
    except ValueError as e:
        raise UsageError(f"{Path(path).name} is not valid JSON: {e}") from None
    return data


def _write(path: Path, data: dict) -> None:
    """Replaces ``path`` in one step, so that a failure never leaves half a sheet."""
    path = Path(path)
    text = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def _validated(data: dict, modules) -> dict:
    problems = h2manual.validate(data, modules)
    if problems:
        raise UsageError(problems)
    return data


def cmd_template(args, modules, out: TextIO, today: date) -> int:
    path = Path(args.sheet)
    if path.exists():
        raise UsageError(f"{path.name} exists: the template never overwrites a sheet")
    only = None
    if args.only:
        try:
            only = h2criteria.parse_only(args.only, [m.ID for m in modules])
        except ValueError as e:
            raise UsageError(str(e)) from None
    data = h2manual.template(modules, only, release=args.release)
    data["commit"] = args.commit
    _write(path, _validated(data, modules))
    count = sum(len(protocols) for protocols in data["criteria"].values())
    print(f"wrote {path.name}: {count} protocols, nothing recorded yet", file=out)
    return 0


def cmd_set(args, modules, out: TextIO, today: date) -> int:
    path = Path(args.sheet)
    data = _read(path)
    mod = _module(modules, args.criterion)
    p = _protocol(mod, args.protocol)
    if args.date is not None and not _is_date(args.date):
        raise UsageError("--date: YYYY-MM-DD")
    criteria = data.setdefault("criteria", {})
    if not isinstance(criteria, dict):
        raise UsageError('"criteria" must be an object')
    entry = criteria.setdefault(mod.ID, {}).setdefault(p.key, h2manual.empty_entry(p))
    problems, values = [], {}
    for assignment in args.values:
        key, sep, text = assignment.partition("=")
        if not sep or not key:
            problems.append(f"{assignment!r}: write key=value")
            continue
        m = p.measure(key)
        if m is None:
            problems.append(f"{mod.ID} {p.key}: no such measure {key!r} (known: {', '.join(x.key for x in p.measures)})")
            continue
        try:
            values[key] = parse_value(m, text, path.resolve().parent)
        except ValueError as e:
            problems.append(str(e))
    if problems:
        raise UsageError(problems)
    entry.setdefault("values", {}).update(values)
    for field in ("tester", "lab", "notes", "date"):
        given = getattr(args, field)
        if given is not None:
            entry[field] = given
    if values and not entry.get("date"):
        entry["date"] = today.isoformat()
    _write(path, _validated(data, modules))
    verdict = h2manual.evaluate(p, entry, sheet_dir=path.resolve().parent)
    print(f"{mod.ID} {p.key}: {_verdict_text(verdict)}", file=out)
    return 0


def _verdict_text(v: h2manual.Verdict) -> str:
    if v.status == h2core.PASS:
        return "pass"
    if v.status == h2core.FAIL:
        return f"fail: {v.reason}"
    return v.reason or v.status


def cmd_check(args, modules, out: TextIO, today: date) -> int:
    path = Path(args.sheet)
    data = _validated(_read(path), modules)
    failed = False
    for mod in modules:
        for p in mod.PROTOCOLS:
            entry = data.get("criteria", {}).get(mod.ID, {}).get(p.key)
            if entry is None and mod.ID not in data.get("criteria", {}):
                continue  # a sheet made with --only
            verdict = h2manual.evaluate(p, entry, sheet_dir=path.resolve().parent)
            failed |= verdict.status == h2core.FAIL
            print(f"{mod.ID} {p.key}: {_verdict_text(verdict)}", file=out)
    return 1 if failed else 0


def cmd_steps(args, modules, out: TextIO, today: date) -> int:
    if args.criterion is None:
        out.write(h2manual.checklist_markdown(modules))
        return 0
    mod = _module(modules, args.criterion)
    protocols = [_protocol(mod, args.protocol)] if args.protocol else list(mod.PROTOCOLS)
    for p in protocols:
        out.write("\n".join(h2manual.protocol_markdown(mod, p)) + "\n")
    return 0


def cmd_checklist(args, modules, out: TextIO, today: date) -> int:
    text = h2manual.checklist_markdown(modules)
    path = Path(args.file) if args.file else MANUAL_MD
    if args.write:
        path.write_text(text, encoding="utf-8")
        print(f"wrote {path.name}", file=out)
        return 0
    if args.check:
        current = path.read_text(encoding="utf-8") if path.is_file() else None
        if current != text:
            raise _Stale(f"{path.name} is not the generated checklist: run record.py checklist --write")
        print(f"{path.name} is up to date", file=out)
        return 0
    out.write(text)
    return 0


class _Stale(Exception):
    pass


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="record.py",
        description="Records the results of the H2 acceptance criteria's manual protocols in a sheet.",
    )
    sub = p.add_subparsers(dest="command", required=True)

    t = sub.add_parser("template", help="write an empty sheet")
    t.add_argument("sheet", help="the sheet to write (a new .json file)")
    t.add_argument("--only", help="only these criteria, such as AC-H2-3,AC-H2-4")
    t.add_argument("--release", default="", help="the release under test, such as 0.2.0-beta.1")
    t.add_argument("--commit", default="", help="the commit of that release")
    t.set_defaults(func=cmd_template)

    s = sub.add_parser("set", help="record values of one protocol")
    s.add_argument("sheet")
    s.add_argument("criterion", help="such as AC-H2-3")
    s.add_argument("protocol", help="such as iphone-home-screen")
    s.add_argument("values", nargs="*", help="measure=value, such as pair_s=74 or listed_live=yes")
    s.add_argument("--date", help="the day of the run, YYYY-MM-DD (default: today, with the first value)")
    s.add_argument("--tester", help="the tester's role, never a name (such as 'a maintainer')")
    s.add_argument("--lab", help="the lab the protocol ran in, in generic words")
    s.add_argument("--notes", help="what the tester saw that the values do not say")
    s.set_defaults(func=cmd_set)

    c = sub.add_parser("check", help="check a sheet and print each protocol's verdict")
    c.add_argument("sheet")
    c.set_defaults(func=cmd_check)

    st = sub.add_parser("steps", help="print the steps of the protocols of one criterion (or of all)")
    st.add_argument("criterion", nargs="?")
    st.add_argument("protocol", nargs="?")
    st.set_defaults(func=cmd_steps)

    cl = sub.add_parser("checklist", help="print MANUAL.md, or write or check it")
    mode = cl.add_mutually_exclusive_group()
    mode.add_argument("--write", action="store_true", help="write it")
    mode.add_argument("--check", action="store_true", help="exit 1 when the file is not the generated checklist")
    cl.add_argument("file", nargs="?", help="default: MANUAL.md next to this script")
    cl.set_defaults(func=cmd_checklist)
    return p


def main(
    argv: Sequence[str] | None = None,
    *,
    modules=None,
    out: TextIO | None = None,
    err: TextIO | None = None,
    today: date | None = None,
) -> int:
    out = out if out is not None else sys.stdout
    err = err if err is not None else sys.stderr
    parser = _parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as e:  # argparse printed the usage
        return 2 if e.code else 0
    mods = list(modules) if modules is not None else h2criteria.load_all()
    try:
        return args.func(args, mods, out, today or date.today())
    except _Stale as e:
        print(str(e), file=err)
        return 1
    except UsageError as e:
        for problem in e.problems:
            print(f"record.py: {problem}", file=err)
        return 2
