# SPDX-License-Identifier: Apache-2.0
"""Manual protocols and the result sheet.

A **protocol** is what a person does for a criterion that needs a phone, a clean Windows VM, a second PC or a
stopwatch: the lab pieces it needs (spec §16 "Lab"), the exact steps, and the **measures** to write down, each with the
threshold that passes. Criteria modules declare theirs in ``PROTOCOLS``.

The **result sheet** is one JSON file (``record.py template`` writes an empty one, ``record.py set`` fills it in) that
holds, per criterion and protocol, the date, the tester's role, the values and notes. The harness reads it with
``--sheet`` and turns each protocol into one check:

* nothing recorded:            ``manual`` ("manual: not run");
* a value, the date or the tester missing: ``manual`` ("manual: incomplete: …");
* a value beyond its threshold: ``fail``, naming it (an (H) threshold says it is the spec's hypothesis);
* every value within:           ``pass``.

The filled-in sheet goes into the release PR, which is public: the sheet refuses e-mail addresses, IP addresses other
than loopback and the documentation ranges, home folders and secrets, and names testers by role, never by name.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import re
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path, PurePosixPath
from typing import Any, Iterable

import h2core

SHEET_KIND = "p2pc-h2-acceptance-sheet"
SHEET_SCHEMA = 1

KINDS = ("seconds", "count", "number", "yes_no", "text", "file")
_UNITS = {"seconds": " s", "count": "", "number": ""}
_KEY_RE = re.compile(r"[a-z][a-z0-9_]*")
_PROTOCOL_KEY_RE = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_MAX_TEXT = 4000


def _num(v: float) -> str:
    return str(int(v)) if float(v).is_integer() else f"{v:g}"


@dataclass(frozen=True)
class Measure:
    """One value a tester writes down, and what passes."""

    key: str
    label: str
    kind: str
    max: float | None = None
    min: float | None = None
    expect: bool | None = None  # yes_no: the answer that passes
    hypothesis: bool = False  # a threshold the spec marks (H)
    optional: bool = False

    def __post_init__(self) -> None:
        if not _KEY_RE.fullmatch(self.key):
            raise ValueError(f"measure key {self.key!r}: lower case letters, digits and _")
        if self.kind not in KINDS:
            raise ValueError(f"measure {self.key}: unknown kind {self.kind!r}")
        if self.kind == "yes_no" and self.expect is None:
            raise ValueError(f"measure {self.key}: a yes/no needs the answer that passes (expect=)")
        if self.kind != "yes_no" and self.expect is not None:
            raise ValueError(f"measure {self.key}: only a yes/no has an expected answer")
        if self.kind not in _UNITS and (self.max is not None or self.min is not None):
            raise ValueError(f"measure {self.key}: only numbers have a minimum or a maximum")

    def threshold_text(self) -> str:
        h = " (H)" if self.hypothesis else ""
        unit = _UNITS.get(self.kind, "")
        if self.kind == "yes_no":
            return ("yes" if self.expect else "no") + h
        parts = []
        if self.min is not None:
            parts.append(f"≥ {_num(self.min)}{unit}")
        if self.max is not None:
            parts.append(f"≤ {_num(self.max)}{unit}")
        if parts:
            return " and ".join(parts) + h
        return "recorded" + h

    def type_problem(self, value: Any) -> str | None:
        """Why ``value`` is not a value of this measure, or None. ``None`` itself means "not recorded" and is checked
        elsewhere."""
        if self.kind in ("seconds", "number", "count"):
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                return "a number"
            if not math.isfinite(value) or value < 0:
                return "a number of zero or more"
            if self.kind == "count" and not (isinstance(value, int) or float(value).is_integer()):
                return "a whole number"
            return None
        if self.kind == "yes_no":
            return None if isinstance(value, bool) else "true (yes) or false (no)"
        if self.kind == "text":
            if not isinstance(value, str) or not value.strip():
                return "a text that is not empty"
            return None if len(value) <= _MAX_TEXT else f"at most {_MAX_TEXT} characters"
        # file
        if not isinstance(value, dict) or set(value) != {"path", "sha256"}:
            return 'an object {"path": …, "sha256": …}'
        path, digest = value["path"], value["sha256"]
        if not isinstance(path, str) or not _relative_inside(path):
            return "a relative path inside the sheet's folder"
        if not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest):
            return "a sha256 of 64 lower-case hex digits"
        return None

    def judge(self, value: Any) -> str | None:
        """Why ``value`` misses the threshold, or None when it holds. ``value`` has the right type."""
        h = " (H): the spec's hypothesis does not hold" if self.hypothesis else ""
        unit = _UNITS.get(self.kind, "")
        if self.kind == "yes_no":
            if value != self.expect:
                return f"{self.key} = {'yes' if value else 'no'}, expected {'yes' if self.expect else 'no'}{h}"
            return None
        if self.kind in _UNITS:
            if self.max is not None and value > self.max:
                return f"{self.key} = {_num(value)}{unit}, above the limit of {_num(self.max)}{unit}{h}"
            if self.min is not None and value < self.min:
                return f"{self.key} = {_num(value)}{unit}, below the minimum of {_num(self.min)}{unit}{h}"
        return None


def _relative_inside(path: str) -> bool:
    if not path or "\\" in path or path.startswith("/") or re.match(r"[A-Za-z]:", path):
        return False
    parts = PurePosixPath(path).parts
    return bool(parts) and ".." not in parts


@dataclass(frozen=True)
class Protocol:
    """What a person does for one manual part of a criterion."""

    key: str
    title: str
    lab: tuple[str, ...]
    steps: tuple[str, ...]
    measures: tuple[Measure, ...]
    notes: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not _PROTOCOL_KEY_RE.fullmatch(self.key):
            raise ValueError(f"protocol key {self.key!r}: kebab-case")
        if not self.steps:
            raise ValueError(f"protocol {self.key}: no steps")
        if not self.measures:
            raise ValueError(f"protocol {self.key}: nothing to measure")
        keys = [m.key for m in self.measures]
        if len(set(keys)) != len(keys):
            raise ValueError(f"protocol {self.key}: a measure key is repeated")

    def measure(self, key: str) -> Measure | None:
        return next((m for m in self.measures if m.key == key), None)


# --------------------------------------------------------------------------------------------------------------
# Privacy: the sheet is published in the release PR
# --------------------------------------------------------------------------------------------------------------

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
_IPV4_RE = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")
_IPV6_RE = re.compile(r"(?<![\w:.])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![\w:])")
_HOME_RE = re.compile(r"(?:/home/|/Users/|[A-Za-z]:[\\/]+Users[\\/]+)(?![<%$])([^\\/\s]+)")
_DOC_NETS = tuple(
    ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
)


def _allowed_ip(ip: ipaddress._BaseAddress) -> bool:
    return ip.is_loopback or ip.is_unspecified or any(ip in net for net in _DOC_NETS)


def privacy_problems(text: str) -> list[str]:
    """What in ``text`` looks like private data. Never quotes the offending text: it may be a secret."""
    found: list[str] = []
    if h2core.contains_secret(text):
        found.append("a secret (an API key, a join token, a pairing ticket or an invite)")
    if _EMAIL_RE.search(text):
        found.append("an email address")
    for token in _IPV4_RE.findall(text) + _IPV6_RE.findall(text):
        try:
            ip = ipaddress.ip_address(token)
        except ValueError:
            continue
        if not _allowed_ip(ip):
            found.append("an IP address (use loopback or a documentation range such as 192.0.2.0/24)")
            break
    if _HOME_RE.search(text):
        found.append(r"a home folder (write %LOCALAPPDATA% or /home/<user> instead)")
    return found


def _strings(obj: Any) -> Iterable[str]:
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str):
                yield k
            yield from _strings(v)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            yield from _strings(v)


# --------------------------------------------------------------------------------------------------------------
# The sheet
# --------------------------------------------------------------------------------------------------------------


class SheetError(Exception):
    """The sheet cannot be used: each problem is listed."""

    def __init__(self, problems: list[str]):
        super().__init__("; ".join(problems))
        self.problems = problems


@dataclass
class Sheet:
    data: dict
    name: str  # the file name only, never its folder
    sha256: str
    directory: Path | None = None

    def entry(self, criterion: str, protocol: str) -> dict | None:
        return self.data.get("criteria", {}).get(criterion, {}).get(protocol)


def empty_entry(protocol: Protocol) -> dict:
    return {
        "date": None,
        "tester": None,
        "lab": "",
        "values": {m.key: None for m in protocol.measures},
        "notes": "",
    }


def template(modules: Iterable[Any], only: Iterable[str] | None = None, release: str = "") -> dict:
    """An empty sheet with every protocol of ``modules`` (or of the criteria in ``only``)."""
    wanted = set(only) if only is not None else None
    criteria: dict[str, dict] = {}
    for mod in modules:
        if wanted is not None and mod.ID not in wanted:
            continue
        if mod.PROTOCOLS:
            criteria[mod.ID] = {p.key: empty_entry(p) for p in mod.PROTOCOLS}
    return {"kind": SHEET_KIND, "schema": SHEET_SCHEMA, "release": release, "commit": "", "criteria": criteria}


_ENTRY_KEYS = {"date", "tester", "lab", "values", "notes"}


def validate(sheet: Any, modules: Iterable[Any]) -> list[str]:
    """Every problem of ``sheet``: its shape, the names it uses, the types of its values and private data."""
    problems: list[str] = []
    if not isinstance(sheet, dict):
        return ["the sheet is not a JSON object"]
    if sheet.get("kind") != SHEET_KIND:
        problems.append(f'"kind" must be "{SHEET_KIND}"')
    if sheet.get("schema") != SHEET_SCHEMA:
        problems.append(f'"schema" must be {SHEET_SCHEMA}')
    for key in ("release", "commit"):
        if not isinstance(sheet.get(key, ""), str):
            problems.append(f'"{key}" must be a text')
    unknown_top = set(sheet) - {"kind", "schema", "release", "commit", "criteria"}
    if unknown_top:
        problems.append(f"unknown keys at the top: {', '.join(sorted(unknown_top))}")
    by_id = {m.ID: m for m in modules}
    criteria = sheet.get("criteria", {})
    if not isinstance(criteria, dict):
        return problems + ['"criteria" must be an object']
    for cid, protocols in criteria.items():
        mod = by_id.get(cid)
        if mod is None:
            problems.append(f"{cid}: no such criterion")
            continue
        if not isinstance(protocols, dict):
            problems.append(f"{cid}: must be an object of protocols")
            continue
        known = {p.key: p for p in mod.PROTOCOLS}
        for pkey, entry in protocols.items():
            p = known.get(pkey)
            where = f"{cid} {pkey}"
            if p is None:
                problems.append(f"{where}: no such protocol (known: {', '.join(known) or 'none'})")
                continue
            problems += _entry_problems(where, p, entry)
    for text in _strings(sheet):
        for what in privacy_problems(text):
            message = f"the sheet holds what looks like {what}"
            if message not in problems:
                problems.append(message)
    return problems


def _is_date(value: Any) -> bool:
    if not isinstance(value, str) or len(value) != 10:
        return False
    try:
        date.fromisoformat(value)
    except ValueError:
        return False
    return True


def _entry_problems(where: str, p: Protocol, entry: Any) -> list[str]:
    if not isinstance(entry, dict):
        return [f"{where}: must be an object"]
    out = []
    extra = set(entry) - _ENTRY_KEYS
    if extra:
        out.append(f"{where}: unknown keys {', '.join(sorted(extra))}")
    d = entry.get("date")
    if d is not None and not _is_date(d):
        out.append(f"{where}: date must be YYYY-MM-DD")
    for key in ("tester", "lab", "notes"):
        v = entry.get(key)
        if v is not None and (not isinstance(v, str) or len(v) > _MAX_TEXT):
            out.append(f"{where}: {key} must be a text of at most {_MAX_TEXT} characters")
    values = entry.get("values", {})
    if not isinstance(values, dict):
        return out + [f"{where}: values must be an object"]
    for key, value in values.items():
        m = p.measure(key)
        if m is None:
            out.append(f"{where}: no such measure {key!r} (known: {', '.join(x.key for x in p.measures)})")
            continue
        if value is not None:
            problem = m.type_problem(value)
            if problem:
                out.append(f"{where}: {key} must be {problem}")
    return out


def load_sheet(path: Path, modules: Iterable[Any]) -> Sheet:
    """Reads and validates a sheet. Raises ``SheetError`` with every problem."""
    path = Path(path)
    try:
        raw = path.read_bytes()
    except OSError as e:
        raise SheetError([f"cannot read the sheet: {e.strerror or e}"]) from None
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as e:
        raise SheetError([f"the sheet is not valid JSON: {e}"]) from None
    problems = validate(data, list(modules))
    if problems:
        raise SheetError(problems)
    return Sheet(data=data, name=path.name, sha256=hashlib.sha256(raw).hexdigest(), directory=path.resolve().parent)


# --------------------------------------------------------------------------------------------------------------
# Evaluation
# --------------------------------------------------------------------------------------------------------------


@dataclass
class Verdict:
    status: str
    reason: str = ""
    values: dict[str, Any] = field(default_factory=dict)


def evaluate(protocol: Protocol, entry: dict | None, *, sheet_dir: Path | None = None) -> Verdict:
    """The status of one protocol from its record (see the module docs)."""
    values = (entry.get("values") or {}) if entry is not None else {}
    # The template's empty entry, perhaps with its lab written down in advance, records no run yet.
    if entry is None or (not entry.get("date") and not entry.get("tester") and all(v is None for v in values.values())):
        return Verdict(h2core.MANUAL, h2core.NOT_RUN)
    missing = [k for k in ("date", "tester") if not entry.get(k)]
    missing += [m.key for m in protocol.measures if not m.optional and values.get(m.key) is None]
    if missing:
        return Verdict(h2core.MANUAL, f"manual: incomplete: missing {', '.join(missing)}", dict(values))
    failures = []
    for m in protocol.measures:
        value = values.get(m.key)
        if value is None:
            continue
        problem = m.type_problem(value)
        if problem:
            failures.append(f"{m.key} must be {problem}")
            continue
        miss = m.judge(value)
        if miss:
            failures.append(miss)
        if m.kind == "file" and sheet_dir is not None:
            failures += _file_problems(m, value, sheet_dir)
    if failures:
        return Verdict(h2core.FAIL, "; ".join(failures), dict(values))
    return Verdict(h2core.PASS, "", dict(values))


def _file_problems(m: Measure, value: dict, sheet_dir: Path) -> list[str]:
    """A file next to the sheet must have the recorded sha256. A file that is not there (the PR attaches it
    elsewhere) is only recorded."""
    path = (Path(sheet_dir) / value["path"]).resolve()
    if not path.is_relative_to(Path(sheet_dir).resolve()):
        return [f"{m.key}: the path leaves the sheet's folder"]
    if not path.is_file():
        return []
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if digest != value["sha256"]:
        return [f"{m.key}: the file's sha256 is not the recorded one"]
    return []


def add_checks(result: h2core.Result, module: Any, sheet: Sheet | None) -> None:
    """One check per protocol of ``module``, from ``sheet`` (None: nothing recorded)."""
    for p in module.PROTOCOLS:
        entry = sheet.entry(module.ID, p.key) if sheet is not None else None
        verdict = evaluate(p, entry, sheet_dir=sheet.directory if sheet is not None else None)
        evidence: dict[str, Any] = {"protocol": p.key}
        if sheet is not None:
            evidence.update(sheet=sheet.name, sheet_sha256=sheet.sha256)
        if entry is not None:
            evidence.update(date=entry.get("date"), tester=entry.get("tester"), values=verdict.values)
        result.add_check(f"{p.title} (manual)", verdict.status, verdict.reason, evidence=evidence)


# --------------------------------------------------------------------------------------------------------------
# The checklist people read
# --------------------------------------------------------------------------------------------------------------


def _cell(text: str) -> str:
    return " ".join(str(text).split()).replace("|", "\\|")


def _list_item(number: int, step: str) -> list[str]:
    """A numbered step; its later lines (a code block, say) are indented to the item's text, so they stay inside it."""
    marker = f"{number}. "
    first, *rest = step.split("\n")
    return [marker + first] + [(" " * len(marker) + line) if line else "" for line in rest]


def protocol_markdown(module: Any, p: Protocol) -> list[str]:
    out = [f"### {module.ID} · {p.title}", "", f"Record as `{module.ID}` / `{p.key}`.", ""]
    if p.lab:
        out += ["**Needs:** " + "; ".join(p.lab) + ".", ""]
    for i, step in enumerate(p.steps, 1):
        out += _list_item(i, step)
    out += ["", "| Measure | What to write down | Passes when |", "|---|---|---|"]
    for m in p.measures:
        when = m.threshold_text() + (" (optional)" if m.optional else "")
        out.append(f"| `{m.key}` | {_cell(m.label)} | {_cell(when)} |")
    if p.notes:
        out += [""] + [f"> {note}" for note in p.notes]
    out.append("")
    return out


def checklist_markdown(modules: Iterable[Any]) -> str:
    """``MANUAL.md``: every protocol, generated from the criteria modules (``record.py checklist --write``)."""
    mods = [m for m in modules if m.PROTOCOLS]
    out = [
        "<!-- Generated by `tests/acceptance-h2/record.py checklist --write` from the criteria modules: do not edit. -->",
        "",
        "# H2 acceptance: manual protocols",
        "",
        "The manual parts of the H2 beta acceptance criteria (spec H2 §16, and E11 part 2b of §18). For each one: what",
        "it needs from the lab, the exact steps, and the values to record with `record.py set`, with the threshold that",
        "passes. A threshold marked (H) is one of the spec's hypotheses: a miss fails the criterion and sends the",
        "hypothesis back to the spec. Name testers by their role, never by name, and write no private machine names,",
        "addresses or home folders: the filled-in sheet goes into the release PR.",
        "",
    ]
    for mod in mods:
        out += [f"## {mod.ID} · {mod.TITLE}", ""]
        for p in mod.PROTOCOLS:
            out += protocol_markdown(mod, p)
    return "\n".join(out).rstrip("\n") + "\n"
