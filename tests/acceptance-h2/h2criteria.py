# SPDX-License-Identifier: Apache-2.0
"""The registry of criteria: one module per row of spec H2 §16 (AC-H2-1 to AC-H2-17), plus E11 part 2b (§18).

Each module ``ach2_NN_<name>.py`` (and ``e11_part2b.py``) has these attributes:

    ID           "AC-H2-7"
    TITLE        a short name
    SPEC         the criterion as the spec words it (a self-test compares it with the spec)
    HOW          the spec's "How" column
    AUTOMATED    what the harness checks by itself, one line each (empty when everything needs a person)
    PROTOCOLS    the manual protocols (``h2manual.Protocol``): exact steps, measures and thresholds
    run(ctx)     runs the criterion and returns an ``h2core.Result``
"""

from __future__ import annotations

import importlib
import re
from dataclasses import dataclass
from types import ModuleType
from typing import Iterable

MODULES = (
    "ach2_01_install",
    "ach2_02_join",
    "ach2_03_pair_phones",
    "ach2_04_chat",
    "ach2_05_transcribe",
    "ach2_06_service_isolation",
    "ach2_07_revocation",
    "ach2_08_controls",
    "ach2_09_uninstall",
    "ach2_10_update",
    "ach2_11_security",
    "ach2_12_h1_regression",
    "ach2_13_relays",
    "ach2_14_docs",
    "ach2_15_job_devices",
    "ach2_16_live_capacity_fake",
    "ach2_17_live_capacity_real",
    "e11_part2b",
)


def load_all() -> list[ModuleType]:
    return [importlib.import_module(name) for name in MODULES]


@dataclass(frozen=True)
class SpecRow:
    id: str
    criterion: str
    how: str


_ROW_RE = re.compile(r"^\| (AC-H2-\d+) \| (.+) \| ([^|]+) \|\s*$")


def spec_rows(spec_text: str) -> list[SpecRow]:
    """The rows of the §16 table, in the spec's order."""
    return [SpecRow(*m.groups()) for m in map(_ROW_RE.match, spec_text.splitlines()) if m]


_AC_RE = re.compile(r"(?i)ac-?h2-?0*(\d{1,2})")
_E11_RE = re.compile(r"(?i)e11(?:-?part)?-?2b")


def canonical_id(token: str) -> str | None:
    """``ac-h2-07``, ``ACH2-7`` and ``AC-H2-7`` are ``AC-H2-7``; ``e11``-spellings of part 2b are ``E11-2b``."""
    t = token.strip()
    if not t or any(ch.isspace() for ch in t):
        return None
    m = _AC_RE.fullmatch(t)
    if m:
        return f"AC-H2-{int(m.group(1))}"
    if _E11_RE.fullmatch(t):
        return "E11-2b"
    return None


def parse_only(spec: str, known_ids: list[str]) -> list[str]:
    """The criteria ``--only`` names, in the registry's order and without repeats."""
    wanted: set[str] = set()
    for token in spec.split(","):
        ident = canonical_id(token)
        if ident is None or ident not in known_ids:
            raise ValueError(f"unknown criterion {token.strip()!r} in --only (known: {', '.join(known_ids)})")
        wanted.add(ident)
    return [i for i in known_ids if i in wanted]


def _cell(text: str) -> str:
    return " ".join(str(text).split()).replace("|", "\\|")


def status_table(modules: Iterable[ModuleType]) -> str:
    """The Markdown table of what the harness checks by itself and what needs a person (the README embeds it)."""
    rows = ["| ID | Criterion | Checked by the harness | Manual protocols |", "|---|---|---|---|"]
    for m in modules:
        auto = "; ".join(m.AUTOMATED) or "nothing: every step needs a person"
        manual = ", ".join(f"`{p.key}`" for p in m.PROTOCOLS) or "none"
        rows.append(f"| {m.ID} | {_cell(m.TITLE)} | {_cell(auto)} | {manual} |")
    return "\n".join(rows)
