# SPDX-License-Identifier: Apache-2.0
"""Statuses, results, checks and redaction: the vocabulary of the H2 acceptance harness.

It mirrors the H1 harness (``tests/acceptance/core.py``), with one change: H2's pieces have all landed (T2-60 is the
last H2 task), so there is no ``blocked``, and a step that only a person can do has its own status, ``manual``.

* ``pass``    every step ran and held: an automated check, or a manual protocol whose recorded values meet its
              thresholds (``h2manual``).
* ``fail``    a step ran and the product did not do what the criterion says (or the harness itself broke), or a
              recorded value misses its threshold.
* ``skip``    the environment does not allow the step: a binary is not built, a tool is missing, an option that
              names a lab resource (``--relay``, ``--web-url``…) was not given. Never counted as a pass.
* ``manual``  a step only a person can do (a phone, a clean Windows VM, a stopwatch) and that nobody has recorded yet:
              "manual: not run", or an incomplete record. Never counted as a pass.

A criterion with several checks takes the worst status, in the order fail > skip > manual > pass, so a criterion is
``pass`` only when every one of its checks passed.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Iterable

PASS = "pass"
FAIL = "fail"
SKIP = "skip"
MANUAL = "manual"
STATUSES = (PASS, FAIL, SKIP, MANUAL)
# Worst first.
_SEVERITY = {FAIL: 3, SKIP: 2, MANUAL: 1, PASS: 0}

# What a manual check says when nobody recorded it.
NOT_RUN = "manual: not run"

REDACTED = "<redacted>"


class Skipped(Exception):
    """The environment does not allow this check."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class Manual(Exception):
    """Only a person can do this step, and it is not recorded (or not completely)."""

    def __init__(self, reason: str = NOT_RUN):
        super().__init__(reason)
        self.reason = reason


class CheckFailed(Exception):
    """The product did not do what the criterion says."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def aggregate(statuses: Iterable[str]) -> str:
    """The worst of ``statuses``. An empty list is a failure: no evidence is never a pass."""
    worst = None
    for s in statuses:
        if s not in _SEVERITY:
            raise ValueError(f"unknown status {s!r}")
        if worst is None or _SEVERITY[s] > _SEVERITY[worst]:
            worst = s
    return FAIL if worst is None else worst


# --------------------------------------------------------------------------------------------------------------
# Redaction
# --------------------------------------------------------------------------------------------------------------

# API keys (p2pc_sk_), join tokens (p2pc_join_), pairing tickets (p2pc_pair_, H2 §5.2) and invites (p2pc_inv_, §5.4).
# Server addresses (p2pc_srv_) are not secret and stay readable. The bare prefix is redacted too: over-redacting a doc
# string is harmless.
SECRET_RE = re.compile(r"p2pc_(?:sk|join|pair|inv)_[A-Za-z0-9_\-]*")
_MIN_LITERAL_SECRET = 8


class Redactor:
    """Replaces secrets with ``<redacted>``: the patterns above, plus literals registered at run time."""

    def __init__(self) -> None:
        self._literals: list[str] = []
        self._aliases: list[tuple[str, str]] = []

    def add_secret(self, value: str | None) -> None:
        if value and len(value) >= _MIN_LITERAL_SECRET and value not in self._literals:
            self._literals.append(value)
            self._literals.sort(key=len, reverse=True)

    def add_alias(self, literal: str, replacement: str) -> None:
        """Writes ``replacement`` for ``literal`` (a path of this machine, such as the checkout): not a secret, but
        nothing a public report should carry."""
        if literal and len(literal) > 1 and all(literal != a for a, _ in self._aliases):
            self._aliases.append((literal, replacement))
            self._aliases.sort(key=lambda a: len(a[0]), reverse=True)

    def secrets(self) -> list[str]:
        return list(self._literals)

    def redact(self, text: str) -> str:
        text = SECRET_RE.sub(REDACTED, text)
        for lit in self._literals:
            text = text.replace(lit, REDACTED)
        for lit, replacement in self._aliases:
            text = text.replace(lit, replacement)
        return text

    def redact_bytes(self, data: bytes) -> str:
        return self.redact(data.decode("utf-8", errors="replace"))

    def redact_object(self, obj: Any) -> Any:
        """Redacts every string (keys and values) of a JSON-like structure. Other types pass through."""
        if isinstance(obj, str):
            return self.redact(obj)
        if isinstance(obj, dict):
            return {self.redact(k) if isinstance(k, str) else k: self.redact_object(v) for k, v in obj.items()}
        if isinstance(obj, (list, tuple)):
            return [self.redact_object(v) for v in obj]
        return obj


REDACTOR = Redactor()


def redact(text: str) -> str:
    return REDACTOR.redact(text)


def redact_object(obj: Any) -> Any:
    return REDACTOR.redact_object(obj)


def contains_secret(text: str) -> bool:
    """Whether ``text`` still holds a secret pattern or a registered literal."""
    return bool(SECRET_RE.search(text)) or any(lit in text for lit in REDACTOR.secrets())


_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)


def clean(text: str) -> str:
    """One line, no colours, no secrets."""
    return " ".join(redact(strip_ansi(text)).split())


def excerpt(text: str, limit: int = 2000) -> str:
    """The head and the tail of ``text`` when it is longer than ``limit``. Redact before cutting: a cut must never leave
    a readable half of a secret."""
    if len(text) <= limit:
        return text
    half = max(limit // 2, 1)
    return f"{text[:half]}\n[... {len(text) - 2 * half} characters cut ...]\n{text[-half:]}"


def last_line(text: str) -> str:
    lines = [line for line in strip_ansi(text).strip().splitlines() if line.strip()]
    return redact(lines[-1].strip()) if lines else ""


# --------------------------------------------------------------------------------------------------------------
# Steps, checks and results
# --------------------------------------------------------------------------------------------------------------


@dataclass
class Step:
    """One command the harness ran, with what it printed."""

    label: str
    command: Any  # a list of arguments, or a text
    exit_code: int | None
    duration_s: float = 0.0
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False
    error: str = ""  # the harness could not run the command at all

    @property
    def ok(self) -> bool:
        return self.exit_code == 0 and not self.timed_out and not self.error

    def command_text(self) -> str:
        if isinstance(self.command, (list, tuple)):
            return " ".join(str(a) for a in self.command)
        return str(self.command)

    def to_dict(self, limit: int = 1500) -> dict:
        # Redact first, cut second: a cut can never leave a readable half of a secret.
        return {
            "label": redact(self.label),
            "command": redact(self.command_text()),
            "exit_code": self.exit_code,
            "duration_s": round(self.duration_s, 3),
            "timed_out": self.timed_out,
            "error": redact(self.error),
            "stdout_excerpt": excerpt(redact(strip_ansi(self.stdout)), limit),
            "stderr_excerpt": excerpt(redact(strip_ansi(self.stderr)), limit),
        }


@dataclass
class Check:
    name: str
    status: str
    reason: str = ""
    duration_s: float = 0.0
    timings: dict[str, float] = field(default_factory=dict)
    evidence: dict[str, Any] = field(default_factory=dict)
    steps: list[Step] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "name": redact(self.name),
            "status": self.status,
            "reason": redact(self.reason),
            "duration_s": round(self.duration_s, 3),
            "timings": {k: round(v, 3) for k, v in self.timings.items()},
            "evidence": redact_object(self.evidence),
            "steps": [s.to_dict() for s in self.steps],
        }


class CheckScope:
    """``with result.check("name") as c:`` runs a check. Leaving the block normally passes it; ``Skipped``, ``Manual``
    and ``CheckFailed`` (or any other exception, which is a harness or product bug) set the status."""

    def __init__(self, result: "Result", name: str):
        self._result = result
        self.name = name
        self.timings: dict[str, float] = {}
        self.evidence: dict[str, Any] = {}
        self.steps: list[Step] = []
        self._t0 = 0.0

    def __enter__(self) -> "CheckScope":
        self._t0 = time.monotonic()
        self._result._active = self
        return self

    def timing(self, name: str, seconds: float) -> None:
        self.timings[name] = seconds

    def require(self, condition: object, message: str) -> None:
        if not condition:
            raise CheckFailed(message)

    def needs(self, *names: str) -> None:
        """Declares that this check only makes sense when the named earlier checks passed; otherwise it is skipped,
        naming the one that did not pass."""
        for name in names:
            dep = next((c for c in self._result.checks if c.name == name), None)
            if dep is None:
                raise CheckFailed(f"harness bug: unknown dependency {name!r}")
            if dep.status == PASS:
                continue
            if dep.status == FAIL:
                raise Skipped(f"not run: '{name}' failed")
            raise Skipped(f"not run: '{name}' is {dep.status}")

    def __exit__(self, exc_type, exc, tb) -> bool:
        status, reason = PASS, ""
        swallow = True
        if exc_type is None:
            pass
        elif issubclass(exc_type, Skipped):
            status, reason = SKIP, exc.reason
        elif issubclass(exc_type, Manual):
            status, reason = MANUAL, exc.reason
        elif issubclass(exc_type, CheckFailed):
            status, reason = FAIL, exc.reason
        elif issubclass(exc_type, Exception):
            status, reason = FAIL, f"{exc_type.__name__}: {exc}"
        else:
            # KeyboardInterrupt, SystemExit: record what we know and let it propagate.
            status, reason = FAIL, f"interrupted ({exc_type.__name__})"
            swallow = False
        self._result._active = None
        self._result.checks.append(
            Check(
                name=self.name,
                status=status,
                reason=reason,
                duration_s=time.monotonic() - self._t0,
                timings=self.timings,
                evidence=self.evidence,
                steps=self.steps,
            )
        )
        return swallow


def now_utc() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


class Result:
    """The outcome of one criterion: its checks, the commands behind them and the timings."""

    def __init__(self, id: str, title: str):
        self.id = id
        self.title = title
        self.checks: list[Check] = []
        self.loose_steps: list[Step] = []  # commands run outside any check
        self.started_at = now_utc()
        self.finished_at = ""
        self._t0 = time.monotonic()
        self.duration_s = 0.0
        self._active: CheckScope | None = None

    def check(self, name: str) -> CheckScope:
        return CheckScope(self, name)

    def add_check(self, name: str, status: str, reason: str = "", **fields: Any) -> Check:
        if status not in _SEVERITY:
            raise ValueError(f"unknown status {status!r}")
        if status != PASS and not reason:
            raise ValueError(f"a {status} check needs a reason")
        chk = Check(name=name, status=status, reason=reason, **fields)
        self.checks.append(chk)
        return chk

    def record_step(self, step: Step) -> None:
        (self._active.steps if self._active is not None else self.loose_steps).append(step)

    def finish(self) -> "Result":
        self.finished_at = now_utc()
        self.duration_s = time.monotonic() - self._t0
        return self

    @property
    def status(self) -> str:
        return aggregate(c.status for c in self.checks)

    @property
    def reason(self) -> str:
        return "; ".join(f"{c.name}: {c.reason}" for c in self.checks if c.status != PASS and c.reason)

    def counts(self) -> dict[str, int]:
        out = {s: 0 for s in STATUSES}
        for c in self.checks:
            out[c.status] += 1
        return out

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "title": self.title,
            "status": self.status,
            "reason": redact(self.reason),
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_s": round(self.duration_s, 3),
            "check_counts": self.counts(),
            "checks": [c.to_dict() for c in self.checks],
            "other_steps": [s.to_dict() for s in self.loose_steps],
        }


def summarize(results: Iterable[Result]) -> dict[str, int]:
    out = {s: 0 for s in STATUSES}
    for r in results:
        out[r.status] += 1
    return out


def exit_code(results: Iterable[Result], strict: bool) -> int:
    """0 unless a criterion failed. With ``strict`` (the release gate) anything but an all-pass is 1."""
    results = list(results)
    counts = summarize(results)
    if counts[FAIL]:
        return 1
    if strict and (counts[SKIP] or counts[MANUAL] or not counts[PASS]):
        return 1
    return 0


def to_json(obj: Any) -> str:
    return json.dumps(obj, indent=2, sort_keys=True) + "\n"
