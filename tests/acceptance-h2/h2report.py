# SPDX-License-Identifier: Apache-2.0
"""Builds and writes the evidence report of a run: ``report.json`` (for machines) and ``report.md`` (for people).

A report may be attached to the public release PR, so before anything is written:

* secrets (``p2pc_sk_``, ``p2pc_join_``, ``p2pc_pair_``, ``p2pc_inv_`` and every literal the run registered) become
  ``<redacted>``, and a report that still holds one is refused;
* this machine's paths become ``<repo>``, ``<tmp>`` and ``~``;
* IP addresses other than loopback and the documentation ranges become ``<address>``, and e-mail addresses
  ``<email>``.
"""

from __future__ import annotations

import ipaddress
import json
import platform
import re
from pathlib import Path
from typing import Any, Iterable

import h2core

SCHEMA = 1
TITLE = "P2PC H2 beta acceptance report"

_IPV4_RE = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")
_IPV6_RE = re.compile(r"(?<![\w:.])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![\w:])")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
_DOC_NETS = tuple(
    ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
)


def _address(m: re.Match) -> str:
    token = m.group(0)
    try:
        ip = ipaddress.ip_address(token)
    except ValueError:
        return token
    if ip.is_loopback or ip.is_unspecified or any(ip in net for net in _DOC_NETS):
        return token
    return "<address>"


def scrub(text: str) -> str:
    """Secrets, this machine's paths, its addresses and e-mail addresses out of ``text``."""
    text = h2core.redact(text)
    home = str(Path.home())
    if len(home) > 1:
        text = text.replace(home, "~")
    text = _IPV4_RE.sub(_address, text)
    text = _IPV6_RE.sub(_address, text)
    return _EMAIL_RE.sub("<email>", text)


def scrub_object(obj: Any) -> Any:
    if isinstance(obj, str):
        return scrub(obj)
    if isinstance(obj, dict):
        return {scrub(k) if isinstance(k, str) else k: scrub_object(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [scrub_object(v) for v in obj]
    return obj


def _order(criterion: dict) -> int:
    ident = str(criterion.get("id", ""))
    if ident.startswith("AC-H2-"):
        try:
            return int(ident.rsplit("-", 1)[1])
        except ValueError:
            return 10_000
    return 1_000


def build_report(
    results: Iterable[h2core.Result],
    *,
    run_id: str,
    started_at: str,
    finished_at: str,
    git_commit: str,
    strict: bool,
    interrupted: bool = False,
    options: dict | None = None,
) -> dict:
    results = list(results)
    criteria = sorted((r.to_dict() for r in results), key=_order)
    counts = h2core.summarize(results)
    report = {
        "schema": SCHEMA,
        "run": {
            "id": run_id,
            "started_at": started_at,
            "finished_at": finished_at,
            "git_commit": git_commit,
            "strict": strict,
            "interrupted": interrupted,
            "python": platform.python_version(),
            "options": options or {},
        },
        "summary": {
            "counts": counts,
            "criteria_run": len(results),
            # Only an all-pass run is acceptance evidence: skip and manual never count as pass.
            "accepted": bool(results) and counts[h2core.PASS] == len(results) and not interrupted,
        },
        "criteria": criteria,
    }
    return scrub_object(report)


def _cell(text: Any) -> str:
    return " ".join(str(text).split()).replace("|", "\\|")


def _fence(text: str) -> str:
    """A fenced block that survives backticks inside the text."""
    longest = max((len(m.group(0)) for m in re.finditer(r"`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}\n{text}\n{fence}"


def _counts_line(counts: dict[str, int]) -> str:
    return ", ".join(f"{counts[s]} {s}" for s in h2core.STATUSES)


def _exit_text(step: dict) -> str:
    if step.get("error"):
        return f"did not run ({step['error']})"
    if step.get("timed_out"):
        return "timed out"
    return f"exit {step['exit_code']}"


def render_markdown(report: dict) -> str:
    run = report["run"]
    summary = report["summary"]
    out: list[str] = [f"# {TITLE}", ""]
    out += [
        f"- Run: `{run['id']}` ({run['started_at']} to {run['finished_at']})",
        f"- Commit: `{run['git_commit']}`; Python {run['python']}",
        f"- Options: `{_cell(json.dumps(run.get('options', {}), sort_keys=True))}`",
        f"- Result: **{_counts_line(summary['counts'])}**" + (" (interrupted)" if run.get("interrupted") else ""),
        "- Verdict: "
        + (
            "**all criteria passed**"
            if summary["accepted"]
            else "**not accepted** (failed, skipped or manual criteria remain; only `pass` counts)"
        ),
        "",
        "| ID | Criterion | Status | Detail |",
        "|---|---|---|---|",
    ]
    for c in report["criteria"]:
        out.append(f"| {c['id']} | {_cell(c['title'])} | {c['status']} | {_cell(c['reason'] or 'all checks passed')} |")
    for c in report["criteria"]:
        out += ["", f"## {c['id']} · {c['title']}: {c['status']}", "", f"Duration {c['duration_s']} s.", ""]
        out += ["| Check | Status | Time (s) | Detail |", "|---|---|---|---|"]
        for chk in c["checks"]:
            out.append(f"| {_cell(chk['name'])} | {chk['status']} | {chk['duration_s']} | {_cell(chk['reason'])} |")
        for chk in c["checks"]:
            if not (chk["steps"] or chk["timings"] or chk["evidence"]):
                continue
            out += ["", f"### {chk['name']}", ""]
            if chk["timings"]:
                out.append("Timings: " + ", ".join(f"{k} = {v} s" for k, v in chk["timings"].items()))
            if chk["evidence"]:
                out.append("Evidence: " + _cell(json.dumps(chk["evidence"], sort_keys=True)))
            for step in chk["steps"]:
                if out[-1] != "":
                    out.append("")
                out.append(f"- `{_cell(step['command'])}`: {_exit_text(step)} ({step['duration_s']} s)")
                for name in ("stdout_excerpt", "stderr_excerpt"):
                    text = step[name].strip()
                    if text:
                        out += ["", f"  {name.split('_')[0]}:", "", _fence(h2core.excerpt(text, 800))]
        if c["other_steps"]:
            out += ["", "Other commands:"]
            for step in c["other_steps"]:
                out.append(f"- `{_cell(step['command'])}`: {_exit_text(step)}")
    return scrub("\n".join(out) + "\n")


def new_run_dir(base_dir: Path, run_id: str) -> Path:
    """Creates ``<base_dir>/<run_id>`` (or ``<run_id>-2``… when it exists): one directory per run, never reused."""
    base_dir = Path(base_dir)
    base_dir.mkdir(parents=True, exist_ok=True)
    out = base_dir / run_id
    n = 1
    while True:
        try:
            out.mkdir()
            return out
        except FileExistsError:
            n += 1
            out = base_dir / f"{run_id}-{n}"


def _render_files(report: dict, redact: bool) -> tuple[str, str]:
    if redact:
        report = scrub_object(report)
    json_text = h2core.to_json(report)
    md_text = render_markdown(report)
    for text in (json_text, md_text):
        if h2core.contains_secret(text):
            raise RuntimeError("refusing to write a report that still contains a secret")
    return json_text, md_text


def write_into(run_dir: Path, report: dict, *, redact: bool = True) -> Path:
    """Writes ``report.json`` and ``report.md`` into an existing run directory. Nothing is written if the report holds
    a secret."""
    json_text, md_text = _render_files(report, redact)
    run_dir = Path(run_dir)
    (run_dir / "report.json").write_text(json_text, encoding="utf-8")
    (run_dir / "report.md").write_text(md_text, encoding="utf-8")
    return run_dir
