# SPDX-License-Identifier: Apache-2.0
"""The command line of the H2 acceptance harness (``run.py`` is its entry point).

    tests/acceptance-h2/run.py                       # every criterion, on this Linux machine
    tests/acceptance-h2/run.py --only AC-H2-7        # one criterion
    tests/acceptance-h2/run.py --sheet results.json  # with the manual results recorded so far
    tests/acceptance-h2/run.py --list                # what the harness checks and what needs a person

Exit code: 0 when no criterion failed (``skip`` and ``manual`` are reported, not failures); 1 when one failed or, with
``--strict`` (the release gate), when any criterion is not ``pass``; 2 for a usage or sheet error; 130 when
interrupted (the partial report is still written).
"""

from __future__ import annotations

import argparse
import re
import shlex
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Callable
from urllib.parse import urlsplit

import h2context
import h2core
import h2criteria
import h2manual
import h2report

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="run.py",
        description="Run the P2PC H2 beta acceptance criteria (spec H2 §16) and write an evidence report.",
    )
    p.add_argument("--only", help="comma-separated criteria, for example AC-H2-7,AC-H2-11,E11-2b (default: all)")
    p.add_argument("--list", action="store_true", help="print what the harness checks and what needs a person")
    p.add_argument("--strict", action="store_true", help="release gate: exit 1 unless every criterion is pass")
    p.add_argument("--report-dir", type=Path, help="where reports go (default: target/acceptance-h2/ of the checkout)")
    p.add_argument("--repo", type=Path, default=REPO_ROOT, help="the p2pc checkout (default: this one)")
    p.add_argument("--bin-dir", type=Path, help="the built binaries (default: target/debug/ of the checkout)")
    p.add_argument("--sheet", type=Path, help="the manual result sheet (record.py writes it)")
    p.add_argument(
        "--relay",
        action="append",
        default=[],
        metavar="URL",
        help="AC-H2-13: a relay to check reachability through (an https URL, or n0 for n0's public relays); repeatable",
    )
    p.add_argument("--web-url", help="AC-H2-11: the deployed web app's origin, for the §9.5 header check")
    p.add_argument("--h1-machines", type=Path, help="AC-H2-12: the H1 harness's machines file, to run AC-1 to AC-12")
    p.add_argument("--h1-cli", type=Path, help="AC-H2-12: the p2pc CLI of the v0.1 release, to run against the H2 hub")
    p.add_argument(
        "--h1-sdk", type=Path, help="AC-H2-12: the sdk/python folder of the v0.1 release (run with uv), against the H2 hub"
    )
    p.add_argument(
        "--kvm-agent",
        metavar="COMMAND",
        help="AC-H2-15: the command that runs p2pc-agent on this machine, a native Linux node with hardware "
        "virtualization, as the agent's user (for example 'sudo -n runuser -u p2pc -- /usr/local/bin/p2pc-agent'); "
        "the harness then turns the node's kvm on, off and on again and runs jobs through the hub of P2PC_SERVER",
    )
    p.add_argument(
        "--live-node",
        metavar="NODE_ID",
        help="AC-H2-17: the ID (node_…) of a native Linux test node that is idle and in available mode; with "
        "--live-node-shell the harness holds half of its offered memory in a balloon and watches the offer and two "
        "jobs through the hub of P2PC_SERVER",
    )
    p.add_argument(
        "--live-node-shell",
        metavar="COMMAND",
        help="AC-H2-17: the command that runs a command line on the node of --live-node, for example the lab's SSH "
        "('ssh -o BatchMode=yes lab-node'); the balloon is a python3 one-liner run through it, outside P2PC",
    )
    p.add_argument(
        "--no-cargo", action="store_true", help="do not run the workspace's tests (AC-H2-11 and the criteria that use them)"
    )
    p.add_argument(
        "--include-ignored",
        action="store_true",
        help="also run the #[ignore]d tests (real Podman): only on a test node that has it",
    )
    return p


def _git_describe(repo: Path) -> str:
    try:
        cp = subprocess.run(
            ["git", "-C", str(repo), "describe", "--always", "--dirty", "--abbrev=12"],
            capture_output=True,
            text=True,
            timeout=10,
            stdin=subprocess.DEVNULL,
        )
        return cp.stdout.strip() or "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def _check_relay(value: str) -> str | None:
    if value == "n0":
        return None
    parts = urlsplit(value)
    if parts.scheme != "https" or not parts.hostname or parts.path not in ("", "/") or parts.query or parts.fragment:
        return f"--relay {value!r}: an https URL with no path (as in [iroh] relays), or n0"
    return None


_NODE_ID_RE = re.compile(r"node_[0-9A-HJKMNP-TV-Z]{26}")


def _split_command(value: str) -> list[str] | None:
    """``--kvm-agent`` or ``--live-node-shell`` as an argv (it is never run through a shell here), or None when it
    is not a command."""
    try:
        return shlex.split(value) or None
    except ValueError:
        return None


def _check_web_url(value: str) -> str | None:
    parts = urlsplit(value)
    if parts.scheme not in ("https", "http") or not parts.hostname:
        return f"--web-url {value!r}: an http(s) URL"
    return None


def _failure_result(mod, partial: h2core.Result | None, reason: str) -> h2core.Result:
    res = partial if partial is not None and partial.id == mod.ID else h2core.Result(mod.ID, mod.TITLE)
    res.add_check("script", h2core.FAIL, reason)
    return res


def _progress(res: h2core.Result) -> str:
    counts = res.counts()
    detail = ", ".join(f"{counts[s]} {s}" for s in h2core.STATUSES if counts[s])
    line = f"{res.id:9} {res.status.upper():7} {res.title} ({detail})"
    if res.status != h2core.PASS and res.reason:
        line += "\n          " + h2report.scrub(res.reason)[:300]
    return line


def _run_all(ctx: h2context.Context, selected: list, results: list[h2core.Result]) -> bool:
    """Runs each criterion in turn, appending to ``results``. Returns True when interrupted by Ctrl-C."""
    for mod in selected:
        ctx.result = None
        try:
            res = mod.run(ctx)
            if not isinstance(res, h2core.Result):
                res = _failure_result(mod, ctx.result, f"harness bug: run() returned {type(res).__name__}, not a Result")
        except KeyboardInterrupt:
            print(f"{mod.ID:9} interrupted", file=sys.stderr)
            if ctx.result is not None and ctx.result.id == mod.ID:
                results.append(ctx.result.finish())
            return True
        except Exception as e:  # a script bug must not stop the other criteria
            res = _failure_result(mod, ctx.result, f"{type(e).__name__}: {h2core.clean(str(e))}")
        results.append(res.finish())
        print(_progress(res), file=sys.stderr)
    return False


def main(argv: list[str] | None = None, *, loader: Callable[[], list] = h2criteria.load_all) -> int:
    parser = _parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as e:
        return int(e.code or 0)

    mods = loader()
    if args.list:
        print(h2criteria.status_table(mods))
        return 0

    problems = [p for p in (_check_relay(r) for r in args.relay) if p]
    if args.web_url and (p := _check_web_url(args.web_url)):
        problems.append(p)
    kvm_agent = None
    if args.kvm_agent is not None:
        kvm_agent = _split_command(args.kvm_agent)
        if kvm_agent is None:
            problems.append("--kvm-agent: a command, for example 'sudo -n runuser -u p2pc -- /usr/local/bin/p2pc-agent'")
    live_node_shell = None
    if (args.live_node is None) != (args.live_node_shell is None):
        problems.append("--live-node and --live-node-shell go together: the node's ID and the command that reaches it")
    elif args.live_node is not None:
        if not _NODE_ID_RE.fullmatch(args.live_node):
            problems.append("--live-node: the node's ID (node_…), as `p2pc machines` prints it")
        live_node_shell = _split_command(args.live_node_shell)
        if live_node_shell is None:
            problems.append("--live-node-shell: a command, for example 'ssh -o BatchMode=yes lab-node' (see --live-node)")
    ids = [m.ID for m in mods]
    selected = mods
    if args.only is not None:
        try:
            wanted = h2criteria.parse_only(args.only, ids)
            selected = [m for m in mods if m.ID in wanted]
        except ValueError as e:
            problems.append(str(e))
    sheet = None
    if args.sheet is not None:
        try:
            sheet = h2manual.load_sheet(args.sheet, mods)
        except h2manual.SheetError as e:
            problems += [f"--sheet: {p}" for p in e.problems]
    if problems:
        for p in problems:
            print(f"error: {h2core.redact(p)}", file=sys.stderr)
        return 2

    repo = Path(args.repo).resolve()
    options = h2context.Options(
        repo=repo,
        bin_dir=Path(args.bin_dir).resolve() if args.bin_dir else repo / "target" / "debug",
        sheet=sheet,
        relays=list(args.relay),
        web_url=args.web_url,
        h1_machines=args.h1_machines,
        h1_cli=args.h1_cli,
        h1_sdk=args.h1_sdk,
        kvm_agent=kvm_agent,
        live_node=args.live_node,
        live_node_shell=live_node_shell,
        cargo=not args.no_cargo,
        include_ignored=args.include_ignored,
    )
    run_id = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    run_dir = h2report.new_run_dir(args.report_dir or repo / "target" / "acceptance-h2", run_id)
    ctx = h2context.Context(options, run_dir)
    started = h2core.now_utc()
    results: list[h2core.Result] = []
    interrupted = False
    try:
        interrupted = _run_all(ctx, selected, results)
    finally:
        ctx.close()
    report_options = {
        "only": [m.ID for m in selected] if args.only is not None else "all",
        "sheet": {"name": sheet.name, "sha256": sheet.sha256} if sheet else None,
        "relays": list(args.relay),
        "web_url": args.web_url,
        "h1_machines": args.h1_machines.name if args.h1_machines else None,
        "h1_cli": bool(args.h1_cli),
        "h1_sdk": bool(args.h1_sdk),
        "kvm_agent": bool(kvm_agent),
        "live_node": bool(live_node_shell),
        "cargo": options.cargo,
        "include_ignored": options.include_ignored,
    }
    rep = h2report.build_report(
        results,
        run_id=run_dir.name,
        started_at=started,
        finished_at=h2core.now_utc(),
        git_commit=_git_describe(repo),
        strict=args.strict,
        interrupted=interrupted,
        options=report_options,
    )
    out = h2report.write_into(run_dir, rep)
    counts = rep["summary"]["counts"]
    print(f"summary: {', '.join(f'{counts[s]} {s}' for s in h2core.STATUSES)}", file=sys.stderr)
    print(f"report: {h2report.scrub(str(out))}")
    if interrupted:
        return 130
    return h2core.exit_code(results, strict=args.strict)
