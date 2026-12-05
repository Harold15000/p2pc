# SPDX-License-Identifier: Apache-2.0
"""AC-H2-11: every SI-H2 test and every H1 SI test passes; the deployed web app sends the headers of §9.5; an internal
pentest finds no critical issue.

The harness runs the three suites once (``h2si.run_suites``: the root workspace's ``cargo test``, the desktop app's,
and the web app's vitest and sink lint when ``apps/web/node_modules`` exists) and gives one check per invariant:

* SI-H2-1 to SI-H2-22, from spec H2 §15.1: the tests that cite the row (``SI-H2-<n>`` in a Rust test's name, doc
  comment or body, or in a web test's title) must exist and pass. An ``#[ignore]``d test (real Podman) makes the row a
  skip with the command that runs it on a test node (``--include-ignored``), never a pass.
* SI-1 to SI-13, from spec H1 §8.1: the tests the H1 suite's AC-11 expects (its patterns, imported from
  ``tests/acceptance``), the ``si<n>_`` naming convention and citations, in the root workspace's run.

``--web-url`` runs ``check-headers.sh`` against the deployed web app, with each ``--relay`` that its CSP must allow
(``n0`` as n0's relay origin, ``https://*.relay.n0.iroh.link``); a CSP that allows no relay fails. Without
``--web-url`` the check is a skip. The pentest is the manual protocol.
"""

from __future__ import annotations

import sys
from pathlib import Path
from urllib.parse import urlsplit

import h2core
import h2si
from h2manual import Measure, Protocol

ID = "AC-H2-11"
TITLE = "Security invariants, headers and pentest"
SPEC = (
    "Every SI-H2 test and every H1 SI test passes; the deployed web app returns the §9.5 headers (a `curl` script); "
    "an internal pentest of pairing, invites, the device protocol, the web app and port forwarding finds no critical "
    "issue."
)
HOW = "**Scripted** + manual pentest."
AUTOMATED = (
    "the root workspace's, the desktop app's and the web app's test suites run once (cargo test, vitest and the sink "
    "lint)",
    "each of SI-H2-1 to SI-H2-22: the tests that cite it exist and pass",
    "each of H1's SI-1 to SI-13: the tests the H1 suite's AC-11 expects exist and pass",
    "with --web-url: check-headers.sh finds every header of §9.5 on the deployed web app, with a CSP that allows at "
    "least one relay and every --relay (n0: n0's public relays)",
)

HERE = Path(__file__).resolve().parent
SPEC_H2 = "docs/specs/H2-desktop-app.md"
SPEC_H1 = "docs/specs/H1-personal-cloud.md"
SUITES = "the test suites ran (root workspace, desktop app, web app)"
HEADERS = "the deployed web app sends the headers of §9.5 (check-headers.sh)"
# The origin that the web build's CSP allows for n0's public relays (DEFAULT_WEB_RELAYS in apps/web/build/csp.ts).
N0_RELAYS = "https://*.relay.n0.iroh.link"

CRITICAL = (
    "Critical means: from outside the owner's paired devices and admin keys, a way to run code on a PC, to read or "
    "change the cloud's data, to pair a device or get a PC work without the owner's approval, to reach a service port "
    "other than through the bridge, or to run script in the web app."
)

PROTOCOLS = (
    Protocol(
        key="internal-pentest",
        title="Internal pentest of pairing, invites, the device protocol, the web app and port forwarding",
        lab=(
            "the lab of §16: the hub PC, a joined PC and both phones, on a release candidate",
            "a tester who did not write the code under test, with SECURITY.md and spec H2 §15",
        ),
        steps=(
            "Pairing: pairing tickets and links (expiry after 10 minutes, a second use, a ticket of another hub, a "
            "changed scope or cap), the device key, and the pairing page.",
            "Invites: join requests (approval phrase, a request nobody approved, a second token for one request), the "
            "invite text (with and without \"Pre-approve\"), and a node enrolled with a `nodes:join` device's token.",
            "The device protocol: scopes and caps of a device, revocation during open streams, the limits on streams "
            "and request sizes, and a device that is not paired.",
            "The web app: the headers of §9.5 (run check-headers.sh), script injection through every text the hub "
            "returns (job names, labels, logs, transcripts), Trusted Types, the service worker and the app's "
            "verification of the deployed build (§9.6).",
            "Port forwarding: `p2pc service connect` with other ports and other accounts' jobs, the ingress bridge, "
            "and the service ports from the distro, the Windows host and the LAN (AC-H2-6).",
            "Write what was tried and what happened in a report next to the sheet, without secrets or the lab's "
            "addresses. Report each finding through GitHub's private vulnerability reporting (SECURITY.md).",
        ),
        measures=(
            Measure("critical_findings", "Critical findings (see the notes)", "count", max=0),
            Measure("other_findings", "Other findings, each reported", "count"),
            Measure("report", "The pentest report, a file next to the sheet", "file"),
        ),
        notes=(CRITICAL,),
    ),
)


def _rows(ctx, spec: str, prefix: str) -> list[str]:
    text = (Path(ctx.repo) / spec).read_text(encoding="utf-8")
    rows = h2si.spec_rows(text, prefix)
    if not rows:
        raise h2core.CheckFailed(f"no {prefix}<n> rows in {spec}")
    return rows


def _add_verdict(res: h2core.Result, name: str, verdict: h2si.Verdict) -> None:
    with res.check(name) as c:
        c.evidence.update(verdict.evidence)
        if verdict.status == h2core.FAIL:
            raise h2core.CheckFailed(verdict.reason)
        if verdict.status != h2core.PASS:
            raise h2core.Skipped(verdict.reason)


def _suites_check(res: h2core.Result, ctx) -> h2si.Suites:
    """Runs the suites inside this check, so that the cargo and npm steps are recorded with it."""
    with res.check(SUITES) as c:
        suites = h2si.run_suites(ctx)
        for label, run in (("root", suites.root), ("desktop", suites.desktop)):
            if run is not None:
                counts: dict[str, int] = {}
                for r in run.results:
                    counts[r.status] = counts.get(r.status, 0) + 1
                c.evidence[label] = {"binaries": len(run.binaries), "results": counts, "errors": run.errors[:5]}
        if suites.web is not None:
            c.evidence["web"] = {"tests": len(suites.web), "lint_ok": suites.web_lint_ok}
        errors = [e for run in (suites.root, suites.desktop) if run is not None for e in run.errors]
        c.require(not errors, "; ".join(errors[:3]))
        missing = [why for run, why in ((suites.root, suites.root_skip), (suites.desktop, suites.desktop_skip)) if run is None]
        if suites.web is None:
            missing.append(suites.web_skip)
        if missing:
            raise h2core.Skipped("; ".join(dict.fromkeys(missing)))
    return h2si.run_suites(ctx)  # the same object: run_suites runs once per harness run


def _headers_check(res: h2core.Result, ctx) -> None:
    with res.check(HEADERS) as c:
        url = ctx.options.web_url
        if not url:
            raise h2core.Skipped(
                "pass --web-url https://<the deployed web app>, and --relay for each relay its CSP must allow"
            )
        parts = urlsplit(url)
        origin = f"{parts.scheme}://{parts.netloc}"
        relays = list(dict.fromkeys(N0_RELAYS if r == "n0" else r.rstrip("/") for r in ctx.options.relays))
        argv = ["bash", str(HERE / "check-headers.sh"), *[a for r in relays for a in ("--relay", r)], origin]
        step = ctx.exec(argv, label="check-headers.sh", timeout=180)
        c.evidence["output"] = [line for line in step.stdout.splitlines() if line.strip()][:40]
        if step.error or step.timed_out or step.exit_code == 2:
            raise h2core.CheckFailed(
                f"check-headers.sh could not check {origin}: {h2core.last_line(step.stderr) or step.error or 'timed out'}"
            )
        problems = [line for line in step.stdout.splitlines() if line.startswith("FAIL")]
        c.require(step.exit_code == 0, "; ".join(problems[:5]) or f"check-headers.sh exited with {step.exit_code}")


def run(ctx) -> h2core.Result:
    res = ctx.begin(ID, TITLE)
    suites = _suites_check(res, ctx)
    inv = h2si.cached_inventory(ctx)
    try:
        h2_rows = _rows(ctx, SPEC_H2, "SI-H2-")
        h1_rows = _rows(ctx, SPEC_H1, "SI-")
        patterns = h2si.h1_patterns(ctx.repo)
    except (OSError, h2core.CheckFailed, ImportError) as e:
        res.add_check("the invariants of the specs", h2core.FAIL, f"cannot read the invariants: {e}")
        h2_rows, h1_rows, patterns = [], [], {}
    for row in h2_rows:
        _add_verdict(res, f"{row}: its tests pass", h2si.judge_row(row, inv, suites))
    for row in h1_rows:
        _add_verdict(res, f"{row} (H1): its tests pass", h2si.judge_h1_row(row, inv, suites, patterns.get(row, ())))
    _headers_check(res, ctx)
    ctx.add_manual(res, sys.modules[__name__])
    return res
