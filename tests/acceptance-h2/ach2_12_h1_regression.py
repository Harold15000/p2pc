# SPDX-License-Identifier: Apache-2.0
"""AC-H2-12: the H1 acceptance suite passes against an H2 hub, and the v0.1 CLI, SDK and MCP work unchanged against it.

Four checks, each with its own input (a skip names the option it needs):

* ``--h1-machines``: runs the H1 harness (``tests/acceptance/run.py``) with that machines file and this checkout, whose
  hub is the H2 hub. Every one of AC-1 to AC-12 must be ``pass``; ``fail`` and ``blocked`` fail this check, ``skip`` makes
  it a skip.
* ``--h1-cli``: the ``p2pc`` binary of the v0.1 release against a hub of this checkout on loopback: every command of
  v0.1 that needs no node (whoami, machines, estimate, run, status, jobs, logs, cancel, keys, join tokens, usage,
  audit) must exit 0 and print what v0.1 printed.
* ``--h1-cli`` again: its ``p2pc mcp`` with a capped key, over stdio: the seven v0.1 tools, then machines, estimate,
  run, status and cancel.
* ``--h1-sdk``: the v0.1 ``sdk/python`` folder, run with ``uv`` (its own lock file), against the same hub: nodes,
  estimate, jobs (create, get, list, cancel), keys and join tokens.

The hub on loopback has no node (an agent cannot reach it without a relay, see AC-H2-2), so the v0.1 clients never
read an H2 node object there; the H1 suite's run on the lab does, with this checkout's clients.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import h2core
import h2local

ID = "AC-H2-12"
TITLE = "H1 regression"
SPEC = (
    "H1 regression: the H1 acceptance suite (AC-1 to AC-12) passes against an H2 hub, and the v0.1 CLI, SDK and MCP "
    "work unchanged against it."
)
HOW = "**Scripted**."
AUTOMATED = (
    "with --h1-machines: the H1 harness (tests/acceptance/run.py) passes AC-1 to AC-12 with this checkout's hub",
    "with --h1-cli: every command of the v0.1 CLI that needs no node works against a hub of this checkout on loopback",
    "with --h1-cli: the v0.1 CLI's MCP server lists its seven tools and runs machines, estimate, run, status and cancel",
    "with --h1-sdk: the v0.1 Python SDK lists nodes, estimates, creates, reads, lists and cancels a job, and lists keys "
    "and join tokens",
)
PROTOCOLS: tuple = ()

H1_SUITE = "the H1 acceptance suite (AC-1 to AC-12) passes against this checkout's hub"
V01_CLI = "the v0.1 CLI works unchanged against an H2 hub"
V01_MCP = "the v0.1 MCP server works unchanged against an H2 hub"
V01_SDK = "the v0.1 Python SDK works unchanged against an H2 hub"

H1_IDS = tuple(f"AC-{n}" for n in range(1, 13))
H1_TIMEOUT_S = 6 * 3600
IMAGE = "docker.io/library/alpine:3.20"
MCP_TOOLS = {"p2pc_estimate", "p2pc_run", "p2pc_status", "p2pc_logs", "p2pc_results", "p2pc_cancel", "p2pc_machines"}
CAPPED_SCOPES = ["jobs:write", "jobs:read", "nodes:read"]

# Run by the v0.1 SDK's own environment (`uv run --project <sdk> --frozen --no-dev python -I <this file>`): one JSON line.
SDK_SCRIPT = r'''
import json
import p2pc

IMAGE = "docker.io/library/alpine:3.20"
steps = []


def step(name, fn):
    try:
        value = fn()
    except Exception as e:  # every failure is a finding: report it and go on
        steps.append({"step": name, "ok": False, "error": f"{type(e).__name__}: {e}"[:600]})
        return None
    steps.append({"step": name, "ok": True})
    return value


with p2pc.Client() as client:
    step("nodes.list", lambda: client.nodes.list())
    step("estimate", lambda: client.estimate(IMAGE, ["echo", "hello"]))
    job = step("jobs.create", lambda: client.jobs.create(IMAGE, ["echo", "hello"], name="h2-regression-sdk"))
    if job is not None:
        got = step("jobs.get", lambda: client.jobs.get(job.id))
        listed = step("jobs.list", lambda: [j.id for j in client.jobs.list()])
        if listed is not None and job.id not in listed:
            steps.append({"step": "jobs.list has the job", "ok": False, "error": "the new job is not listed"})
        cancelled = step("jobs.cancel", lambda: client.jobs.cancel(job.id))
        if cancelled is not None and str(getattr(cancelled.status, "value", cancelled.status)) != "cancelled":
            steps.append({"step": "jobs.cancel status", "ok": False, "error": f"status {cancelled.status}"})
    step("keys.list", lambda: client.keys.list())
    step("join_tokens.list", lambda: client.join_tokens.list())
print(json.dumps({"version": getattr(p2pc, "__version__", None), "steps": steps}))
'''


# -- the H1 suite ---------------------------------------------------------------------------------------------------


def _h1_report(stdout: str) -> Path | None:
    for line in reversed(stdout.splitlines()):
        if line.startswith("report: "):
            return Path(line[len("report: ") :].strip())
    return None


def _h1_suite(res: h2core.Result, ctx) -> None:
    with res.check(H1_SUITE) as c:
        machines = ctx.options.h1_machines
        if machines is None:
            raise h2core.Skipped(
                "pass --h1-machines <the H1 harness's machines file> whose server runs this checkout's hub "
                "(tests/acceptance/machines.example.toml)"
            )
        repo = Path(ctx.repo)
        out = Path(ctx.run_dir) / "h1-suite" if ctx.run_dir else ctx.temp_dir("p2pc-h2-h1-suite-")
        argv = [
            sys.executable,
            repo / "tests" / "acceptance" / "run.py",
            "--machines",
            machines,
            "--report-dir",
            out,
            "--repo",
            repo,
        ]
        step = ctx.exec(argv, label="the H1 harness (tests/acceptance/run.py)", timeout=H1_TIMEOUT_S, cwd=repo)
        report_dir = _h1_report(step.stdout)
        c.require(report_dir is not None, f"the H1 harness wrote no report: {h2core.last_line(step.stderr) or step.error}")
        try:
            report = json.loads((report_dir / "report.json").read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            raise h2core.CheckFailed(f"cannot read the H1 harness's report.json: {e}") from None
        statuses = {cr.get("id"): cr.get("status") for cr in report.get("criteria", [])}
        c.evidence.update(h1_statuses=statuses, accepted=report.get("summary", {}).get("accepted"))
        if ctx.run_dir:
            c.evidence["h1_report"] = str(report_dir.relative_to(ctx.run_dir)) if report_dir.is_relative_to(ctx.run_dir) else report_dir.name
        missing = [i for i in H1_IDS if i not in statuses]
        bad = [f"{i} {statuses[i]}" for i in H1_IDS if statuses.get(i) in ("fail", "blocked")]
        c.require(not missing, f"the H1 harness did not run {', '.join(missing)}")
        c.require(not bad, f"the H1 suite did not pass: {', '.join(bad)}")
        skipped = [i for i in H1_IDS if statuses.get(i) != "pass"]
        if skipped:
            raise h2core.Skipped(f"not run on this lab: {', '.join(f'{i} {statuses[i]}' for i in skipped)}")
        c.require(step.exit_code == 0, f"the H1 harness exited with {step.exit_code}")


# -- a hub for the v0.1 clients -------------------------------------------------------------------------------------


def _hub(ctx, res: h2core.Result, session: dict) -> h2local.LocalHub:
    if "hub" in session:
        if session["hub"] is None:
            raise h2core.CheckFailed(session["hub_error"])
        return session["hub"]
    work = ctx.temp_dir("p2pc-h2-v01-")
    hub = h2local.LocalHub(ctx.binary("p2pc-server"), work / "hub", record=res.record_step)
    try:
        hub.start()
    except h2local.HubError as e:
        session.update(hub=None, hub_error=str(e))
        raise h2core.CheckFailed(str(e)) from None
    session.update(hub=hub, work=work)
    for name in ("config", "home", "xdg"):
        (work / name).mkdir(exist_ok=True)
    return hub


def _env(session: dict, key: str) -> dict[str, str]:
    """The v0.1 CLI's environment: the hub on loopback and a key, and a private config folder and HOME."""
    work = session["work"]
    return {
        "P2PC_SERVER": session["hub"].url,
        "P2PC_API_KEY": key,
        "P2PC_CONFIG_DIR": str(work / "config"),
        "HOME": str(work / "home"),
        "XDG_CONFIG_HOME": str(work / "xdg"),
        "NO_COLOR": "1",
    }


def _cli_binary(ctx) -> Path:
    cli = ctx.options.h1_cli
    if cli is None:
        raise h2core.Skipped(
            "pass --h1-cli <the p2pc binary of the v0.1 release> (tests/acceptance-h2/README.md: build it from the "
            "v0.1.0 tag)"
        )
    if not (Path(cli).is_file() and os.access(cli, os.X_OK)):
        raise h2core.CheckFailed(f"--h1-cli {Path(cli).name}: not an executable file")
    return Path(cli)


# -- the v0.1 CLI ---------------------------------------------------------------------------------------------------


def _json_of(step: h2core.Step):
    try:
        return json.loads(step.stdout)
    except ValueError:
        return None


def _v01_cli(res: h2core.Result, ctx, session: dict) -> None:
    with res.check(V01_CLI) as c:
        cli = _cli_binary(ctx)
        hub = _hub(ctx, res, session)
        env = _env(session, hub.key)
        problems: list[str] = []
        ran: list[dict] = []

        def p2pc(*args: str, want=None):
            """Runs one v0.1 command; ``want(parsed JSON or stdout) -> None | problem`` checks what it printed."""
            step = ctx.exec([cli, *args], label="v0.1 p2pc " + " ".join(args[:3]), timeout=60, env=env)
            text = "p2pc " + " ".join(args)
            problem = None
            if step.error or step.timed_out or step.exit_code != 0:
                problem = f"exit {step.exit_code}: {h2core.last_line(step.stderr) or step.error or 'timed out'}"
            elif want is not None:
                problem = want(_json_of(step) if "--json" in args else step.stdout)
            ran.append({"command": text, "ok": problem is None})
            if problem:
                problems.append(f"`{text}`: {problem}")
            return step

        def is_list(v):
            return None if isinstance(v, list) else "no JSON list"

        def has(*keys):
            def check(v):
                return None if isinstance(v, dict) and all(k in v for k in keys) else f"no JSON object with {keys}"

            return check

        version = p2pc("--version", want=lambda out: None if out.startswith("p2pc 0.1.") else f"printed {out.strip()!r}")
        c.evidence["version"] = version.stdout.strip()
        c.require(version.ok and version.stdout.startswith("p2pc 0.1."), f"--h1-cli is not a v0.1 CLI: {version.stdout.strip()!r}")
        p2pc("whoami")
        p2pc("--json", "whoami", want=has("account_id", "key_id", "scopes"))
        p2pc("--json", "machines", want=is_list)
        p2pc("--json", "estimate", "--image", IMAGE, "--", "echo", "hello", want=has("feasible", "would_queue"))
        run = p2pc("--json", "run", "--detach", "--image", IMAGE, "--name", "h2-regression", "--", "echo", "hello", want=has("id", "status"))
        job = (_json_of(run) or {}).get("id")
        if job:
            p2pc("--json", "status", job, want=has("id", "status", "spec"))
            p2pc("--json", "jobs", want=lambda v: None if isinstance(v, list) and any(j.get("id") == job for j in v) else "the job is not listed")
            p2pc("logs", job)
            p2pc("--json", "cancel", job, want=lambda v: None if isinstance(v, dict) and v.get("status") == "cancelled" else "not cancelled")
        key = p2pc("--json", "keys", "create", "--label", "h2-regression", "--scope", "jobs:read", "--cap", "1", want=has("key", "id"))
        h2core.REDACTOR.add_secret((_json_of(key) or {}).get("key"))
        p2pc("--json", "keys", "list", want=is_list)
        token = p2pc("--json", "join-token", "create", "--label", "h2-regression", want=has("id", "join_token"))
        h2core.REDACTOR.add_secret((_json_of(token) or {}).get("join_token"))
        p2pc("--json", "join-token", "list", want=is_list)
        p2pc("--json", "usage", want=has("items", "total"))
        p2pc("--json", "audit", "--limit", "20", want=is_list)
        c.evidence["commands"] = ran
        c.require(not problems, "; ".join(problems))


# -- the v0.1 MCP server --------------------------------------------------------------------------------------------


class _Mcp:
    """A v0.1 ``p2pc mcp`` over stdio: newline-delimited JSON-RPC, one answer per request."""

    def __init__(self, argv: list[str], env: dict[str, str]):
        self.proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            env={**os.environ, **env},
        )
        self.out = h2local.LinePump(self.proc.stdout)
        self.err = h2local.LinePump(self.proc.stderr)
        self.transcript: list[str] = []
        self._next = 0

    def send(self, method: str, params: dict | None = None, *, notify: bool = False, timeout: float = 30) -> dict:
        msg: dict = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        if not notify:
            self._next += 1
            msg["id"] = self._next
        line = json.dumps(msg)
        self.transcript.append("> " + line)
        self.proc.stdin.write(line + "\n")
        self.proc.stdin.flush()
        if notify:
            return {}
        want = msg["id"]
        found: dict = {}

        def answered() -> bool:
            for raw in self.out.lines:
                try:
                    obj = json.loads(raw)
                except ValueError:
                    continue
                if isinstance(obj, dict) and obj.get("id") == want:
                    found.update(obj)
                    return True
            return self.out.closed

        self.out.wait_until(answered, timeout)
        if not found:
            raise h2core.CheckFailed(f"no answer to {method} within {timeout:.0f} s: {self.err.text()[-300:]}")
        self.transcript.append("< " + json.dumps(found)[:2000])
        if "error" in found:
            raise h2core.CheckFailed(f"{method} answered an error: {found['error']}")
        return found.get("result") or {}

    def call(self, tool: str, arguments: dict) -> dict:
        result = self.send("tools/call", {"name": tool, "arguments": arguments})
        if result.get("isError"):
            text = " ".join(part.get("text", "") for part in result.get("content", []))
            raise h2core.CheckFailed(f"{tool} returned an error: {text[:300]}")
        return result.get("structuredContent") or {}

    def close(self, timeout: float = 20) -> int | None:
        try:
            self.proc.stdin.close()
        except OSError:
            pass
        try:
            return self.proc.wait(timeout)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(5)
            return None


def _v01_mcp(res: h2core.Result, ctx, session: dict) -> None:
    with res.check(V01_MCP) as c:
        cli = _cli_binary(ctx)
        hub = _hub(ctx, res, session)
        status, created = hub.api(
            "POST", "/v1/keys", {"label": "h2-regression-mcp", "scopes": CAPPED_SCOPES, "daily_unit_cap": 5000}
        )
        key = created.get("key") if isinstance(created, dict) else None
        h2core.REDACTOR.add_secret(key)
        c.require(status == 201 and key, f"POST /v1/keys answered {status}")
        mcp = _Mcp([str(cli), "mcp"], _env(session, key))
        t0 = time.monotonic()
        code = None
        try:
            init = mcp.send(
                "initialize",
                {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "p2pc-h2-acceptance", "version": "1"}},
            )
            c.evidence["server"] = init.get("serverInfo")
            mcp.send("notifications/initialized", notify=True)
            tools = {t.get("name") for t in mcp.send("tools/list").get("tools", [])}
            c.require(tools == MCP_TOOLS, f"tools/list gave {sorted(tools)}, not v0.1's {sorted(MCP_TOOLS)}")
            machines = mcp.call("p2pc_machines", {})
            c.require(isinstance(machines.get("machines"), list), "p2pc_machines gave no list of machines")
            estimate = mcp.call("p2pc_estimate", {"image": IMAGE, "command": ["echo", "hello"]})
            c.require("feasible" in estimate, "p2pc_estimate gave no `feasible`")
            ran = mcp.call("p2pc_run", {"image": IMAGE, "command": ["echo", "hello"], "idempotency_key": "h2-regression-1"})
            job = ran.get("job_id")
            c.require(job and ran.get("status") == "queued", f"p2pc_run gave {ran}")
            shown = mcp.call("p2pc_status", {"job_id": job})
            c.require(json.dumps(shown).find(job) >= 0, "p2pc_status does not show the job")
            mcp.call("p2pc_cancel", {"job_id": job})
        finally:
            code = mcp.close()
            res.record_step(
                h2core.Step(
                    label="v0.1 p2pc mcp (stdio session)",
                    command=[str(cli), "mcp"],
                    exit_code=code,
                    duration_s=time.monotonic() - t0,
                    stdout="\n".join(mcp.transcript),
                    stderr=mcp.err.text()[-2000:],
                )
            )
        c.require(code == 0, f"p2pc mcp exited with {code} when its stdin closed")


# -- the v0.1 SDK ---------------------------------------------------------------------------------------------------


def _v01_sdk(res: h2core.Result, ctx, session: dict) -> None:
    with res.check(V01_SDK) as c:
        sdk = ctx.options.h1_sdk
        if sdk is None:
            raise h2core.Skipped(
                "pass --h1-sdk <the sdk/python folder of the v0.1 release> (tests/acceptance-h2/README.md: take it "
                "from the v0.1.0 tag)"
            )
        if not (Path(sdk) / "pyproject.toml").is_file() or not (Path(sdk) / "uv.lock").is_file():
            raise h2core.CheckFailed(f"--h1-sdk {Path(sdk).name}: no pyproject.toml and uv.lock in it")
        uv = shutil.which("uv")
        if uv is None:
            raise h2core.Skipped("uv is not installed (https://docs.astral.sh/uv/): it runs the v0.1 SDK with its own lock file")
        hub = _hub(ctx, res, session)
        script = ctx.temp_dir("p2pc-h2-sdk-") / "v01_sdk_check.py"
        script.write_text(SDK_SCRIPT, encoding="utf-8")
        env = {"P2PC_API_URL": hub.url, "P2PC_API_KEY": hub.key, "UV_NO_PROGRESS": "1"}
        step = ctx.exec(
            [uv, "run", "--project", sdk, "--frozen", "--no-dev", "python", "-I", script],
            label="the v0.1 SDK (uv run)",
            timeout=900,
            env=env,
        )
        c.require(not step.error and not step.timed_out, f"uv did not run the SDK: {step.error or 'timed out'}")
        lines = [line for line in step.stdout.splitlines() if line.startswith("{")]
        try:
            out = json.loads(lines[-1])
        except (IndexError, ValueError):
            raise h2core.CheckFailed(f"the SDK script printed no result (exit {step.exit_code}): {h2core.last_line(step.stderr)}") from None
        c.evidence.update(sdk_version=out.get("version"), steps=out.get("steps"))
        failed = [f"{s['step']}: {s.get('error')}" for s in out.get("steps", []) if not s.get("ok")]
        c.require(out.get("steps"), "the SDK script ran no step")
        c.require(not failed, "; ".join(failed))
        c.require(step.exit_code == 0, f"the SDK script exited with {step.exit_code}")


def run(ctx) -> h2core.Result:
    res = ctx.begin(ID, TITLE)
    _h1_suite(res, ctx)
    session: dict = {}
    try:
        _v01_cli(res, ctx, session)
        _v01_mcp(res, ctx, session)
        _v01_sdk(res, ctx, session)
    finally:
        if session.get("hub") is not None:
            session["hub"].stop()
    return res
