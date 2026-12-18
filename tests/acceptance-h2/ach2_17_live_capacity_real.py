# SPDX-License-Identifier: Apache-2.0
"""AC-H2-17: live capacity on real nodes (spec H2 §8.10). On a native Linux test node in ``available`` mode and idle,
a memory balloon outside P2PC that takes half its offer lowers ``offered.memory_mb`` within 15 s (``free_memory``);
the hub stops placing there jobs that no longer fit; a job already running there ends ``succeeded``; freeing the
balloon raises the offer within 45 s. On Windows the same through the desktop app's report, and the battery pause.

Scripted, with ``--live-node`` and ``--live-node-shell``: the Linux part, through this shell's ``p2pc``
(``P2PC_SERVER`` and ``P2PC_API_KEY`` of the node's hub: a key with ``jobs:write``, ``jobs:read`` and ``nodes:read``).
``--live-node`` is the node's ID (``node_…``), ``--live-node-shell`` the command that runs a command line on that
node, for example the lab's SSH (``ssh -o BatchMode=yes lab-node``). The balloon is a ``python3`` one-liner run through
it, outside P2PC: it holds the memory for a fixed time and ends by itself, so nothing is left behind if the harness
stops. The node must be idle and in ``available`` mode (``p2pc-agent share set --memory available``); the harness
changes nothing on it.

Manual: the Windows test PC (a balloon on the Windows side, with the app running) and a Windows laptop (unplug it,
plug it in). AC-H2-16 is the same on a fake node, with no lab.
"""

from __future__ import annotations

import json
import os
import shlex
import subprocess
import sys
import threading
import time

import h2core
import h2lab
import h2si
from h2manual import Measure, Protocol

ID = "AC-H2-17"
TITLE = "Live capacity on real nodes"
SPEC = (
    "Live capacity on real nodes (§8.10): on a native Linux test node in `available` mode and idle, a memory "
    "balloon outside P2PC that takes half its offer lowers `offered.memory_mb` in `GET /v1/nodes/{id}` within 15 "
    "s (`free_memory`); the hub stops placing there jobs that no longer fit (they wait with `node_memory_low`, "
    "or run on another node), and a job already running there ends `succeeded`; freeing the balloon raises the "
    "offer within 45 s. On the Windows test PC, with the app running, a balloon on the Windows side does the "
    "same within 15 s with `windows_free_memory`; on a Windows laptop, unplugging it sets `battery_paused` "
    "within 15 s and plugging it in clears it within 75 s."
)
HOW = "**Scripted** (Linux node, the balloon over the lab's SSH) + manual (Windows test PC and laptop)."
AUTOMATED = (
    "the tests of SI-H2-24 pass (the rules the nodes follow, on fake machines)",
    "with --live-node and --live-node-shell, on a native Linux node in available mode and idle: a balloon of half its "
    "offer, run outside P2PC through the lab's SSH, lowers offered.memory_mb within 15 s with free_memory; a job that "
    "no longer fits waits with node_memory_low or runs on another node; the job that ran there all along ends "
    "succeeded; once the balloon is gone the offer rises within 45 s",
)

FALL_LIMIT_S = 15  # the criterion's: from the balloon holding the memory to the lower offer
RISE_LIMIT_S = 45  # the criterion's: from the balloon's end to the higher offer
BATTERY_LIMIT_S = 15
POWER_LIMIT_S = 75
BALLOON_HOLD_S = 60  # how long the balloon holds the memory, then it ends by itself
BALLOON_START_S = 120  # to allocate and touch the memory, over the lab's SSH
JOB_SLEEP_S = BALLOON_HOLD_S + RISE_LIMIT_S + 60  # the job that runs through all of it
JOB_START_S = 600  # a job to its start; the first one pulls the image
JOB_END_SLACK_S = 120  # past the job's own time, for it to be reported as ended
REASON_WAIT_S = 20  # for the hub to say why the second job waits (its scheduler's next pass)
MIN_OFFER_MB = 2048
POLL_S = 1.0
QUEUED_LOOKS = 3  # how many more times a waiting job is looked at once it shows its reason

IMAGE = "docker.io/library/alpine:3.20"
# The balloon: allocate, touch every page, say so, hold, end. Its two arguments are MiB and seconds.
BALLOON = (
    "import sys,time\n"
    "b=bytearray(int(sys.argv[1])*1048576)\n"
    "for i in range(0,len(b),4096): b[i]=1\n"
    "print('held',flush=True)\n"
    "time.sleep(float(sys.argv[2]))\n"
)

ROWS = ("SI-H2-24",)
TESTS = "the tests of SI-H2-24 (the rules of live capacity, on fake machines)"
ON_NODE = "on a native Linux node: the balloon, the job that no longer fits and the one that keeps running"
IDLE = "the node is online, in available mode and idle, and a job runs on it"
FALL = "a balloon of half the offer lowers offered.memory_mb within 15 s, with free_memory"
NO_FIT = "a job that no longer fits waits with node_memory_low, or runs on another node"
RISE = "once the balloon is gone the offer rises within 45 s"
KEPT_RUNNING = "the job that ran on the node all along ends succeeded"

NO_NODE = (
    "run it against a native Linux test node that is idle and in available mode (`p2pc-agent share set --memory "
    "available`): pass --live-node <its ID, node_…> and --live-node-shell '<the command that runs a command line on "
    "that node>' (for example 'ssh -o BatchMode=yes lab-node'), with P2PC_SERVER and P2PC_API_KEY set for that node's "
    "hub (a key with jobs:write, jobs:read and nodes:read)"
)

_WINDOWS_BALLOON = (
    "`$mib = <half of offered.memory_mb>; $held = 1..$mib | ForEach-Object { $b = New-Object byte[] 1MB; "
    "for ($i = 0; $i -lt $b.Length; $i += 4096) { $b[$i] = 1 }; ,$b }; Read-Host 'holding: press Enter to free'`"
)

PROTOCOLS = (
    Protocol(
        key="windows-balloon",
        title="A balloon on the Windows side lowers the offer of the Windows test PC",
        lab=(
            h2lab.REFERENCE_PC + ", idle, the P2PC app running and \"Only use memory this PC is not using\" on",
            "the admin CLI on the hub PC (see the notes)",
            h2lab.STOPWATCH,
        ),
        steps=(
            "On the hub PC, `p2pc --json machines` lists the PC: write down its `id`, `inventory.offered.memory_mb` "
            "and `inventory.memory_cap_mb`. `inventory.memory_limited_by` is present (the node follows its free "
            "memory).",
            "Start a job that runs there for 5 minutes: `p2pc --json run --detach --image "
            "docker.io/library/alpine:3.20 --mem 256M -- sleep 300`, and wait until `p2pc --json status <id>` shows "
            "`running`.",
            f"In a PowerShell window on that PC, outside P2PC, take half of the offer: {_WINDOWS_BALLOON}. Start the "
            "stopwatch when it prints `holding`.",
            "On the hub PC run `p2pc --json machines show <id>` every 2 s. Stop the stopwatch when "
            "`inventory.offered.memory_mb` is lower than the value you wrote down; write down "
            "`inventory.memory_limited_by`.",
            "Submit a job that asks for the memory the PC offered before: `p2pc --json run --detach --image "
            "docker.io/library/alpine:3.20 --mem <the first offered.memory_mb>M -- true`. `p2pc --json status <id>` "
            "shows it `queued` with `reason_code` `node_memory_low`, or running on another node.",
            "Press Enter in the PowerShell window and start the stopwatch again. Stop it when "
            "`inventory.offered.memory_mb` is higher than the lowered value.",
            "The 5-minute job ends `succeeded` (`p2pc --json status <id>`).",
        ),
        measures=(
            Measure("windows_fall_s", "From the balloon holding the memory to the lower offer", "seconds", max=FALL_LIMIT_S),
            Measure("windows_reason", "memory_limited_by was windows_free_memory", "yes_no", expect=True),
            Measure("windows_no_fit", "The job that no longer fit waited with node_memory_low, or ran elsewhere", "yes_no", expect=True),
            Measure("windows_rise_s", "From freeing the balloon to the higher offer", "seconds", max=RISE_LIMIT_S),
            Measure("windows_kept_running", "The job that ran there all along ended succeeded", "yes_no", expect=True),
        ),
        notes=(h2lab.ADMIN_CLI,),
    ),
    Protocol(
        key="laptop-battery",
        title="A Windows laptop pauses on battery and shares again when plugged in",
        lab=(
            h2lab.SECOND_PC + ", joined (AC-H2-2), plugged in, the P2PC app running",
            "the admin CLI on the hub PC (see the notes)",
            h2lab.STOPWATCH,
        ),
        steps=(
            "On the hub PC, `p2pc --json machines show <the laptop's id>` shows `inventory.battery_paused` false.",
            "Start a job that runs on the laptop for 5 minutes (pause the other PCs first, or use `--node <id>`): "
            "`p2pc --json run --detach --image docker.io/library/alpine:3.20 --mem 256M -- sleep 300`; wait until it "
            "is `running`.",
            "Unplug the laptop and start the stopwatch. Run `p2pc --json machines show <id>` every 2 s; stop the "
            "stopwatch when `inventory.battery_paused` is true. `p2pc machines` shows the laptop as "
            "`online (paused: on battery)`.",
            "Submit `p2pc --json run --detach --node <id> --image docker.io/library/alpine:3.20 -- true`: `p2pc "
            "--json status <id>` shows it `queued` with `reason_code` `node_on_battery`. The 5-minute job is still "
            "`running`.",
            "Plug the laptop in and start the stopwatch again. Stop it when `inventory.battery_paused` is false. The "
            "queued job then runs, and the 5-minute job ends `succeeded`.",
        ),
        measures=(
            Measure("battery_paused_s", "From unplugging to battery_paused true", "seconds", max=BATTERY_LIMIT_S),
            Measure("battery_waits", "The new job waited with node_on_battery and the running one kept running", "yes_no", expect=True),
            Measure("power_back_s", "From plugging in to battery_paused false", "seconds", max=POWER_LIMIT_S),
            Measure("battery_kept_running", "The job that ran there all along ended succeeded", "yes_no", expect=True),
        ),
        notes=(h2lab.ADMIN_CLI,),
    ),
)


def _json(step: h2core.Step, what: str) -> dict:
    try:
        value = json.loads(step.stdout)
    except ValueError:
        value = None
    if not isinstance(value, dict):
        raise h2core.CheckFailed(f"{what} printed no JSON object: {h2core.excerpt(step.stdout or step.stderr)}")
    return value


class _Balloon:
    """The balloon on the node: one process of the lab's shell, which ends by itself after ``BALLOON_HOLD_S``."""

    def __init__(self, shell: list[str], mib: int):
        # One command line for the node's shell (ssh joins its arguments with spaces and the node's shell splits them).
        line = shlex.join(["python3", "-c", BALLOON, str(mib), str(BALLOON_HOLD_S)])
        self.command = [*shell, line]
        self.held = threading.Event()
        self.proc: subprocess.Popen | None = None
        self.stderr = ""
        self._watcher: threading.Thread | None = None

    def start(self) -> None:
        self.proc = subprocess.Popen(
            self.command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        self._watcher = threading.Thread(target=self._watch, daemon=True)
        self._watcher.start()

    def _watch(self) -> None:
        proc = self.proc
        assert proc is not None and proc.stdout is not None and proc.stderr is not None
        for line in proc.stdout:
            if line.strip() == "held":
                self.held.set()
        self.stderr = proc.stderr.read()

    def wait_held(self) -> bool:
        deadline = time.monotonic() + BALLOON_START_S
        while time.monotonic() < deadline:
            if self.held.wait(0.2):
                return True
            if self.proc is not None and self.proc.poll() is not None:
                # It ended: the watcher has read all it printed once it is done.
                if self._watcher is not None:
                    self._watcher.join(10)
                return self.held.is_set()
        return False

    def wait_gone(self) -> int | None:
        assert self.proc is not None
        try:
            return self.proc.wait(timeout=BALLOON_HOLD_S + 60)
        except subprocess.TimeoutExpired:
            return None

    def stop(self) -> None:
        """The local end only: on the node the balloon ends by itself when its time is up."""
        if self.proc is not None and self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(timeout=10)


class _Hub:
    """This checkout's CLI against the node's hub, for one run."""

    def __init__(self, ctx, cli):
        self.ctx = ctx
        self.cli = cli
        self.node = ctx.options.live_node
        self.env = {"NO_COLOR": "1"}

    def _run(self, argv: list, label: str) -> dict:
        step = self.ctx.exec([self.cli, "--json", *argv], label=label, timeout=60, env=self.env)
        if not step.ok:
            raise h2core.CheckFailed(f"{label} exited with {step.exit_code}: {h2core.last_line(step.stderr) or step.error}")
        return _json(step, label)

    def machine(self) -> dict:
        return self._run(["machines", "show", self.node], "p2pc machines show")

    def offered(self) -> tuple[int, str | None]:
        inventory = self.machine().get("inventory") or {}
        return int((inventory.get("offered") or {}).get("memory_mb") or 0), inventory.get("memory_limited_by")

    def submit(self, mem_mb: int, command: list[str], *, pinned: bool) -> str:
        where = ["--node", self.node] if pinned else []
        argv = ["run", "--detach", *where, "--image", IMAGE, "--mem", f"{mem_mb}M", "--", *command]
        job = self._run(argv, "p2pc run --detach").get("id")
        if not isinstance(job, str) or not job:
            raise h2core.CheckFailed("p2pc run --detach printed no job id")
        return job

    def status(self, job: str) -> dict:
        return self._run(["status", job], "p2pc status")

    def cancel(self, job: str) -> None:
        self.ctx.exec([self.cli, "cancel", job], label="p2pc cancel (cleanup)", timeout=60, env=self.env)


def _until(limit_s: float, look):
    """Calls ``look`` every ``POLL_S`` until it returns something, and returns it with the seconds it took; ``None``
    and the seconds when ``limit_s`` have passed."""
    t0 = time.monotonic()
    while True:
        found = look()
        elapsed = time.monotonic() - t0
        if found is not None or elapsed >= limit_s:
            return found, elapsed
        time.sleep(POLL_S)


def _unless(status: dict, *states: str) -> dict | None:
    """The job's status once it is in none of ``states``."""
    return None if status.get("status") in states else status


def _idle(c: h2core.CheckScope, hub: _Hub, session: dict) -> None:
    machine = hub.machine()
    inventory, free = machine.get("inventory") or {}, machine.get("free") or {}
    offered = int((inventory.get("offered") or {}).get("memory_mb") or 0)
    c.evidence.update(
        platform=inventory.get("platform"),
        offered_mb=offered,
        memory_cap_mb=inventory.get("memory_cap_mb"),
        memory_limited_by=inventory.get("memory_limited_by"),
    )
    c.require(machine.get("state") == "online", f"the node is {machine.get('state')!r}, not online")
    c.require(inventory.get("platform") == "linux", f"the node's platform is {inventory.get('platform')!r}, not linux")
    c.require(
        inventory.get("memory_cap_mb") is not None and inventory.get("memory_limited_by") is not None,
        "the node does not follow its free memory: run `p2pc-agent share set --memory available` on it",
    )
    c.require(not inventory.get("battery_paused") and not inventory.get("owner_paused"), "the node is paused")
    c.require(free.get("memory_mb") == offered, "the node is not idle: jobs hold part of its offer")
    c.require(offered >= MIN_OFFER_MB, f"the node offers {offered} MiB: the criterion needs at least {MIN_OFFER_MB}")
    session["offered"] = offered
    job = hub.submit(256, ["sleep", str(JOB_SLEEP_S)], pinned=True)
    session["running"] = job
    status, _ = _until(JOB_START_S, lambda: _unless(hub.status(job), "queued", "assigned"))
    c.require(
        status is not None and status.get("status") == "running",
        f"the job did not start on the node: it is {(status or hub.status(job)).get('status')!r}",
    )


def _fall(c: h2core.CheckScope, hub: _Hub, session: dict) -> None:
    before = session["offered"]
    balloon = _Balloon(list(hub.ctx.options.live_node_shell), before // 2)
    session["balloon"] = balloon
    try:
        balloon.start()
    except OSError as e:
        raise h2core.CheckFailed(f"--live-node-shell did not start: {e.strerror or e}") from None
    c.require(
        balloon.wait_held(),
        f"the balloon of {before // 2} MiB did not get its memory on the node: {h2core.last_line(balloon.stderr) or 'no output'}",
    )
    session["held_at"] = time.monotonic()

    def lower():
        offered, why = hub.offered()
        return (offered, why) if offered < before and why == "free_memory" else None

    found, took = _until(FALL_LIMIT_S, lower)
    c.timing("offer_fell_after_s", took)
    c.evidence.update(balloon_mb=before // 2, before_mb=before, after=hub.offered() if found is None else found)
    c.require(
        found is not None,
        f"{FALL_LIMIT_S} s after the balloon held {before // 2} MiB the node still offers {hub.offered()} (it offered "
        f"{before} MiB)",
    )
    session["lowered"] = found[0]


def _no_fit(c: h2core.CheckScope, hub: _Hub, session: dict) -> None:
    # What the node offered before the balloon: within its cap, above what is free now.
    job = hub.submit(session["offered"] - 256, ["true"], pinned=False)
    session["waiting"] = job
    looks = 0
    deadline = time.monotonic() + REASON_WAIT_S
    while True:
        status = hub.status(job)
        state, code = status.get("status"), status.get("reason_code")
        if status.get("node_id") not in (None, hub.node):
            c.evidence.update(ran_on_another_node=True)
            return
        c.require(
            state == "queued",
            f"the job that no longer fits is {state!r} on the node (node_id {status.get('node_id')!r}), not queued",
        )
        if code == "node_memory_low":
            looks += 1
            if looks > QUEUED_LOOKS:
                break
        else:
            c.require(looks == 0 and time.monotonic() < deadline, f"the waiting job's reason_code is {code!r}, not node_memory_low")
        time.sleep(POLL_S)
    c.evidence.update(reason_code=code, reason=status.get("reason"))
    c.require(hub.status(session["running"]).get("status") == "running", "the job that ran on the node is no longer running")


def _rise(c: h2core.CheckScope, hub: _Hub, session: dict) -> None:
    balloon: _Balloon = session["balloon"]
    code = balloon.wait_gone()
    c.require(code == 0, f"the balloon did not end by itself (exit {code}): {h2core.last_line(balloon.stderr)}")
    lowered = session["lowered"]

    def higher():
        offered, _ = hub.offered()
        return offered if offered > lowered else None

    found, took = _until(RISE_LIMIT_S, higher)
    c.timing("offer_rose_after_s", took)
    c.evidence.update(lowered_mb=lowered, after_mb=found)
    c.require(found is not None, f"{RISE_LIMIT_S} s after the balloon ended the node still offers {lowered} MiB")


def _kept_running(c: h2core.CheckScope, hub: _Hub, session: dict) -> None:
    job = session["running"]
    status, _ = _until(JOB_SLEEP_S + JOB_END_SLACK_S, lambda: _unless(hub.status(job), "running"))
    c.require(
        status is not None and status.get("status") == "succeeded",
        f"the job that ran through the balloon ended {(status or {}).get('status')!r}, not succeeded "
        f"({(status or {}).get('reason') or (status or {}).get('error') or 'no reason given'})",
    )
    session.pop("running")


def _node_checks(res: h2core.Result, ctx) -> None:
    if not ctx.options.live_node or not ctx.options.live_node_shell:
        res.add_check(ON_NODE, h2core.SKIP, NO_NODE)
        return
    h2core.REDACTOR.add_secret(os.environ.get("P2PC_API_KEY"))
    session: dict = {}
    try:
        with res.check(IDLE) as c:
            session["hub"] = hub = _Hub(ctx, ctx.binary("p2pc"))
            _idle(c, hub, session)
        with res.check(FALL) as c:
            c.needs(IDLE)
            _fall(c, hub, session)
        with res.check(NO_FIT) as c:
            c.needs(FALL)
            _no_fit(c, hub, session)
        with res.check(RISE) as c:
            c.needs(FALL)
            _rise(c, hub, session)
        with res.check(KEPT_RUNNING) as c:
            c.needs(FALL)
            _kept_running(c, hub, session)
    finally:
        if "balloon" in session:
            session["balloon"].stop()
        hub = session.get("hub")
        if hub is not None:
            for key in ("waiting", "running"):
                if session.get(key):
                    hub.cancel(session[key])


def run(ctx) -> h2core.Result:
    res = ctx.begin(ID, TITLE)
    h2si.add_test_check(res, ctx, TESTS, rows=ROWS)
    _node_checks(res, ctx)
    ctx.add_manual(res, sys.modules[__name__])
    return res
