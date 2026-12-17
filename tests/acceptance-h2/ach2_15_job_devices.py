# SPDX-License-Identifier: Apache-2.0
"""AC-H2-15: on a native Linux node opted in to ``kvm``, a job run with ``--device kvm`` opens ``/dev/kvm`` and reads
KVM's API version, 12; the same job without ``--device kvm`` finds no ``/dev/kvm``; with the node's opt-in off the job
is not feasible and stays queued with ``device_not_offered``; turning it on again runs it within 30 s (spec H2 §11.6).

Three scripted parts:

* the tests of SI-H2-23, in the run shared by every criterion: one fixed ``--device`` argument for the job that asked
  and none for any other, the hub's refusals, and the scheduler's placement only on a node that offers the device.
  The ones against real Podman are ``#[ignore]``d: on a test node with Podman and a usable ``/dev/kvm``, run the
  harness with ``--include-ignored``;
* a hub of this checkout on loopback, with no node: who may ask (the admin key and a key that lists ``kvm``, not a key
  that does not), what a name outside the closed list gets, and that a refused request creates no job;
* with ``--kvm-agent``, the criterion itself, on this machine: a native Linux node of the hub that this shell's
  ``p2pc`` talks to (``P2PC_SERVER`` and ``P2PC_API_KEY``, an ``admin`` key or one created with
  ``p2pc keys create --device kvm``). ``--kvm-agent`` is the command that runs the node's ``p2pc-agent`` as the agent's
  user; the harness turns the node's ``kvm`` on, off and on again with ``share set --devices`` and leaves it on, as the
  criterion found it. This node must be the only one of its hub that offers ``kvm``.

No agent can join the harness's own loopback hub (see AC-H2-2), so the job runs only in the third part. WSL2 is O-18:
the same third part, run inside the node distro of a real WSL2 node.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import h2core
import h2local
import h2si

ID = "AC-H2-15"
TITLE = "Job devices (KVM)"
SPEC = (
    "Job devices (§11.6, added 2026-12-17): on a native Linux node with hardware virtualization, opted in to `kvm`, a "
    "job run with `--device kvm` opens `/dev/kvm` read-write and gets 12 from `KVM_GET_API_VERSION` (the version the "
    "pilot's emulator reported), and the same job without `--device kvm` finds no `/dev/kvm`. After `p2pc-agent share "
    "set --devices none` on that node, with no other node offering `kvm`, `p2pc estimate --device kvm` is not feasible "
    "and a new `--device kvm` job stays `queued` with `reason_code` `device_not_offered`; turning `kvm` on again runs "
    "it within 30 s."
)
HOW = "**Scripted**."
AUTOMATED = (
    "the tests of SI-H2-23 pass: a job gets one fixed --device argument only when it asked, the hub refuses unknown "
    "names and callers that may not ask, and its scheduler places a device job only on a node that offers the device; "
    "on a test node with Podman and a usable /dev/kvm (--include-ignored), the same against real Podman",
    "a hub on loopback with no node: the admin key and a key that lists kvm may ask (the job is queued with the device "
    "in its spec, and its estimate is not feasible), a key that does not list it gets 403 job_device_not_allowed, an "
    "unknown name or a path gets 422 unsupported_device, and no refused request creates a job",
    "with --kvm-agent, on a native Linux node of the hub this shell's p2pc talks to: `p2pc run --device kvm` prints "
    "12 (KVM_GET_API_VERSION) and the same job without --device kvm finds no /dev/kvm; after `p2pc-agent share set "
    "--devices none`, `p2pc estimate --device kvm` is not feasible and a new job stays queued with reason_code "
    "device_not_offered; `share set --devices kvm` runs it within 30 s",
)
PROTOCOLS: tuple = ()

ROWS = ("SI-H2-23",)
TESTS = "the tests of SI-H2-23 (a device only for the job that asked, from a key that may ask, on a node that offers it)"
LOOPBACK = "a hub on loopback takes `kvm` from the keys that may ask and refuses the rest"
ON_NODE = "on a native Linux node: the job with and without --device kvm, and the owner's switch"
KVM_JOB = "a job run with --device kvm opens /dev/kvm read-write and gets 12 from KVM_GET_API_VERSION"
NO_DEVICE = "the same job without --device kvm finds no /dev/kvm"
TURNED_OFF = (
    "after share set --devices none, p2pc estimate --device kvm is not feasible and a new --device kvm job stays "
    "queued with reason_code device_not_offered"
)
TURNED_ON = "turning kvm on again runs the queued job within 30 s"

IMAGE = "docker.io/library/python:3.12-slim"
# The job of the criterion: open the device read-write and ask for KVM_GET_API_VERSION (ioctl 0xAE00).
COMMAND = ("python3", "-c", "import fcntl,os; print(fcntl.ioctl(os.open('/dev/kvm', os.O_RDWR), 0xAE00))")
API_VERSION = "12"
DEVICE = "kvm"
REASON_CODE = "device_not_offered"
RUN_LIMIT_S = 30  # the criterion's: from turning kvm on again to the job running
OFFER_WAIT_S = 30  # a share change reaches the hub as an InventoryUpdate within 10 s (§11.6), then one scheduler pass
JOB_WAIT_S = 900  # a job to its end; the first one pulls the image
POLL_S = 1.0
QUEUED_LOOKS = 3  # how many more times the queued job is looked at once it shows its reason

NO_NODE = (
    "run it on a native Linux node that has hardware virtualization: pass --kvm-agent '<the command that runs "
    "p2pc-agent as the agent's user>' (for example 'sudo -n runuser -u p2pc -- /usr/local/bin/p2pc-agent'), with "
    "P2PC_SERVER and P2PC_API_KEY set for that node's hub (an admin key, or one created with `p2pc keys create "
    "--device kvm`), and with no other node of that hub offering kvm"
)
_KEY_SCOPES = ["jobs:read", "jobs:write"]


def _json(step: h2core.Step, what: str) -> dict:
    try:
        value = json.loads(step.stdout)
    except ValueError:
        value = None
    if not isinstance(value, dict):
        raise h2core.CheckFailed(f"{what} printed no JSON object: {h2core.excerpt(step.stdout or step.stderr)}")
    return value


# -- the hub on loopback -------------------------------------------------------------------------------------------


def _spec(devices: list[str] | None) -> dict:
    resources: dict = {"cpu": 1, "memory_mb": 512}
    if devices is not None:
        resources["devices"] = devices
    return {"image": IMAGE, "command": list(COMMAND), "resources": resources}


def _new_key(hub: h2local.LocalHub, allowed_devices: list[str] | None) -> str:
    body: dict = {"scopes": _KEY_SCOPES}
    if allowed_devices is not None:
        body["allowed_devices"] = allowed_devices
    status, answer = hub.api("POST", "/v1/keys", body)
    key = answer.get("key") if isinstance(answer, dict) else None
    h2core.REDACTOR.add_secret(key)
    if status != 201 or not key:
        raise h2core.CheckFailed(f"POST /v1/keys with allowed_devices {allowed_devices} answered {status}")
    if (answer.get("allowed_devices") or []) != (allowed_devices or []):
        raise h2core.CheckFailed(f"the new key lists the devices {answer.get('allowed_devices')}, not {allowed_devices}")
    return key


def _code(answer) -> str | None:
    return answer.get("code") if isinstance(answer, dict) else None


def _loopback(c: h2core.CheckScope, hub: h2local.LocalHub) -> None:
    listing, plain = _new_key(hub, [DEVICE]), _new_key(hub, None)
    created = 0
    for who, key in (("the admin key", hub.key), ("a key that lists kvm", listing)):
        status, estimate = hub.api("POST", "/v1/estimate", _spec([DEVICE]), key=key)
        c.require(status == 200, f"POST /v1/estimate with {who} answered {status} ({_code(estimate)})")
        c.require(
            estimate.get("feasible") is False and estimate.get("would_queue") is True,
            f"a hub with no node says the kvm job is feasible ({who}): {estimate}",
        )
        status, job = hub.api("POST", "/v1/jobs", _spec([DEVICE]), key=key)
        c.require(status == 201, f"POST /v1/jobs with {who} answered {status} ({_code(job)})")
        created += 1
        devices = ((job.get("spec") or {}).get("resources") or {}).get("devices")
        c.require(job.get("status") == "queued", f"the job is {job.get('status')!r}, not queued (the hub has no node)")
        c.require(devices == [DEVICE], f"the job's spec names the devices {devices}, not [kvm] ({who})")
    refused: dict[str, list] = {}
    for path in ("/v1/estimate", "/v1/jobs"):
        status, answer = hub.api("POST", path, _spec([DEVICE]), key=plain)
        refused[f"{path} without kvm in allowed_devices"] = [status, _code(answer)]
        c.require(
            (status, _code(answer)) == (403, "job_device_not_allowed"),
            f"POST {path} with a key that does not list kvm answered {status} {_code(answer)}, not 403 "
            "job_device_not_allowed",
        )
        # A name outside the closed list, and a path: never a device, whoever asks.
        for name in ("fuse", "/dev/kvm"):
            status, answer = hub.api("POST", path, _spec([name]))
            refused[f"{path} {name}"] = [status, _code(answer)]
            c.require(
                (status, _code(answer)) == (422, "unsupported_device"),
                f"POST {path} with the device {name!r} answered {status} {_code(answer)}, not 422 unsupported_device",
            )
    # A job that does not ask is not held to any of this, and names no device.
    status, job = hub.api("POST", "/v1/jobs", _spec(None), key=plain)
    c.require(status == 201, f"POST /v1/jobs without devices answered {status} ({_code(job)}) to a key with no device")
    created += 1
    c.require(
        "devices" not in ((job.get("spec") or {}).get("resources") or {}),
        "a job that did not ask shows a devices member in its spec",
    )
    status, page = hub.api("GET", "/v1/jobs")
    items = page.get("items") if isinstance(page, dict) else None
    c.require(status == 200 and isinstance(items, list), f"GET /v1/jobs answered {status} without a list of items")
    c.evidence.update(jobs_created=len(items), refused=refused)
    c.require(len(items) == created, f"the hub holds {len(items)} jobs, not the {created} it accepted: a refusal created one")


def _loopback_check(res: h2core.Result, ctx) -> None:
    session: dict = {}
    try:
        with res.check(LOOPBACK) as c:
            server = ctx.binary("p2pc-server")
            hub = h2local.LocalHub(server, ctx.temp_dir("p2pc-h2-devices-"), record=res.record_step)
            session["hub"] = hub
            try:
                hub.start()
            except h2local.HubError as e:
                raise h2core.CheckFailed(str(e)) from None
            _loopback(c, hub)
    finally:
        if "hub" in session:
            session["hub"].stop()


# -- on the node ---------------------------------------------------------------------------------------------------


class _Node:
    """The CLI of this checkout against the node's hub, and the node's agent, for one run."""

    def __init__(self, ctx, cli: Path):
        self.ctx = ctx
        self.cli = cli
        self.agent = list(ctx.options.kvm_agent)
        self.env = {"NO_COLOR": "1"}

    def share(self, devices: str) -> h2core.Step:
        """``p2pc-agent share set --devices <devices>``, from ``/`` (the agent's user may not enter our folder)."""
        return self.ctx.exec(
            [*self.agent, "share", "set", "--devices", devices],
            label=f"p2pc-agent share set --devices {devices}",
            timeout=60,
            cwd=Path("/"),
        )

    def run(self, *flags: str, label: str) -> h2core.Step:
        argv = [self.cli, "run", *flags, "--image", IMAGE, "--", *COMMAND]
        return self.ctx.exec(argv, label=label, timeout=JOB_WAIT_S, env=self.env)

    def estimate(self) -> dict:
        argv = [self.cli, "--json", "estimate", "--device", DEVICE, "--image", IMAGE, "--", *COMMAND]
        step = self.ctx.exec(argv, label="p2pc estimate --device kvm", timeout=60, env=self.env)
        if not step.ok:
            raise h2core.CheckFailed(f"p2pc estimate --device kvm exited with {step.exit_code}: {h2core.last_line(step.stderr)}")
        return _json(step, "p2pc estimate")

    def estimate_until(self, feasible: bool) -> dict:
        """The estimate once it is ``feasible`` (or not), or the last one when ``OFFER_WAIT_S`` have passed."""
        deadline = time.monotonic() + OFFER_WAIT_S
        while True:
            estimate = self.estimate()
            if estimate.get("feasible") is feasible or time.monotonic() >= deadline:
                return estimate
            time.sleep(POLL_S)

    def status(self, job: str) -> dict:
        step = self.ctx.exec([self.cli, "--json", "status", job], label="p2pc status", timeout=60, env=self.env)
        if not step.ok:
            raise h2core.CheckFailed(f"p2pc status exited with {step.exit_code}: {h2core.last_line(step.stderr)}")
        return _json(step, "p2pc status")

    def cancel(self, job: str) -> None:
        self.ctx.exec([self.cli, "cancel", job], label="p2pc cancel (cleanup)", timeout=60, env=self.env)


def _kvm_job(c: h2core.CheckScope, node: _Node) -> None:
    on = node.share(DEVICE)
    c.require(on.ok, f"p2pc-agent share set --devices kvm exited with {on.exit_code}: {h2core.last_line(on.stderr) or on.error}")
    estimate = node.estimate_until(True)
    c.require(
        estimate.get("feasible") is True,
        f"{OFFER_WAIT_S} s after share set --devices kvm the hub still has no node for a kvm job "
        f"({estimate.get('reason') or 'no reason given'}): run p2pc-agent doctor on the node",
    )
    run = node.run("--device", DEVICE, label="p2pc run --device kvm")
    c.evidence.update(exit_code=run.exit_code, stdout=h2core.excerpt(run.stdout, 200))
    c.require(run.ok, f"p2pc run --device kvm exited with {run.exit_code}: {h2core.last_line(run.stderr) or run.error}")
    c.require(
        run.stdout.strip() == API_VERSION,
        f"the job printed {h2core.excerpt(run.stdout, 200)!r}, not {API_VERSION} (KVM_GET_API_VERSION)",
    )


def _no_device(c: h2core.CheckScope, node: _Node) -> None:
    run = node.run(label="p2pc run, without --device kvm")
    c.evidence.update(exit_code=run.exit_code, stderr=h2core.last_line(run.stderr))
    c.require(run.exit_code is not None, f"p2pc run did not end: {run.error or 'timed out'}")
    c.require(
        run.exit_code != 0 and run.stdout.strip() != API_VERSION,
        "a job that did not ask for kvm opened /dev/kvm (it exited with 0)",
    )
    c.require(
        "/dev/kvm" in run.stderr and "No such file or directory" in run.stderr,
        f"the job that did not ask failed for another reason than a missing /dev/kvm: {h2core.last_line(run.stderr)}",
    )


def _turned_off(c: h2core.CheckScope, node: _Node, session: dict) -> None:
    session["off"] = True
    off = node.share("none")
    c.require(off.ok, f"p2pc-agent share set --devices none exited with {off.exit_code}: {h2core.last_line(off.stderr)}")
    estimate = node.estimate_until(False)
    c.evidence["estimate"] = {k: estimate.get(k) for k in ("feasible", "matching_nodes", "would_queue", "reason")}
    c.require(
        estimate.get("feasible") is False,
        f"{OFFER_WAIT_S} s after share set --devices none, p2pc estimate --device kvm is still feasible: another node "
        "of this hub offers kvm (the criterion needs this one to be the only one), or the node's InventoryUpdate did "
        "not reach the hub",
    )
    argv = [node.cli, "--json", "run", "--detach", "--device", DEVICE, "--image", IMAGE, "--", *COMMAND]
    submitted = node.ctx.exec(argv, label="p2pc run --detach --device kvm", timeout=60, env=node.env)
    c.require(submitted.ok, f"p2pc run --detach --device kvm exited with {submitted.exit_code}: {h2core.last_line(submitted.stderr)}")
    job = _json(submitted, "p2pc run --detach").get("id")
    c.require(isinstance(job, str) and job, "p2pc run --detach printed no job id")
    session["job"] = job
    c.evidence["job"] = job
    # Until it says why it waits, then several more looks: it stays queued, with that reason.
    deadline = time.monotonic() + OFFER_WAIT_S
    looks = 0
    while True:
        status = node.status(job)
        c.require(status.get("status") == "queued", f"with no node offering kvm the job is {status.get('status')!r}, not queued")
        code = status.get("reason_code")
        if code == REASON_CODE:
            looks += 1
            if looks > QUEUED_LOOKS:
                break
        else:
            c.require(
                looks == 0 and time.monotonic() < deadline,
                f"the queued job's reason_code is {code!r}, not {REASON_CODE} (a node whose agent is too old to offer "
                "devices makes it missing_capability)",
            )
        time.sleep(POLL_S)
    c.evidence.update(reason_code=status.get("reason_code"), reason=status.get("reason"))


def _turned_on(c: h2core.CheckScope, node: _Node, session: dict) -> None:
    job = session["job"]
    on = node.share(DEVICE)
    session["off"] = False
    c.require(on.ok, f"p2pc-agent share set --devices kvm exited with {on.exit_code}: {h2core.last_line(on.stderr)}")
    t0 = time.monotonic()
    ran = None
    while ran is None:
        status = node.status(job)
        elapsed = time.monotonic() - t0
        if status.get("status") in ("running", "succeeded"):
            ran = elapsed
        elif status.get("status") not in ("queued", "assigned") or elapsed >= RUN_LIMIT_S:
            raise h2core.CheckFailed(
                f"the job did not run within {RUN_LIMIT_S} s of share set --devices kvm: it is {status.get('status')!r} "
                f"({status.get('reason') or status.get('error') or 'no reason given'})"
            )
        else:
            time.sleep(POLL_S)
    c.timing("running_after_s", ran)
    deadline = time.monotonic() + JOB_WAIT_S
    while status.get("status") == "running" and time.monotonic() < deadline:
        time.sleep(POLL_S)
        status = node.status(job)
    c.require(status.get("status") == "succeeded", f"the job ended {status.get('status')!r}, not succeeded")
    session.pop("job")
    logs = node.ctx.exec([node.cli, "logs", job], label="p2pc logs", timeout=60, env=node.env)
    c.require(
        logs.ok and logs.stdout.strip() == API_VERSION,
        f"the job's log is {h2core.excerpt(logs.stdout, 200)!r}, not {API_VERSION} (KVM_GET_API_VERSION)",
    )


def _node_checks(res: h2core.Result, ctx) -> None:
    if not ctx.options.kvm_agent:
        res.add_check(ON_NODE, h2core.SKIP, NO_NODE)
        return
    h2core.REDACTOR.add_secret(os.environ.get("P2PC_API_KEY"))
    session: dict = {}
    try:
        with res.check(KVM_JOB) as c:
            session["node"] = node = _Node(ctx, ctx.binary("p2pc"))
            _kvm_job(c, node)
        with res.check(NO_DEVICE) as c:
            c.needs(KVM_JOB)
            _no_device(c, node)
        with res.check(TURNED_OFF) as c:
            c.needs(KVM_JOB)
            _turned_off(c, node, session)
        with res.check(TURNED_ON) as c:
            c.needs(TURNED_OFF)
            _turned_on(c, node, session)
    finally:
        node = session.get("node")
        if node is not None:
            if session.get("off"):
                node.share(DEVICE)  # as the criterion found it: opted in
            if session.get("job"):
                node.cancel(session["job"])


def run(ctx) -> h2core.Result:
    res = ctx.begin(ID, TITLE)
    h2si.add_test_check(res, ctx, TESTS, rows=ROWS)
    _loopback_check(res, ctx)
    _node_checks(res, ctx)
    return res
