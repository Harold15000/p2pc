# SPDX-License-Identifier: Apache-2.0
"""AC-H2-7: revoking one device closes its connections and streams within 5 s and refuses it afterwards; the other
device is unaffected.

The scripted part runs a real hub (``p2pc-server``) and two real native devices (``p2pc-device-test-client``,
crates/p2pc-device) on loopback (``h2local``). Each device holds one stream open, a follow of the log of a job that
stays queued (the hub has no node, so the job never runs and the follow never ends by itself), and sends
``GET /v1/server`` five times a second. The harness then revokes device A with ``DELETE /v1/devices/{id}``, the call
the hub PC's app makes, and checks, against the clock started just before that call:

* A reports ``stream_closed`` and ``closed`` with the reason ``not_paired`` within 5 s;
* A's next connection is refused with ``not_paired`` and it exits with 3;
* B goes on: its later requests all answer 200, it sees no close, and it still holds its stream when it stops.

The manual part repeats it by hand on a phone in the middle of a chat answer.
"""

from __future__ import annotations

import sys
import time

import h2core
import h2lab
import h2local
from h2manual import Measure, Protocol

ID = "AC-H2-7"
TITLE = "Revocation"
SPEC = (
    "Revocation: two test devices (native `p2pc-device` clients); revoking one closes its connections and streams "
    "within 5 s and refuses it afterwards; the other is unaffected. Repeated by hand mid-chat on the phone."
)
HOW = "**Scripted** + manual."
AUTOMATED = (
    "a hub on loopback and two native test devices, each holding a log stream open: revoking one closes its "
    "connection and its stream within 5 s with not_paired, and its next connection is refused (exit 3); the other "
    "keeps its stream and gets 200 on every later request",
)

LIMIT_S = 5.0
SETUP = "a hub on loopback and two paired test devices, each holding a stream"
CLOSE = "revoking device A closes its connection and its stream within 5 s"
REFUSED = "device A is refused afterwards (not_paired)"
UNAFFECTED = "device B is unaffected"

# A job that can never be placed (the hub has no node), so its log follow stays open.
QUEUED_JOB = {
    "image": "docker.io/library/alpine:3.20",
    "command": ["true"],
    "resources": {"cpu": 1, "memory_mb": 1024, "gpu": 0},
}

PROTOCOLS = (
    Protocol(
        key="mid-chat",
        title="Revoke the phone in the middle of a chat answer",
        lab=(
            "the reference PC as the hub with the private chat running (AC-H2-4)",
            "the iPhone and the Android phone, both paired (AC-H2-3), on 4G/5G with Wi-Fi off",
            "the admin CLI on the hub PC (see the notes)",
            "a stopwatch, and the iPhone's screen recording",
        ),
        steps=(
            "With the admin CLI, run `p2pc --json devices ls` and write down the iPhone's `id` (`dev_…`). Type "
            "`p2pc devices revoke <that id>` without pressing Enter yet.",
            "Start the iPhone's screen recording. On the iPhone, open the chat and send a question that needs a long "
            "answer (for example \"Write 30 numbered sentences about the sea\").",
            "While the answer is still streaming, press Enter on the hub PC and start the stopwatch.",
            "Stop the stopwatch when the answer stops growing on the iPhone (check it on the recording). Record the "
            "time.",
            "On the iPhone, send another message: it must fail, and the web app must say that this phone is no "
            "longer paired (it offers to pair again). Reloading the page must not bring the chat back.",
            "On the Android phone, send a message in the same chat: the answer must stream normally.",
        ),
        measures=(
            Measure("stream_stopped_s", "Time from the confirmed revocation to the answer stopping on the iPhone", "seconds", max=LIMIT_S),
            Measure("revoked_phone_refused", "The revoked iPhone could not send again and was told it is no longer paired", "yes_no", expect=True),
            Measure("other_phone_unaffected", "The Android phone's chat kept working", "yes_no", expect=True),
        ),
        notes=(
            "The desktop app lists phones with \"Revoke\" only in the first run's \"Add my phone\" step, so the hub "
            "PC revokes here with the CLI (the same DELETE /v1/devices/{id} as the app).",
            h2lab.ADMIN_CLI,
        ),
    ),
)


def _last(dev: h2local.TestDevice) -> str:
    evs = [e for e in dev.events() if e.get("event") != "request"]
    tail = {k: v for k, v in (evs[-1] if evs else {}).items() if k != "_t"}
    return f"last event {tail or 'none'}; stderr: {dev.stderr_tail() or 'empty'}"


def _start(ctx, res: h2core.Result, c: h2core.CheckScope, session: dict) -> None:
    server, client = ctx.binary("p2pc-server"), ctx.binary("p2pc-device-test-client")
    hub = h2local.LocalHub(server, ctx.temp_dir("p2pc-h2-hub-"), record=res.record_step)
    session["hub"] = hub
    try:
        hub.start()
    except h2local.HubError as e:
        raise h2core.CheckFailed(str(e)) from None
    status, job = hub.api("POST", "/v1/jobs", QUEUED_JOB)
    c.require(status == 201 and isinstance(job, dict) and job.get("status") == "queued", f"POST /v1/jobs answered {status}")
    follow = f"/v1/jobs/{job['id']}/logs?follow=true"
    for name in ("a", "b"):
        ticket = hub.pairing_ticket(f"acc-h2-7-{name}", scopes=["jobs:read"])
        dev = h2local.TestDevice(client, ticket, label=f"acc-h2-7-{name}", hub_addrs=hub.sockets, follow=[follow])
        session[name] = dev
        dev.start()
    for name in ("a", "b"):
        dev = session[name]
        ok = dev.wait_until(lambda: dev.count("stream_open") >= 1 and dev.count("request", status=200) >= 3, 60)
        c.require(ok, f"device {name.upper()} did not pair, hold its stream and get three 200s within 60 s: {_last(dev)}")
    c.evidence.update(hub_sockets=hub.sockets, held_stream="a log follow of a queued job")


def run(ctx) -> h2core.Result:
    res = ctx.begin(ID, TITLE)
    session: dict = {}
    try:
        with res.check(SETUP) as c:
            _start(ctx, res, c, session)

        with res.check(CLOSE) as c:
            c.needs(SETUP)
            hub, a = session["hub"], session["a"]
            device_a = a.events("paired")[0]["device_id"]
            session["device_a"] = device_a
            t0 = time.monotonic()
            status, _ = hub.api("DELETE", f"/v1/devices/{device_a}")
            c.require(status == 204, f"DELETE /v1/devices/{{id}} answered {status}, not 204")
            left = lambda: max(0.0, t0 + LIMIT_S - time.monotonic())  # noqa: E731
            closed = a.wait_for(lambda e: e.get("event") == "closed", timeout=left())
            stream = a.wait_for(lambda e: e.get("event") == "stream_closed", timeout=left())
            if closed:
                c.timing("connection_closed_after_s", closed["_t"] - t0)
            if stream:
                c.timing("stream_closed_after_s", stream["_t"] - t0)
            c.require(closed, f"device A's connection was still open {LIMIT_S:.0f} s after the revocation: {_last(a)}")
            c.require(stream, f"device A's held stream was still open {LIMIT_S:.0f} s after the revocation: {_last(a)}")
            c.require(closed["_t"] - t0 <= LIMIT_S and stream["_t"] - t0 <= LIMIT_S, "closed later than 5 s")
            c.require(
                closed.get("reason") == "not_paired" and stream.get("reason") == "not_paired",
                f"closed with {closed.get('reason')!r} and {stream.get('reason')!r}, not not_paired",
            )

        with res.check(REFUSED) as c:
            c.needs(CLOSE)
            hub, a = session["hub"], session["a"]
            refused = a.wait_for(lambda e: e.get("event") == "refused", timeout=15)
            c.require(refused, f"device A's next connection was not refused: {_last(a)}")
            c.require(refused.get("reason") == "not_paired", f"refused with {refused.get('reason')!r}, not not_paired")
            code = a.exited(15)
            c.evidence["exit_code"] = code
            c.require(code == 3, f"device A exited with {code}, not 3 (not_paired)")
            rows = [d for d in hub.devices() if d.get("id") == session["device_a"]]
            c.require(not rows or rows[0].get("revoked_at"), "GET /v1/devices still lists device A as live")

        with res.check(UNAFFECTED) as c:
            c.needs(CLOSE)
            b = session["b"]
            seen = len(b.events("request"))
            # Look several times after the transition, not once: five more requests, each answered.
            ok = b.wait_until(lambda: len(b.events("request")) >= seen + 5, timeout=30)
            c.require(ok, f"device B made fewer than 5 requests in 30 s after the revocation: {_last(b)}")
            later = b.events("request")[seen:]
            c.evidence["requests_after_revocation"] = len(later)
            c.require(all(e.get("status") == 200 for e in later), f"device B got {sorted({str(e.get('status', e.get('error'))) for e in later})}")
            ends = [e["event"] for e in b.events() if e.get("event") in ("closed", "stream_closed", "refused", "error")]
            c.require(not ends, f"device B saw {', '.join(ends)}")
            code = b.stop(15)
            stopped = b.events("stopped")
            c.evidence.update(exit_code=code, held_streams_at_stop=stopped[0].get("streams") if stopped else None)
            c.require(code == 0 and stopped and stopped[0].get("streams") == 1, f"device B stopped with exit {code} and {stopped[0].get('streams') if stopped else 'no'} held stream(s), expected 0 and 1")
    finally:
        for name in ("a", "b"):
            if name in session:
                session[name].stop(10)
        if "hub" in session:
            session["hub"].stop()

    ctx.add_manual(res, sys.modules[__name__])
    return res
