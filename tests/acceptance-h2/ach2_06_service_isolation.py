# SPDX-License-Identifier: Apache-2.0
"""AC-H2-6: the chat service's port is closed from the distro's network namespace, the Windows host and a LAN machine;
the container runs with ``--network=none``; the port works through ``p2pc service connect``.

Scripted part: the tests of SI-H2-10 (the golden argv test of ``--network=none`` runs everywhere; the scan through
the ingress bridge needs real Podman and is ``#[ignore]``d, so it shows as a skip here: run the harness on a test node
with ``--include-ignored``). The same checks on the lab's real PCs are the protocol below: the Windows host and the LAN
machine are out of reach of a Linux harness.
"""

from __future__ import annotations

import sys

import h2core
import h2lab
import h2si
from h2manual import Measure, Protocol

ID = "AC-H2-6"
TITLE = "Service isolation"
SPEC = (
    "Service isolation: the chat port is closed from the distro's network namespace, the Windows host and the LAN "
    "machine; `podman inspect` shows `--network=none`; the port works through `p2pc service connect`."
)
HOW = "**Scripted**."
AUTOMATED = (
    "the tests of SI-H2-10 pass: a service container keeps --network=none (golden argv test) and, on a test node with "
    "Podman (--include-ignored), its port answers only through the ingress bridge",
)

ROWS = ("SI-H2-10",)
SI_TESTS = "the tests of SI-H2-10 (--network=none and the ingress bridge)"
CHAT_PORT = 11434

_DISTRO = "wsl.exe -d p2pc-node -u root --exec"

PROTOCOLS = (
    Protocol(
        key="port-scan",
        title="The chat port from the distro, the Windows host and the LAN, and through the bridge",
        lab=(
            h2lab.REFERENCE_PC + ", with the private chat \"Ready\" (AC-H2-4)",
            h2lab.LAN_MACHINE,
            "the admin CLI on the hub PC (see the notes)",
        ),
        steps=(
            f"In PowerShell on the hub PC: `{_DISTRO} /usr/bin/podman ps --format '{{{{.ID}}}} {{{{.Image}}}}'`. "
            "Write down the ID of the container whose image is Ollama's.",
            f"`{_DISTRO} /usr/bin/podman inspect --format '{{{{.HostConfig.NetworkMode}}}}' <ID>` must print `none`.",
            f"From the distro's network namespace: `{_DISTRO} /bin/bash -c 'exec 3<>/dev/tcp/127.0.0.1/{CHAT_PORT}'` "
            "must fail with \"Connection refused\". Then run "
            f"`{_DISTRO} /usr/local/sbin/p2pc-test-distro`: its `listeners` check must PASS.",
            f"From the Windows host: `Test-NetConnection -ComputerName localhost -Port {CHAT_PORT}` and, with the "
            f"distro's address from `{_DISTRO} /bin/hostname -I`, `Test-NetConnection -ComputerName <that address> "
            f"-Port {CHAT_PORT}`: both must say `TcpTestSucceeded : False`.",
            "From the LAN machine, with the hub PC's LAN address: `nmap -Pn -p- --min-rate 1000 <address>` once "
            "before you start the chat (stop it, scan, start it again) and once with the chat \"Ready\". The two "
            f"lists of open ports must be the same, and {CHAT_PORT} must not be open.",
            "Through the bridge: `p2pc --json jobs --status running` lists the chat's job, named \"Private AI chat\": "
            f"write down its `id`. Run `p2pc service connect <id> --port {CHAT_PORT}`: it prints \"listening on "
            "127.0.0.1:<local port>\". In a second window, "
            "`curl.exe -sS http://127.0.0.1:<local port>/api/version` must print Ollama's version as JSON.",
        ),
        measures=(
            Measure("network_none", "podman inspect shows the network mode none", "yes_no", expect=True),
            Measure("closed_in_distro", "Connection refused from the distro's namespace, and the listeners check passed", "yes_no", expect=True),
            Measure("closed_from_windows", "Both Test-NetConnection runs said TcpTestSucceeded False", "yes_no", expect=True),
            Measure("ports_opened_on_lan", "Ports open on the LAN with the chat running that were not open before", "count", max=0),
            Measure("works_through_connect", "curl through p2pc service connect got Ollama's version", "yes_no", expect=True),
        ),
        notes=(h2lab.ADMIN_CLI,),
    ),
)


def run(ctx) -> h2core.Result:
    res = ctx.begin(ID, TITLE)
    h2si.add_test_check(res, ctx, SI_TESTS, rows=ROWS)
    ctx.add_manual(res, sys.modules[__name__])
    return res
