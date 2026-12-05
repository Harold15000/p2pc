# SPDX-License-Identifier: Apache-2.0
"""E11 part 2b (spec H2 §18): the template service launched by the agent with ``--network=none``, the ingress bridge and
a volume: healthy within 60 s with the model cached (H), downloads through the egress proxy, no port reachable except
through the bridge. Part of T2-60's acceptance; a precondition of nothing.

Scripted part: the agent's tests against real Podman (``crates/p2pc-agent/tests/podman_real.rs``): a service port
reached only through the ingress bridge, ``--network=none`` blocking the internet, and a volume that persists and
refuses a planted link. They are ``#[ignore]``d (they need Podman): run the harness on a test node with
``--include-ignored``. The timing and the downloads need the reference PC: the protocol.
"""

from __future__ import annotations

import sys

import h2core
import h2lab
import h2si
from h2manual import Measure, Protocol

ID = "E11-2b"
TITLE = "E11 part 2b: the template service in the WSL2 distro"
SPEC = (
    "**Part 2b (after T2-22, part of T2-60's acceptance; a precondition of nothing):** the template service launched "
    "by the agent with `--network=none`, the ingress bridge and a volume."
)
HOW = (
    "Part 2b: healthy ≤ 60 s with cached model **(H)**; downloads work through the egress proxy; no port reachable "
    "except through the bridge."
)
AUTOMATED = (
    "the agent's tests against real Podman pass (on a test node, --include-ignored): a service port reached only "
    "through the ingress bridge, --network=none blocking the internet, a volume that persists between jobs and "
    "refuses a planted link",
)

LIMIT_S = 60
SELECTORS = (
    "crates/p2pc-agent/tests/podman_real.rs::a_service_port_is_reached_only_through_the_ingress_bridge",
    "crates/p2pc-agent/tests/podman_real.rs::si3_network_none_blocks_the_internet",
    "crates/p2pc-agent/tests/podman_real.rs::si_h2_9_a_volume_persists_between_jobs_and_a_planted_link_refuses_the_next_mount",
)
TESTS = "the agent's tests against real Podman: bridge, --network=none, volume"

_DISTRO = "wsl.exe -d p2pc-node -u root --exec"

PROTOCOLS = (
    Protocol(
        key="service-in-the-distro",
        title="The chat service in the distro: cached start, downloads through the proxy, ports only through the bridge",
        lab=(h2lab.REFERENCE_PC + ", the chat model downloaded once (AC-H2-4)", "one paired phone", "the admin CLI on the hub PC (see the notes)"),
        steps=(
            f"With the chat \"Ready\": `{_DISTRO} /usr/bin/podman ps --format '{{{{.ID}}}} {{{{.Image}}}}'` gives the "
            f"Ollama container's ID; `{_DISTRO} /usr/bin/podman inspect --format '{{{{.HostConfig.NetworkMode}}}} "
            "{{range .Mounts}}{{.Destination}} {{end}}' <ID>` must print `none` and a mount under `/volumes/models`.",
            'On the phone, "Private chat": tap "Stop the chat service", wait for "Start the chat", tap it and time '
            'to "Ready" (three times; write down the slowest).',
            'Tap "Stop the chat service", choose the "Model" that was never downloaded on this PC and tap "Start the '
            'chat": the download reaches "Ready". The container has no network of its own, so the model came through '
            "the agent's egress proxy.",
            f"`{_DISTRO} /bin/bash -c 'exec 3<>/dev/tcp/127.0.0.1/11434'` fails with \"Connection refused\", and "
            "`p2pc service connect <the chat's job id> --port 11434` serves Ollama's `/api/version` on its local port "
            "(AC-H2-6 has the scans from Windows and the LAN).",
        ),
        measures=(
            Measure("network_none_and_volume", "podman inspect showed network none and the models volume", "yes_no", expect=True),
            Measure("cached_start_s", 'The slowest of three cached starts, to "Ready"', "seconds", max=LIMIT_S, hypothesis=True),
            Measure("download_through_proxy", "A model never downloaded on this PC downloaded and the chat answered", "yes_no", expect=True),
            Measure("only_through_bridge", "Refused from the distro, and served through p2pc service connect", "yes_no", expect=True),
        ),
        notes=(h2lab.ADMIN_CLI,),
    ),
)


def run(ctx) -> h2core.Result:
    res = ctx.begin(ID, TITLE)
    h2si.add_test_check(res, ctx, TESTS, selectors=SELECTORS)
    ctx.add_manual(res, sys.modules[__name__])
    return res
