# SPDX-License-Identifier: Apache-2.0
"""AC-H2-16: live capacity on a fake node (spec H2 §8.10). An agent in ``available`` mode whose ``/proc`` and ``/sys``
are a test directory, joined to a test hub: the offer in ``GET /v1/nodes/{id}`` follows ``MemAvailable``, memory
pressure and the battery within the criterion's times, jobs wait with ``node_memory_low`` and ``node_on_battery``, a
running job is never touched, a lease that arrives just after a fall is answered ``memory_unavailable`` without an
attempt, and ``memory_mode = "fixed"`` changes nothing.

Scripted, in the run shared by every criterion (one ``cargo test`` run of the workspace):

* the integration test of the criterion, by name. It is the real agent (daemon, session, executor and live capacity
  monitor) against the real hub in one process, over a loopback connection; only the sandbox is a test double. It
  runs with the real times of §8.10, about 3 minutes;
* the tests of SI-H2-24: the offer's bound, the 5 s spacing, the hysteresis, the pressure and battery rules, what an
  ``InventoryUpdate`` carries, and the host report's refusals.

Nothing here needs a lab. The same on real machines is AC-H2-17.
"""

from __future__ import annotations

import h2core
import h2si

ID = "AC-H2-16"
TITLE = "Live capacity on a fake node"
SPEC = (
    "Live capacity on a fake node (§8.10, added 2026-12-18): an agent in `available` mode whose `/proc` and "
    "`/sys` are a test directory, joined to a test hub. Lowering `MemAvailable` by 4 GiB lowers "
    "`offered.memory_mb` in `GET /v1/nodes/{id}` within 10 s with `memory_limited_by` `free_memory`; a job that "
    "no longer fits stays `queued` with `reason_code` `node_memory_low` while a running job keeps running and "
    "ends `succeeded`; raising `MemAvailable` back places the job within 45 s. PSI `some avg10` 25 makes the "
    "offer 0 (`memory_pressure`) within 10 s, and 9 for 30 s brings it back. A system battery with no external "
    "power sets `battery_paused` within 10 s, a new job waits with `node_on_battery` and a running one finishes; "
    "with power back, the job is placed 60-75 s later. A lease that arrives just after `MemAvailable` fell is "
    "answered `memory_unavailable`, and no attempt is counted. With `memory_mode = \"fixed\"` none of this changes "
    "the offer."
)
HOW = "**Scripted**: an integration test that the module runs by name."
AUTOMATED = (
    "the integration test of the criterion passes: the real agent on a fake /proc and /sys, joined to the real hub in "
    "one process, with the real times of §8.10 (the offer follows MemAvailable, PSI and the battery; node_memory_low "
    "and node_on_battery; memory_unavailable without an attempt; fixed mode unchanged; no lease is ever touched)",
    "the tests of SI-H2-24 pass: the offer never exceeds the cap or free minus reserve, InventoryUpdates keep 5 s "
    "apart, the rise, pressure and battery rules hold over generated sequences, an InventoryUpdate carries only the "
    "offer, the cap, one reason and one bool, and host-report refuses what it must",
)
PROTOCOLS: tuple = ()

ROWS = ("SI-H2-24",)
SELECTORS = ("crates/p2pc-server/tests/live_capacity_agent.rs::ac_h2_16_live_capacity_on_a_fake_node",)
THE_TEST = "the integration test of the criterion: the real agent on a fake /proc and /sys against the real hub"
TESTS = "the tests of SI-H2-24 (only new placements stop; the hub learns only the offer and why)"


def run(ctx) -> h2core.Result:
    res = ctx.begin(ID, TITLE)
    h2si.add_test_check(res, ctx, THE_TEST, selectors=SELECTORS)
    h2si.add_test_check(res, ctx, TESTS, rows=ROWS)
    return res
