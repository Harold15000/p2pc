# SPDX-License-Identifier: Apache-2.0
"""AC-H2-10: an update from release N to N+1 (test-signed) while the chat runs: the app, then the hub, then the joined
PC; identities, volumes and pairings survive; the chat comes back; a downgrade is refused.

Scripted part ("fixtures, version checks"): the tests of SI-H2-14 (template bundles), SI-H2-15 (the app's updater) and
SI-H2-22 (the web app's verification), the release dry run (two test-signed releases into one channel, checked with the
code the app and the hub verify with), the distro upgrade carrying the hub's and the agent's directories byte for
byte, and the app's rules that a distro is never downgraded and that a joined PC waits for its hub. The update of real
PCs is the protocol below.
"""

from __future__ import annotations

import sys

import h2core
import h2lab
import h2si
from h2manual import Measure, Protocol

ID = "AC-H2-10"
TITLE = "Update from N to N+1"
SPEC = (
    "Update from release N to N+1 (test-signed fixtures) while the chat runs: the app, then the hub, then the joined "
    "PC update in order; node and device identities, volumes and pairings survive; the chat comes back; a downgrade "
    "fixture is refused."
)
HOW = "**Scripted** in part (fixtures, version checks) + manual."
AUTOMATED = (
    "the tests of SI-H2-14, SI-H2-15 and SI-H2-22 pass (signatures, versions, rollbacks and downgrades refused)",
    "the release dry run publishes two test-signed releases into one channel and they verify with the app's and the "
    "hub's code; the distro upgrade keeps the hub's and the agent's directories byte for byte; a distro is never "
    "downgraded and a joined PC waits for its hub",
)

ROWS = ("SI-H2-14", "SI-H2-15", "SI-H2-22")
SELECTORS = (
    "scripts/release/tests/dry_run.rs",
    "crates/p2pc-wsl/src/upgrade_tests.rs::a_hub_pc_upgrade_carries_both_directories_byte_exact_and_keeps_one_verified_backup",
    "crates/p2pc-wsl/src/upgrade_tests.rs::every_refusal_before_the_unregister_leaves_the_old_distro_and_restarts_the_node",
    "apps/desktop/src-tauri/src/update/distro.rs::a_distro_is_never_downgraded",
    "apps/desktop/src-tauri/src/update/distro.rs::a_joined_pc_waits_for_its_hub",
)
SIGNED = "the tests of SI-H2-14, SI-H2-15 and SI-H2-22"
FIXTURES = "the release dry run, the distro upgrade and the update order"

_VERSION = (
    '`curl.exe -sS -H "Authorization: Bearer $env:P2PC_API_KEY" http://127.0.0.1:7477/v1/server` (the hub\'s '
    "`version`), each PC's P2PC version in Settings > Apps > Installed apps, and the second PC's "
    "`inventory.agent_version` in `p2pc --json machines show <id>`"
)
_IDENTITIES = (
    "`p2pc --json machines` (each node's `id`), `p2pc --json devices ls` (each device's `id` and `revoked_at`), "
    "`p2pc --json volumes` (each volume and its size)"
)

PROTOCOLS = (
    Protocol(
        key="n-to-n-plus-1",
        title="Update the hub PC and a joined PC while the chat runs",
        lab=(
            "two test-signed releases N and N+1 of a test channel, and a release N-1 signed with the same test key "
            "(the release manager builds them with the release pipeline and a test key, and publishes them to a test "
            "host the lab reaches over HTTPS: scripts/release/README.md)",
            h2lab.REFERENCE_PC + ", release N, the chat \"Ready\" (AC-H2-4)",
            h2lab.SECOND_PC + ", release N, joined (AC-H2-2)",
            "one paired phone",
            "the admin CLI on the hub PC (see the notes)",
        ),
        steps=(
            f"Write down before: {_VERSION}; {_IDENTITIES}. Save the JSON next to the sheet as before.json.",
            "On the phone, start a long answer in the chat and keep chatting during the update.",
            'Publish N+1 to the test channel. On the hub PC, open Settings, click "Check for updates", then '
            '"Install P2PC <N+1>"; when the app offers the node\'s update ("Update now", "Tonight at 03:00", '
            '"Later"), click "Update now". On the second PC do the same once its app offers it.',
            "Write down the time at which each of these happened: the hub PC's app restarted at N+1; the hub's "
            "`version` is N+1; the second PC's app restarted at N+1; its `agent_version` is N+1.",
            f"After: the same commands as before, saved as after.json. The node `id`s, the device `id`s and the "
            "volumes (names and sizes) must be the same; no device became revoked.",
            'On the phone: still paired (no pairing page); the chat comes back to "Ready" by itself or with "Restart", '
            "and answers a new message. Write down how long after the hub's update.",
            "Publish N-1 as the channel's newest. On both PCs click \"Check for updates\": no install is offered, the "
            "versions stay N+1, and the hub's `version` stays N+1.",
        ),
        measures=(
            Measure("order_kept", "The order was the hub PC's app, then the hub, then the joined PC", "yes_no", expect=True),
            Measure("node_ids_kept", "The same node ids before and after", "yes_no", expect=True),
            Measure("device_ids_kept", "The same device ids, none revoked", "yes_no", expect=True),
            Measure("volumes_kept", "The same volumes, with their sizes", "yes_no", expect=True),
            Measure("phone_still_paired", "The phone stayed paired", "yes_no", expect=True),
            Measure("chat_back", "The chat came back and answered", "yes_no", expect=True),
            Measure("chat_back_s", "From the hub's update to the chat answering again", "seconds"),
            Measure("downgrade_refused", "N-1 was not offered and nothing went back to it", "yes_no", expect=True),
            Measure("before_after", "before.json and after.json in one archive next to the sheet", "file", optional=True),
        ),
        notes=(
            h2lab.ADMIN_CLI,
            "The update endpoints and the release key are compiled into the app (scripts/release/README.md), so N "
            "and N+1 must be built for the test channel; a public release cannot be used for this.",
        ),
    ),
)


def run(ctx) -> h2core.Result:
    res = ctx.begin(ID, TITLE)
    h2si.add_test_check(res, ctx, SIGNED, rows=ROWS)
    h2si.add_test_check(res, ctx, FIXTURES, selectors=SELECTORS)
    ctx.add_manual(res, sys.modules[__name__])
    return res
