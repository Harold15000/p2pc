# SPDX-License-Identifier: Apache-2.0
"""AC-H2-8: Pause, Resume, Stop sharing and "Turn off my cloud" do what §8.4 says; a share change reaches
``GET /v1/nodes/{id}`` within 10 s.

Scripted part: the tests that hold §8.4 up, run in the shared ``cargo test`` runs: ``p2pc-agent share set`` (pause,
refusals), the agent's ``InventoryUpdate`` within seconds of a share change, the hub storing it and placing nothing on
a paused node, and the desktop app's controls and states. The harness cannot start an agent against its own hub (see
AC-H2-2), so the same through a real agent and the hub's API is the first protocol; the second is the app's UI.
"""

from __future__ import annotations

import sys

import h2core
import h2lab
import h2si
from h2manual import Measure, Protocol

ID = "AC-H2-8"
TITLE = "Pause, resume, stop sharing, turn off"
SPEC = (
    'Pause, resume, stop sharing and "Turn off my cloud" do what §8.4 says; a share change is visible in '
    "`GET /v1/nodes/{id}` within 10 s."
)
HOW = "**Scripted** (through `p2pc-agent share set` and the API) + manual (UI)."
AUTOMATED = (
    "the tests of §8.4's controls pass: p2pc-agent share set (pause, refusals), a share change sent as InventoryUpdate "
    "within seconds, the hub storing it and placing nothing on a paused node, and the desktop app's controls and states",
)

LIMIT_S = 10
SELECTORS = (
    "crates/p2pc-agent/tests/cli.rs::share_set_pauses_and_refuses_what_the_machine_does_not_have",
    "crates/p2pc-agent/tests/cli.rs::share_set_pauses_even_when_the_share_in_force_does_not_fit_the_machine",
    "crates/p2pc-agent/tests/connection.rs::a_share_change_sends_inventory_update_within_seconds",
    "crates/p2pc-agent/tests/connection.rs::a_paused_node_refuses_new_leases_with_draining_until_resumed",
    "crates/p2pc-agent/tests/connection.rs::a_resume_reconnects_at_once_so_the_hub_offers_the_queued_jobs_again",
    "crates/p2pc-server/tests/gateway.rs::inventory_updates_are_validated_and_stored",
    "crates/p2pc-server/tests/placement_h2.rs::a_node_its_owner_paused_gets_no_lease_until_it_is_resumed",
    "apps/desktop/src-tauri/src/node/control.rs::pause_and_resume_set_the_owner_s_pause_through_the_agent",
    "apps/desktop/src-tauri/src/node/control.rs::stop_sharing_and_turn_off_my_cloud_are_h1_s_stop",
    "apps/desktop/src-tauri/src/node/control.rs::stop_sharing_this_pc_pauses_then_cancels_this_node_s_jobs_and_the_hub_stays_up",
    "apps/desktop/src-tauri/src/node/control.rs::start_enables_and_starts_the_task",
    "apps/desktop/src-tauri/src/node/monitor.rs::the_app_follows_the_owner_s_pause",
    "apps/desktop/src-tauri/src/state.rs::pause_and_resume_on_every_pc",
    "apps/desktop/src-tauri/src/state.rs::a_joined_pc_offers_stop_sharing_and_no_hub_control",
    "apps/desktop/src-tauri/src/state.rs::stopped_offers_only_start_with_the_role_s_words",
)
TESTS = "the tests of §8.4's controls (agent, hub and desktop app)"

_TASK = "`Get-ScheduledTask -TaskName 'P2PC node' | Select-Object State` and `wsl -l -v`"

PROTOCOLS = (
    Protocol(
        key="share-change",
        title="A share change through p2pc-agent share set reaches GET /v1/nodes/{id}",
        lab=(h2lab.REFERENCE_PC, h2lab.SECOND_PC + ", joined (AC-H2-2)", "the admin CLI on the hub PC (see the notes)", h2lab.STOPWATCH),
        steps=(
            "On the hub PC, `p2pc --json machines` lists both nodes: write down the second PC's `id` and its "
            "`inventory.offered.cpu`.",
            f"On the second PC, in PowerShell: `{h2lab.AGENT} share set --cpu 2` (or any value other than the current "
            "one, at most its cores). Start the stopwatch when the command returns 0.",
            "On the hub PC, run `p2pc --json machines show <id>` every 2 s. Stop the stopwatch when "
            "`inventory.offered.cpu` is 2.",
            f"Pause the same way: `{h2lab.AGENT} share set --paused true`; `p2pc --json machines show <id>` shows "
            "`inventory.owner_paused` true within 10 s; the second PC's app shows \"Paused\" at its next look. Set it "
            "back with `--paused false` and the `--cpu` value you wrote down.",
        ),
        measures=(
            Measure("share_visible_s", "From share set to the new offer in GET /v1/nodes/{id}", "seconds", max=LIMIT_S),
            Measure("pause_visible", "owner_paused true within 10 s, and the app followed", "yes_no", expect=True),
        ),
        notes=(h2lab.ADMIN_CLI,),
    ),
    Protocol(
        key="hub-pc-controls",
        title="The hub PC's controls in the app",
        lab=(h2lab.REFERENCE_PC + ", the chat \"Ready\" (AC-H2-4)", "one paired phone", "the admin CLI on the hub PC (see the notes)"),
        steps=(
            'Open the tray menu and click "Pause": the window\'s state and the tray say "Paused" (yellow icon). The '
            "chat on the phone still answers. `p2pc --json run --detach --image docker.io/library/alpine:3.20 -- echo "
            "hi` stays `queued` (`p2pc --json status <id>` shows `reason_code` `node_paused` when this PC is the only "
            "node).",
            'Click "Resume": "Sharing" (green icon), and the queued job runs and succeeds.',
            'Click "Stop sharing this PC…" and confirm: the state is "Paused", the chat\'s job is cancelled (`p2pc '
            '--json jobs` shows it `cancelled`), and the phone still opens P2PC and lists the jobs: the hub stays up. '
            'Click "Resume".',
            'Click "Turn off my cloud…": the confirmation says that the phone and the other PCs lose the cloud until it '
            f'is turned on. Confirm: the state is "Stopped" (grey icon); {_TASK} show the task disabled and '
            "p2pc-node stopped; the phone says it cannot reach the hub.",
            'Click "Turn on my cloud": back to "Sharing"; the phone reaches the hub again within 2 minutes.',
        ),
        measures=(
            Measure("pause_keeps_running_work", "Paused: the chat kept answering and the new job stayed queued", "yes_no", expect=True),
            Measure("resume_places_work", "Resumed: the queued job ran", "yes_no", expect=True),
            Measure("stop_sharing_this_pc", "Stop sharing this PC: paused, its jobs cancelled, the hub up", "yes_no", expect=True),
            Measure("turn_off", "Turn off my cloud: confirmation, Stopped, task disabled, distro stopped, phone cut off", "yes_no", expect=True),
            Measure("turn_on", "Turn on my cloud: Sharing, the phone back", "yes_no", expect=True),
        ),
        notes=(h2lab.ADMIN_CLI,),
    ),
    Protocol(
        key="joined-pc-controls",
        title="The joined PC's controls in the app",
        lab=(h2lab.SECOND_PC + ", joined (AC-H2-2)", "the admin CLI on the hub PC (see the notes)"),
        steps=(
            'On the second PC click "Pause", then "Resume": "Paused", then "Sharing"; `p2pc --json machines show <id>` '
            "on the hub PC follows (`inventory.owner_paused`).",
            "Start a job that runs there for 10 minutes: pause the hub PC, then `p2pc --json run --detach --image "
            "docker.io/library/alpine:3.20 -- sleep 600`; resume the hub PC once the job runs on the second PC.",
            'On the second PC click "Stop sharing…": the app asks for a confirmation because something runs. Confirm: '
            f'"Stopped" (grey icon); {_TASK} show the task disabled and p2pc-node stopped; the hub lists the node '
            "`offline` and the job goes back to `queued` or runs elsewhere (no checkpointing).",
            'Click "Start sharing": "Sharing" again; the hub lists the node `online`.',
        ),
        measures=(
            Measure("pause_resume", "Pause and Resume worked and the hub followed", "yes_no", expect=True),
            Measure("stop_asked", "Stop sharing asked for a confirmation while the job ran", "yes_no", expect=True),
            Measure("stopped_for_real", "Stopped: task disabled, distro stopped, node offline, job retried", "yes_no", expect=True),
            Measure("start_sharing", "Start sharing: Sharing again, node online", "yes_no", expect=True),
        ),
        notes=(h2lab.ADMIN_CLI,),
    ),
)


def run(ctx) -> h2core.Result:
    res = ctx.begin(ID, TITLE)
    h2si.add_test_check(res, ctx, TESTS, selectors=SELECTORS)
    ctx.add_manual(res, sys.modules[__name__])
    return res
