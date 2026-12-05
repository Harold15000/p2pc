# SPDX-License-Identifier: Apache-2.0
"""AC-H2-9: uninstalling leaves nothing but its log; a failed upgrade's backup is kept and listed unless the box is
ticked; a joined PC leaves the hub's list; uninstalling the hub PC removes a connected joined PC (its agent exits 7,
``node_removed``), and a joined PC that was offline reaches ``hub_gone`` with an injected 14-day clock.

Scripted part: the tests of §8.7 and §8.8 in the shared ``cargo test`` runs (the cleanup's order and its backup rule,
only the app's own folders and values removed, the hub PC deleting the other nodes first, the agent's exit 7 on
``not_enrolled`` and the hub sending it, and the app's 14-day count with an injected clock). The before/after inventory
needs the clean Windows VM: the protocols below give the PowerShell commands.
"""

from __future__ import annotations

import sys

import h2core
import h2lab
import h2si
from h2manual import Measure, Protocol

ID = "AC-H2-9"
TITLE = "Uninstall"
SPEC = (
    "Uninstall leaves nothing: a before/after inventory of the user profile, `HKCU`, scheduled tasks and `wsl -l -v` "
    "on the VM differs only by the uninstall log in `%TEMP%`; with a planted failed-upgrade backup, it is kept (and "
    "listed) by default and deleted with the checkbox (§8.7); a joined PC disappears from the hub's node list. "
    "Uninstalling the hub PC makes a connected joined PC's agent exit 7 (`node_removed`), and a joined PC kept offline "
    "during it reaches `hub_gone` with an injected 14-day clock."
)
HOW = "**Scripted**."
AUTOMATED = (
    "the tests of §8.7 and §8.8 pass: the cleanup's order and backup rule, only the app's own folders and values "
    "removed, the hub PC deleting every other node first, a deleted node's agent told not_enrolled and exiting 7, and "
    "the app's 14-day hub_gone count with an injected clock",
)

SELECTORS = (
    "apps/desktop/src-tauri/src/uninstall/tests.rs::the_hub_pc_deletes_every_other_node_before_anything_is_stopped",
    "apps/desktop/src-tauri/src/uninstall/tests.rs::without_the_hub_checkbox_nothing_happens_and_the_uninstall_stops",
    "apps/desktop/src-tauri/src/uninstall/tests.rs::a_joined_pc_leaves_best_effort_then_removes_the_node",
    "apps/desktop/src-tauri/src/uninstall/tests.rs::a_failed_upgrade_s_backup_is_kept_and_named_unless_the_box_is_ticked",
    "apps/desktop/src-tauri/src/uninstall/tests.rs::the_confirmation_names_the_consequence_and_each_kept_backup",
    "apps/desktop/src-tauri/src/uninstall/host.rs::only_this_app_s_folders_and_values_are_removed",
    "crates/p2pc-wsl/src/uninstall.rs::the_task_goes_first_then_the_distro_then_the_folder_keeping_a_failed_upgrade_s_backup",
    "crates/p2pc-wsl/src/uninstall.rs::with_the_box_ticked_the_folder_goes_entirely",
    "crates/p2pc-server/tests/gateway.rs::deletion_closes_the_connection_and_not_enrolled_is_identical_for_deleted_and_unknown",
    "crates/p2pc-agent/tests/connection.rs::not_enrolled_and_agent_too_old_stop_the_agent_with_their_exit_codes",
    "apps/desktop/src-tauri/src/node/monitor.rs::a_status_that_says_not_enrolled_is_a_removed_node",
    "apps/desktop/src-tauri/src/node/monitor.rs::fourteen_days_of_hub_unreachable_stop_the_node_and_are_hub_gone",
    "apps/desktop/src-tauri/src/node/monitor.rs::hub_gone_is_remembered_until_the_user_starts_the_node_again",
)
TESTS = "the tests of the uninstall (§8.7) and of node_removed and hub_gone (§8.8)"

# 14 days less one minute: the app's next minute of looks (one every 10 s) completes the 14 days.
PLANTED_TIMER = '{"version":1,"unreachable_secs":1209540,"gone":false}'

_INV = "C:\\p2pc-inventory"


def _inventory(name: str) -> str:
    return (
        f"Take the inventory `{name}` (PowerShell, as the VM's user): `New-Item -ItemType Directory -Force {_INV}`; "
        "`Get-ChildItem -LiteralPath $env:USERPROFILE -Recurse -Force -ErrorAction SilentlyContinue | ForEach-Object "
        f"FullName | Sort-Object | Set-Content {_INV}\\{name}-profile.txt`; `Get-ChildItem -Path HKCU:\\ -Recurse "
        f"-ErrorAction SilentlyContinue | ForEach-Object Name | Sort-Object | Set-Content {_INV}\\{name}-hkcu.txt`; "
        "`Get-ItemProperty HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run, "
        "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce -ErrorAction SilentlyContinue | Out-String "
        f"-Width 400 | Set-Content {_INV}\\{name}-run.txt`; `Get-ScheduledTask | ForEach-Object {{ $_.TaskPath + "
        f"$_.TaskName }} | Sort-Object | Set-Content {_INV}\\{name}-tasks.txt`; `wsl -l -v > {_INV}\\{name}-wsl.txt`."
    )


def _compare(a: str, b: str) -> str:
    return (
        f"Compare `{a}` with `{b}`, for each of profile, hkcu, run, tasks and wsl: `Compare-Object (Get-Content "
        f"{_INV}\\{a}-profile.txt) (Get-Content {_INV}\\{b}-profile.txt) | Out-String -Width 400` (and the same "
        "for the other four)."
    )
_BACKUP = (
    "Plant a failed upgrade's backup: quit P2PC from the tray (\"Quit\"), then `New-Item -ItemType File -Force "
    "\"$env:LOCALAPPDATA\\P2PC\\backups\\p2pc-state-20260101000000.tar\"`."
)
_UNINSTALL_HUB = (
    'Uninstall from Settings > Apps > Installed apps > P2PC > Uninstall. In P2PC\'s confirmation tick "I understand: '
    'delete my cloud"'
)

PROTOCOLS = (
    Protocol(
        key="inventory-backup-kept",
        title="Uninstall on the clean VM: nothing left but the log; the failed upgrade's backup kept and listed",
        lab=(h2lab.CLEAN_VM + " (WSL installed, no distribution)", "the release installer"),
        steps=(
            _inventory("control1"),
            "Wait 10 minutes without touching the VM, then take the inventory `control2` the same way. "
            + _compare("control1", "control2")
            + " Every difference between them is Windows' own: keep that list (the control list).",
            "Take the inventory `before`. Install P2PC and finish the first run with \"Create my cloud\" (AC-H2-1).",
            _BACKUP,
            _UNINSTALL_HUB + ' and leave "Also delete these backups" unticked: the confirmation must list the planted '
            "backup by its full path. Write down the name of the uninstall log `%TEMP%\\p2pc-uninstall-<time>.log`.",
            'At "P2PC was removed from this PC." the page names the kept backup. Take the inventory `after`.',
            _compare("before", "after") + " Leave out the differences of the control list, the uninstall log, and "
            "the kept backup with the folders that hold it "
            "(`%LOCALAPPDATA%\\P2PC\\backups` and `%LOCALAPPDATA%\\P2PC`). Count what remains.",
        ),
        measures=(
            Measure("backup_listed", "The confirmation listed the planted backup with \"Also delete these backups\" unticked", "yes_no", expect=True),
            Measure("backup_kept", "The backup was still there afterwards, and the final page named it", "yes_no", expect=True),
            Measure("differences_left", "Differences left after leaving out the control list, the log and the kept backup", "count", max=0),
        ),
        notes=(
            f"The inventory files live in {_INV}, outside the user profile, so that they are not part of it.",
            "The VM's own changes (the control list) are usually under AppData\\Local\\Microsoft and the registry's "
            "Explorer keys: anything that names P2PC, p2pc-node or p2pc.desktop is never Windows' own.",
        ),
    ),
    Protocol(
        key="inventory-backup-deleted",
        title="Uninstall with \"Also delete these backups\" ticked: only the log is left",
        lab=(h2lab.CLEAN_VM + ", after the protocol above (control list taken)", "the release installer"),
        steps=(
            "Delete `%LOCALAPPDATA%\\P2PC` (left by the protocol above) and the earlier uninstall log.",
            _inventory("before2"),
            "Install P2PC and create a cloud again. " + _BACKUP,
            _UNINSTALL_HUB + ' and tick "Also delete these backups".',
            "Take the inventory `after2` the same way. " + _compare("before2", "after2") + " Leave out the "
            "differences of the control list and the uninstall log. Count what remains.",
        ),
        measures=(
            Measure("backup_deleted", "The planted backup and %LOCALAPPDATA%\\P2PC are gone", "yes_no", expect=True),
            Measure("differences_left", "Differences left after leaving out the control list and the uninstall log", "count", max=0),
        ),
    ),
    Protocol(
        key="joined-pc-leaves",
        title="Uninstalling a joined PC removes it from the hub's list",
        lab=(h2lab.REFERENCE_PC, h2lab.SECOND_PC + ", joined (AC-H2-2) and online", "the admin CLI on the hub PC (see the notes)"),
        steps=(
            "`p2pc --json machines` lists the second PC: write down its `id`.",
            "Uninstall P2PC on the second PC (Settings > Apps > Installed apps > P2PC > Uninstall) and confirm.",
            "Within 1 minute `p2pc --json machines` no longer lists that `id`, and `p2pc machines show <id>` says it "
            "does not exist.",
        ),
        measures=(Measure("gone_from_hub", "The joined PC disappeared from the hub's node list", "yes_no", expect=True),),
        notes=(h2lab.ADMIN_CLI,),
    ),
    Protocol(
        key="hub-uninstall",
        title="Uninstalling the hub PC: node_removed on a connected joined PC, hub_gone on one that was offline",
        lab=(
            h2lab.REFERENCE_PC,
            h2lab.SECOND_PC + ", joined and online",
            h2lab.CLEAN_VM.replace("restored from its snapshot", "joined to the same cloud (AC-H2-2)"),
        ),
        steps=(
            "Disconnect the VM's network (the hypervisor's network switch), so that it is offline during the "
            "uninstall.",
            _UNINSTALL_HUB + " and confirm.",
            'Within 2 minutes the second PC\'s app shows "This PC was removed from your cloud." (its agent exited 7, '
            "`not_enrolled`).",
            "On the VM, quit P2PC from the tray (\"Quit\") and write the injected clock: `Set-Content -NoNewline "
            f"\"$env:LOCALAPPDATA\\P2PC\\hub-unreachable.json\" '{PLANTED_TIMER}'` (14 days less one minute). "
            "Connect the VM's network again and start P2PC from the Start menu.",
            'Within 3 minutes the VM\'s app shows "Your cloud is gone: remove P2PC from this PC, or join another '
            'cloud." with "Remove" and "Join another cloud", and its state is no longer "Sharing".',
        ),
        measures=(
            Measure("connected_pc_removed", 'The connected joined PC showed "This PC was removed from your cloud."', "yes_no", expect=True),
            Measure("offline_pc_hub_gone", "The PC that was offline reached \"Your cloud is gone…\" with the injected clock", "yes_no", expect=True),
        ),
        notes=(
            "The app keeps the time its agent has tried to reach the hub in %LOCALAPPDATA%\\P2PC\\hub-unreachable.json "
            "and reads it at start; it looks at the node every 10 s.",
        ),
    ),
)


def run(ctx) -> h2core.Result:
    res = ctx.begin(ID, TITLE)
    h2si.add_test_check(res, ctx, TESTS, selectors=SELECTORS)
    ctx.add_manual(res, sys.modules[__name__])
    return res
