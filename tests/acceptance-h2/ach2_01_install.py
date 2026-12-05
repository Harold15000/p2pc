# SPDX-License-Identifier: Apache-2.0
"""AC-H2-1: install to "Your cloud is ready" in at most 5 minutes (restart time excluded), with at most one restart
and one UAC prompt, on the clean VM without WSL and with WSL already installed.

Nothing here can be scripted on Linux: it is two timed runs on the clean Windows 11 VM.
"""

from __future__ import annotations

import sys

import h2core
import h2lab
from h2manual import Measure, Protocol

ID = "AC-H2-1"
TITLE = "Install on a clean Windows 11"
SPEC = (
    'Install to "Your cloud is ready": ≤ 5 min (reboot time excluded), ≤ 1 reboot, ≤ 1 UAC prompt; on the clean VM '
    "both without WSL and with WSL already installed."
)
HOW = "**Manual**, timed; the app logs step timestamps, which the sheet copies."
AUTOMATED: tuple[str, ...] = ()

LIMIT_S = 300


def _install(key: str, title: str, snapshot: str, wsl_status: str) -> Protocol:
    return Protocol(
        key=key,
        title=title,
        lab=(h2lab.CLEAN_VM, "the release installer (`P2PC_<version>_x64-setup.exe`) and its published SHA-256", h2lab.STOPWATCH),
        steps=(
            f"Restore the VM to {snapshot}. In PowerShell, `wsl --status` must say {wsl_status}. The VM needs the "
            "internet (the first run downloads the distro image).",
            "Copy the installer onto the VM and compare `Get-FileHash .\\P2PC_<version>_x64-setup.exe` with the "
            "published SHA-256. Start the screen recording.",
            "Double-click the installer and start the stopwatch. If SmartScreen shows \"Windows protected your PC\", "
            'click "More info", then "Run anyway". From here on, count every UAC prompt ("Do you want to allow this '
            'app to make changes to your device?") and answer "Yes".',
            "Finish the installer with its defaults. In the app's \"Welcome\" step, under \"Check for updates and "
            'verify the web app automatically:", choose "Yes", then click "Start".',
            'During "Checking this PC", if Windows restarts: stop the stopwatch when Windows starts to shut down and '
            "start it again when the app is back on screen after you sign in. Count the restart.",
            'At "What this PC shares", keep the defaults and click "Continue". At "Create or join", click "Create my '
            'cloud". At "Add my phone", click "Skip for now" (pairing is AC-H2-3).',
            'Stop the stopwatch when "Your cloud is ready" shows (the window then opens "This PC" with "Your cloud is '
            'ready."). Open the tray menu: its first line must be "P2PC: Sharing".',
            "Write down the time without the restart, the number of restarts and the number of UAC prompts. Keep the "
            "recording next to the sheet.",
        ),
        measures=(
            Measure(
                "time_to_ready_s",
                'From the double-click on the installer to "Your cloud is ready", restart time excluded',
                "seconds",
                max=LIMIT_S,
            ),
            Measure("reboots", "Restarts of Windows", "count", max=1),
            Measure("uac_prompts", "UAC prompts", "count", max=1),
            Measure("ready", 'The app reached "Your cloud is ready" and the tray says "P2PC: Sharing"', "yes_no", expect=True),
            Measure("recording", "The screen recording, a file next to the sheet", "file", optional=True),
        ),
        notes=(
            "This build of the app does not log step timestamps yet, so the stopwatch and the recording are the record "
            "(a question for the spec in the release PR).",
        ),
    )


PROTOCOLS = (
    _install(
        "clean-vm-without-wsl",
        "Install on the clean VM without WSL",
        "its clean snapshot without WSL",
        "that WSL is not installed",
    ),
    _install(
        "clean-vm-with-wsl",
        "Install on the clean VM with WSL already installed",
        "its snapshot where `wsl --install --no-distribution` ran and Windows restarted once",
        "WSL 2 and `wsl -l -v` lists no distribution",
    ),
)


def run(ctx) -> h2core.Result:
    res = ctx.begin(ID, TITLE)
    ctx.add_manual(res, sys.modules[__name__])
    return res
