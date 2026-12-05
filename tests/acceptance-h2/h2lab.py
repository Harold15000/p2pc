# SPDX-License-Identifier: Apache-2.0
"""Texts the manual protocols share: the lab of spec H2 §16 and the commands a tester runs on the hub PC.

Every command here is one the product documents or the desktop app itself runs (``wsl.exe -d p2pc-node -u root
--exec …``, crates/p2pc-wsl/src/runner.rs). Secrets never go into a sheet: ``record.py`` and ``run.py`` refuse one.
"""

from __future__ import annotations

# The lab of §16, by letter.
CLEAN_VM = "(a) the clean Windows 11 VM with nested virtualization, restored from its snapshot"
REFERENCE_PC = "(b) the reference PC (Windows 11, NVIDIA GPU with at least 6 GiB of VRAM), set up as the hub (AC-H2-1)"
SECOND_PC = "(c) the second Windows 11 PC (the laptop), with P2PC installed"
PHONES = "(d) the iPhone (current iOS Safari) and the Android phone (current Chrome), on 4G/5G with Wi-Fi off"
LAN_MACHINE = "(e) the Linux machine on the same LAN, with nmap"
STOPWATCH = "a stopwatch, and a screen recorder (on the phone: its built-in screen recording)"

# How a tester gets an admin CLI on the hub PC. The hub's REST listens on the distro's loopback (127.0.0.1:7477),
# which Windows reaches through WSL's localhost forwarding and which the user's other WSL distros share.
ADMIN_CLI = (
    "Admin CLI on the hub PC: in PowerShell run `wsl.exe -d p2pc-node -u root --exec /usr/local/bin/p2pc-server keys "
    "recover --data-dir /var/lib/p2pc-server`. It prints a new admin key once: keep it out of the sheet and out of "
    "chats. Then, in the shell where you run `p2pc` (the Windows build, or the Linux build in another WSL distro), set "
    "`P2PC_SERVER=http://127.0.0.1:7477` and `P2PC_API_KEY` to that key. When the lab is done, `p2pc keys revoke <its "
    "id>` (`p2pc whoami` shows the id)."
)

# The agent of a PC, as the desktop app runs it (apps/desktop/src-tauri/src/node/control.rs).
AGENT = "wsl.exe -d p2pc-node -u root --exec /usr/local/bin/p2pc-agent --config /var/lib/p2pc/agent.toml"
