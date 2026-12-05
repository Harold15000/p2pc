# SPDX-License-Identifier: Apache-2.0
"""AC-H2-13: a device reaches the hub through our own HTTP-mode relay and through n0's; with the production relay map a
job with egress on a WSL2 node opens the egress gate and downloads a model.

Scripted part, one check per ``--relay``: a hub of this checkout whose relay map is only that relay (``n0``: n0's
public relays) and that has no direct address, and a native test device with no direct address either, which pairs
with a fresh ticket and sends requests. With no direct path on either side, every byte goes through the relay. It
needs the internet, so it runs only when asked: the hub refuses a relay on loopback or in plain HTTP (§10.3, a phone
must be able to reach it), so there is no hermetic "local relay" here. The phone and the egress gate are the protocols.

The beta's builds use n0's relays everywhere, and the official web app allows only those, so the phone reaches our
relay through a self-hosted copy of the web app (docs/self-hosting.md), and the nodes' side of the production map is
written by hand: the protocols say how.
"""

from __future__ import annotations

import sys
import time
from urllib.parse import urlsplit

import h2core
import h2lab
import h2local
from h2manual import Measure, Protocol

ID = "AC-H2-13"
TITLE = "Relays"
SPEC = (
    "Relays: the phone reaches the hub through our own HTTP-mode relay and through n0's; with the production relay map "
    "(§10.3) a job with egress on a WSL2 node opens the egress gate and downloads a model."
)
HOW = "**Scripted** (from E12) + manual (phone)."
AUTOMATED = (
    "for each --relay (our relay's https URL, or n0 for n0's public relays): a hub with that relay map and no direct "
    "address, and a native test device with no direct address, pair and exchange requests through the relay alone",
)

LABEL = "acc-h2-13-device"
WAIT_S = 120
REQUESTS = 5
NO_RELAY = (
    "pass --relay https://<your relay>/ and --relay n0 to check them (they need the internet; a hub refuses a relay "
    "on loopback or in plain HTTP, §10.3)"
)

N0_RELAYS = (
    "https://use1-1.relay.n0.iroh.link./",
    "https://usw1-1.relay.n0.iroh.link./",
    "https://euc1-1.relay.n0.iroh.link./",
    "https://aps1-1.relay.n0.iroh.link./",
)
OUR_RELAY = "https://relay.<domain>/"

_PHONE_SETTINGS = 'On the phone (4G/5G, Wi-Fi off), open P2PC, then Settings: under "Connection", "Relay in use"'
_WEB_APP = 'On the hub PC, open the P2PC window\'s Settings, section "Web app"'
_DISTRO = "wsl.exe -d p2pc-node -u root --exec"
_CONFIG = "/var/lib/p2pc/agent.toml"
_RESTART = 'Restart the node: in the tray, "Turn off my cloud…", confirm, then "Turn on my cloud".'
_RELAY_LIST = "\n".join(f'  "{r}",' for r in (OUR_RELAY, *N0_RELAYS))

PROTOCOLS = (
    Protocol(
        key="phone-n0-relay",
        title="The phone reaches the hub through n0's relays (the beta's map)",
        lab=(h2lab.REFERENCE_PC + ', set up with "Create my cloud" (the beta: n0\'s relays)', "one phone of " + h2lab.PHONES + ", paired"),
        steps=(
            _WEB_APP + ': write down both fields. "Relays of your cloud, one per line" lists n0\'s relays '
            "(`…relay.n0.iroh.link./`) and the note says \"This is the P2PC web app of this release.\"",
            _PHONE_SETTINGS + " must name one of n0's relays. Open the chat and send a message: it is answered.",
        ),
        measures=(
            Measure("relay_in_use_n0", '"Relay in use" named an n0 relay and the chat answered', "yes_no", expect=True),
        ),
    ),
    Protocol(
        key="phone-our-relay",
        title="The phone reaches the hub through our own HTTP-mode relay",
        lab=(
            h2lab.REFERENCE_PC,
            "the same phone, on 4G/5G with Wi-Fi off",
            f"our relay in plain-HTTP mode behind the platform's TLS, at `{OUR_RELAY}` (deploy/relay/README.md)",
            "a copy of the web app that allows our relay and n0's, on an HTTPS origin of its own (docs/self-hosting.md): "
            f'`P2PC_WEB_RELAYS="{OUR_RELAY.rstrip("/")} https://*.relay.n0.iroh.link" scripts/build-web.sh`',
            "the admin CLI on the hub PC (see the notes)",
        ),
        steps=(
            _WEB_APP + ': set "The address your phone opens (pairing QR codes point to it)" to the copy\'s origin and '
            f'"Relays of your cloud, one per line" to `{OUR_RELAY}` only. Click "Save and restart my cloud". The note '
            'must then say "Not verified: self-built copy".',
            "Pair the phone again from the new address (its key belongs to the old one): `p2pc devices pair` with the "
            "admin CLI prints the new link and QR code; open it on the phone and pair.",
            _PHONE_SETTINGS + " must name our relay. Open the chat and send a message: it is answered.",
            "Stop our relay (the platform's stop, or scale it to zero). Within 2 minutes \"Relay in use\" says \"Not "
            "connected\" and the phone no longer reaches the hub.",
            "Start our relay again: within 2 minutes the phone reaches the hub again, through our relay.",
        ),
        measures=(
            Measure("relay_in_use_ours", '"Relay in use" named our relay and the chat answered', "yes_no", expect=True),
            Measure("cut_off_without_it", "With our relay stopped the phone lost the hub, and came back with it", "yes_no", expect=True),
        ),
        notes=(
            "The official web app of a beta build allows n0's relays only, so the app refuses our relay with the "
            "official address (its CSP must allow every relay of the hub's list, §10.3): hence the copy.",
            h2lab.ADMIN_CLI,
        ),
    ),
    Protocol(
        key="egress-gate",
        title="With the production relay map, a job with egress downloads a model on a WSL2 node",
        lab=(
            h2lab.REFERENCE_PC + ", with the hub on our relay only, as left by the protocol above (the hub's side of "
            "the production map)",
            "the same phone, paired from the copy's address",
        ),
        steps=(
            f"Keep the node's config: `{_DISTRO} /bin/cp -p {_CONFIG} {_CONFIG}.before`. Then "
            f"`{_DISTRO} /bin/grep -n iroh {_CONFIG}` must print nothing (no `[iroh]` table yet).",
            "Give the node the production map of §10.3, our relay plus n0's (with your relay's URL in place of "
            f"`{OUR_RELAY}`), in PowerShell:\n\n```powershell\n@'\n\n[iroh]\nrelays = [\n{_RELAY_LIST}\n]\n'@ | "
            f"{_DISTRO} /usr/bin/tee -a {_CONFIG}\n```",
            _RESTART,
            f"`{h2lab.AGENT} doctor` lists the five relays and does not say \"jobs with internet access will not "
            "start\".",
            'On the phone open "Private chat"; if it runs, tap "Stop the chat service". Choose the "Model" that was '
            'never downloaded on this PC (for example `qwen3:1.7b`) and tap "Start the chat": "Downloading the '
            'model" runs to the end, the chat reaches "Ready" and answers a message.',
            f"Put the node's config back: `{_DISTRO} /bin/cp -p {_CONFIG}.before {_CONFIG}`, then "
            f"`{_DISTRO} /bin/rm {_CONFIG}.before`. {_RESTART} Put the hub's address and relays back as written "
            "down in the first protocol, save, and pair the phone again from the official address.",
        ),
        measures=(
            Measure("doctor_no_egress_warning", "doctor listed the five relays without the egress warning", "yes_no", expect=True),
            Measure("model_downloaded", "The model downloaded and the chat answered", "yes_no", expect=True),
        ),
        notes=(
            "A failure shows as the job's error `egress_unavailable` (`p2pc --json jobs --status failed`).",
            "No build writes the nodes' side of this map yet: a node takes its relays from its join token, which "
            "carries the hub's list, so with the hub on our relay only a node would have no relay with address "
            "discovery (a question for the spec). This protocol writes it by hand.",
        ),
    ),
)


def _relay_name(relay: str) -> str:
    return "n0's public relays" if relay == "n0" else f"the relay {urlsplit(relay).hostname}"


def _through(res: h2core.Result, ctx, relay: str) -> None:
    session: dict = {}
    try:
        with res.check(f"a native device pairs and works through {_relay_name(relay)} alone") as c:
            server, client = ctx.binary("p2pc-server"), ctx.binary("p2pc-device-test-client")
            hub = h2local.LocalHub(
                server,
                ctx.temp_dir("p2pc-h2-relay-"),
                relays=[] if relay == "n0" else [relay],
                direct_addresses="none",
                record=res.record_step,
            )
            session["hub"] = hub
            try:
                hub.start(timeout=60)
            except h2local.HubError as e:
                raise h2core.CheckFailed(str(e)) from None
            ticket = hub.pairing_ticket(LABEL, scopes=["jobs:read"])
            dev = h2local.TestDevice(client, ticket, label=LABEL, hub_addrs=[], relays=True, direct_addresses="none")
            session["dev"] = dev
            t0 = time.monotonic()
            dev.start()
            paired = dev.wait_for(lambda e: e.get("event") == "paired", timeout=WAIT_S)
            c.require(paired, f"the device did not pair within {WAIT_S} s: {dev.stderr_tail() or 'no error output'}")
            c.timing("paired_after_s", paired["_t"] - t0)
            ok = dev.wait_until(lambda: dev.count("request", status=200) >= REQUESTS, timeout=WAIT_S)
            c.require(ok, f"fewer than {REQUESTS} answered requests within {WAIT_S} s: {dev.stderr_tail() or 'no error output'}")
            c.evidence.update(relays="n0" if relay == "n0" else [relay], direct_addresses="none on either side")
    finally:
        if "dev" in session:
            session["dev"].stop(10)
        if "hub" in session:
            session["hub"].stop()


def run(ctx) -> h2core.Result:
    res = ctx.begin(ID, TITLE)
    if not ctx.options.relays:
        res.add_check("a native device works through each relay alone", h2core.SKIP, NO_RELAY)
    for relay in ctx.options.relays:
        _through(res, ctx, relay)
    ctx.add_manual(res, sys.modules[__name__])
    return res
