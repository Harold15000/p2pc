# SPDX-License-Identifier: Apache-2.0
"""AC-H2-3: pair the iPhone (home-screen path) and the Android phone in at most 2 minutes each, on 4G; the hub
reports the connection as relayed.

Scripted part, on this machine: a real hub on loopback (``h2local``) creates a pairing ticket, a native test device
pairs with it under a label of its own, and ``GET /v1/devices`` must then list that device once, live, with the label
it sent (not the ticket's: the hub takes the ticket's label only for a device that sends none, and the web app always
sends one), its platform, the scopes of its ticket, ``last_seen_at`` set and ``paired_by`` the admin key that created
the ticket.

The phones are the manual part. ``GET /v1/devices`` has no field that says whether a device's connection is relayed
(a question for the spec), so the protocols read the relay from the phone's own Settings ("Relay in use").
"""

from __future__ import annotations

import sys

import h2core
import h2lab
import h2local
from h2manual import Measure, Protocol

ID = "AC-H2-3"
TITLE = "Pair the phones"
SPEC = (
    "Pair the iPhone (home-screen path) and the Android phone in ≤ 2 min each, on 4G. The hub reports the connection "
    "as relayed."
)
HOW = "**Manual**, plus a scripted check of `GET /v1/devices`."
AUTOMATED = (
    "a hub on loopback and a native test device that pairs with a fresh ticket: GET /v1/devices lists it once, live, "
    "with the label it sent (not the ticket's), the ticket's scopes, its platform, last_seen_at set and paired_by the "
    "admin key",
)

LIMIT_S = 120
DEVICES = "GET /v1/devices lists a paired device with its own label and what its ticket gave it"
# Different labels for the ticket and the test device, so that the listed one shows where it came from: the hub keeps
# the label a device sends in its Pair (the ticket's only for a device that sends none), and the web app always sends
# one.
TICKET_LABEL = "acc-h2-3-ticket"
DEVICE_LABEL = "acc-h2-3-device"
SCOPES = ["jobs:read"]

_SHOW_CODE = (
    'On the hub PC, show a pairing code: in the first run\'s "Add my phone" step click "Show the pairing code" (on a '
    "hub PC already set up, run `p2pc devices pair` with the admin CLI, which prints the pairing link and a QR code). "
    "Start the stopwatch."
)
_CHECK_LISTED = (
    "With the admin CLI, run `p2pc --json devices ls`: the phone is listed once, live (`revoked_at` null), with its "
    "platform and a `last_seen_at` of the last minute. Write down its `platform`."
)
_RELAY_IN_USE = (
    'On the phone, open P2PC\'s Settings: under "Connection", "Relay in use" must name a relay (not "Not connected"). '
    "Write it down."
)
_RELAYED_NOTE = (
    "The hub does not report whether a device's connection is relayed (no field in GET /v1/devices; a question for "
    "the spec). A browser reaches the hub only through a relay, and the phone's \"Relay in use\" names it."
)

PROTOCOLS = (
    Protocol(
        key="iphone-home-screen",
        title="Pair the iPhone through the Home Screen",
        lab=(h2lab.REFERENCE_PC, "the iPhone of " + h2lab.PHONES, h2lab.STOPWATCH, "the admin CLI on the hub PC"),
        steps=(
            _SHOW_CODE,
            "On the iPhone, scan the QR code with the camera and open the link in Safari. The web app shows \"Add "
            'P2PC to your Home Screen first\": tap the Share button, then "Add to Home Screen".',
            'Open P2PC from the Home Screen and tap "Scan pairing code". Scan the same QR code again (it is valid for '
            "10 minutes; if it expired, show a new code with \"New code\").",
            'Stop the stopwatch at "Paired with <hub>". Tap "Continue".',
            _CHECK_LISTED,
            _RELAY_IN_USE,
            "Close P2PC, wait 1 minute, open it again from the Home Screen: it must still be paired (no pairing page).",
        ),
        measures=(
            Measure("pair_s", 'From showing the code to "Paired with <hub>"', "seconds", max=LIMIT_S),
            Measure("listed_live", "`p2pc --json devices ls` lists the iPhone once, live", "yes_no", expect=True),
            Measure("platform", "The platform the hub recorded", "text"),
            Measure("relay_in_use", 'The phone\'s "Relay in use"', "text"),
            Measure("still_paired_after_reopen", "Still paired after closing and opening P2PC again", "yes_no", expect=True),
        ),
        notes=(_RELAYED_NOTE, h2lab.ADMIN_CLI),
    ),
    Protocol(
        key="android",
        title="Pair the Android phone",
        lab=(h2lab.REFERENCE_PC, "the Android phone of " + h2lab.PHONES, h2lab.STOPWATCH, "the admin CLI on the hub PC"),
        steps=(
            _SHOW_CODE,
            'On the Android phone, open the link of the QR code in Chrome (camera app or Google Lens) and tap "Scan '
            'pairing code" if the web app asks for the code again.',
            'Stop the stopwatch at "Paired with <hub>". If the page offers "Install P2PC to open it like an app.", '
            'tap "Install". Tap "Continue".',
            _CHECK_LISTED,
            _RELAY_IN_USE,
            "Close Chrome, wait 1 minute, open P2PC again (the installed app, or the same page): it must still be "
            "paired.",
        ),
        measures=(
            Measure("pair_s", 'From showing the code to "Paired with <hub>"', "seconds", max=LIMIT_S),
            Measure("listed_live", "`p2pc --json devices ls` lists the Android phone once, live", "yes_no", expect=True),
            Measure("platform", "The platform the hub recorded", "text"),
            Measure("relay_in_use", 'The phone\'s "Relay in use"', "text"),
            Measure("still_paired_after_reopen", "Still paired after closing and opening P2PC again", "yes_no", expect=True),
        ),
        notes=(_RELAYED_NOTE, h2lab.ADMIN_CLI),
    ),
)


def _check_listed(c: h2core.CheckScope, hub: h2local.LocalHub, paired: dict) -> None:
    rows = [d for d in hub.devices() if d.get("id") == paired.get("device_id")]
    c.require(len(rows) == 1, f"GET /v1/devices lists the paired device {len(rows)} times, not once")
    row = rows[0]
    c.evidence["device"] = {k: row.get(k) for k in ("id", "label", "platform", "scopes", "created_at", "last_seen_at", "paired_by", "revoked_at")}
    label = row.get("label")
    c.require(
        label != TICKET_LABEL, f"label {label!r} is the ticket's, not the one the device sent ({DEVICE_LABEL!r})"
    )
    c.require(label == DEVICE_LABEL, f"label {label!r}, not the one the device sent ({DEVICE_LABEL!r})")
    c.require(row.get("platform") == "p2pc-device-test-client", f"platform {row.get('platform')!r}")
    c.require(row.get("scopes") == SCOPES, f"scopes {row.get('scopes')!r}, not the ticket's {SCOPES}")
    c.require(row.get("revoked_at") is None, "the device is listed as revoked")
    c.require(row.get("last_seen_at"), "last_seen_at is not set after the device's requests")
    # The admin key minted the ticket: GET /v1/whoami names its principal, {"kind": "key", "id": <its key id>}.
    status, me = hub.api("GET", "/v1/whoami")
    admin = me.get("principal") if status == 200 and isinstance(me, dict) else None
    c.evidence["admin"] = admin
    c.require(admin, f"GET /v1/whoami with the admin key answered {status} without a principal")
    by = row.get("paired_by")
    c.require(by == admin, f"paired_by {by!r}, not the admin key that minted the ticket ({admin!r})")


def run(ctx) -> h2core.Result:
    res = ctx.begin(ID, TITLE)
    session: dict = {}
    try:
        with res.check(DEVICES) as c:
            server, client = ctx.binary("p2pc-server"), ctx.binary("p2pc-device-test-client")
            hub = h2local.LocalHub(server, ctx.temp_dir("p2pc-h2-hub-"), record=res.record_step)
            session["hub"] = hub
            try:
                hub.start()
            except h2local.HubError as e:
                raise h2core.CheckFailed(str(e)) from None
            ticket = hub.pairing_ticket(TICKET_LABEL, scopes=SCOPES)
            dev = h2local.TestDevice(client, ticket, label=DEVICE_LABEL, hub_addrs=hub.sockets)
            session["dev"] = dev
            dev.start()
            paired = dev.wait_for(lambda e: e.get("event") == "paired", timeout=60)
            c.require(paired, f"the test device did not pair within 60 s: {dev.stderr_tail() or 'no error output'}")
            c.require(
                dev.wait_until(lambda: dev.count("request", status=200) >= 3, timeout=60),
                "the paired device did not get three 200s within 60 s",
            )
            _check_listed(c, hub, paired)
    finally:
        if "dev" in session:
            session["dev"].stop(10)
        if "hub" in session:
            session["hub"].stop()
    ctx.add_manual(res, sys.modules[__name__])
    return res
