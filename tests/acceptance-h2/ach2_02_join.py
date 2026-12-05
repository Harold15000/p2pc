# SPDX-License-Identifier: Apache-2.0
"""AC-H2-2: join the second PC with the phone-assisted invite in at most 3 minutes, and with the invite text (pending
until approved against the node phrase, or approved at once with "Pre-approve"); a node enrolled with a token from a
`nodes:join` device stays `pending_approval` and gets no job until approved.

Scripted part: the in-process tests of SI-H2-19 (a real hub and scheduler in a test process: a `nodes:join` device's
token gives a pending node; no lease ever reaches a pending node). The harness cannot start an agent against its own
hub here: an agent reaches its hub only through a relay, and a hub refuses a relay map a phone cannot use (H2 §10.3),
so the same check on real PCs is the second protocol below.
"""

from __future__ import annotations

import sys

import h2core
import h2lab
import h2si
from h2manual import Measure, Protocol

ID = "AC-H2-2"
TITLE = "Join a second PC"
SPEC = (
    "Join the second PC with the phone-assisted invite (join request approved in the hub PC's app after comparing the "
    "approval phrase) in ≤ 3 min, and with the invite text (the node waits as `pending_approval` until it is approved "
    'on the hub PC against the node phrase; with "Pre-approve" it is approved at once). A node enrolled with a token '
    "from a `nodes:join` test device stays `pending_approval` and gets no job until approved."
)
HOW = "**Manual**, plus a scripted check of the pending node."
AUTOMATED = (
    "the tests of SI-H2-19 pass (a real hub in a test process): a node enrolled with a token minted by a non-admin "
    "principal, a nodes:join device among them, is pending_approval, and the scheduler never offers a lease to a "
    "pending node until an admin approves it",
)

PENDING = "a node from a nodes:join device's token waits as pending_approval and gets no job (SI-H2-19's tests)"
LIMIT_S = 180

_JOIN_START = "On the second PC, at \"Create or join\", click \"Join my cloud\"."
_PAUSE_HUB = (
    'On the hub PC, click "Pause" (tray menu or "This PC") so that its own node takes no new work: the only other '
    "node is the new one."
)
_JOB = (
    "Submit a small job: `p2pc --json run --detach --image docker.io/library/alpine:3.20 -- echo hello`. Then run "
    "`p2pc --json status <job id>` once a minute for 3 minutes."
)

PROTOCOLS = (
    Protocol(
        key="phone-assisted",
        title="Join with the phone-assisted invite",
        lab=(h2lab.REFERENCE_PC, h2lab.SECOND_PC + ", at the first run's \"Create or join\" step", "one paired phone (AC-H2-3)", h2lab.STOPWATCH),
        steps=(
            _JOIN_START + " Start the stopwatch.",
            'Wait for the QR code ("Scan this code with your paired phone, then tap “Add this PC”. The code is valid '
            'for 15 minutes.").',
            'On the phone, scan the code with the camera app. The web app opens "Add a PC to <hub>?": tap "Add this '
            'PC".',
            'The second PC shows "Your hub PC will show these words" and six words. On the hub PC, open the P2PC '
            'window, tab "Add a PC": under "Waiting for your approval" it shows "A new PC wants to join your cloud" '
            'and six words. Check that both lists are the same, word for word, then click "Approve".',
            'On the second PC, compare its phrase with the phone\'s ("Check the words on the new PC"): they must be '
            'the same. Tick "Join only if you approved this PC on your hub PC" and click "Join".',
            'Stop the stopwatch at "This PC has joined your cloud and shares what you chose." and click "Continue".',
            "With the admin CLI (see the notes), run `p2pc --json machines`: the second PC is listed, `online`, with "
            "no `approval` field (approved).",
        ),
        measures=(
            Measure("join_s", 'From "Join my cloud" to "This PC has joined your cloud…"', "seconds", max=LIMIT_S),
            Measure("phrases_matched", "The words matched at both comparisons", "yes_no", expect=True),
            Measure("listed_approved", "`p2pc --json machines` lists the second PC online and approved", "yes_no", expect=True),
        ),
        notes=(h2lab.ADMIN_CLI,),
    ),
    Protocol(
        key="invite-text-pending",
        title="Join with the invite text: the node waits for approval",
        lab=(
            h2lab.REFERENCE_PC,
            h2lab.SECOND_PC + ", at \"Create or join\" again (uninstalled and installed again, or the VM restored)",
            "the admin CLI on the hub PC (see the notes)",
        ),
        steps=(
            'On the hub PC, tab "Add a PC", section "Invite text": leave "Pre-approve: this PC gets work as soon as it '
            'joins" unticked and click "Copy invite". Move the text to the second PC by a private channel (a file on a '
            'USB stick), then click "Done".',
            _JOIN_START + ' Under "No phone at hand? Paste an invite copied on your hub PC (“Add a PC”).", paste it '
            'into "Paste invite" and click "Join with this invite".',
            'The second PC shows "This PC has joined your cloud." and, under "Your hub PC shows this PC with these '
            'words:", six words. Click "Start sharing".',
            "`p2pc --json machines` lists the new node with `\"approval\": \"pending_approval\"` and its "
            "`node_phrase`, which is the second PC's six words.",
            _PAUSE_HUB + " " + _JOB + " The job must stay `queued` (no `node_id`). Write down its `reason_code`.",
            'On the hub PC, the "Add a PC" tab shows "New PC waiting: <name>" with "Approve" and "Remove". Compare its '
            'words with the second PC\'s, then click "Approve".',
            "Within 2 minutes `p2pc --json status <job id>` shows the job on the new node (`node_id`), then "
            '`succeeded`. Click "Resume" on the hub PC.',
        ),
        measures=(
            Measure("listed_pending", "Right after joining, the node is listed as pending_approval", "yes_no", expect=True),
            Measure("job_stayed_queued", "For 3 minutes the job stayed queued, on no node", "yes_no", expect=True),
            Measure("reason_code", "The job's reason_code while it waited", "text", optional=True),
            Measure("node_phrase_matched", "The hub PC's words matched the second PC's", "yes_no", expect=True),
            Measure("job_ran_after_approval", "After the approval the job ran on the new node and succeeded", "yes_no", expect=True),
        ),
        notes=(h2lab.ADMIN_CLI,),
    ),
    Protocol(
        key="invite-text-pre-approved",
        title='Join with the invite text and "Pre-approve"',
        lab=(h2lab.REFERENCE_PC, h2lab.SECOND_PC + ", at \"Create or join\" again", "the admin CLI on the hub PC (see the notes)"),
        steps=(
            'On the hub PC, tab "Add a PC", section "Invite text": tick "Pre-approve: this PC gets work as soon as it '
            'joins", click "Copy invite" and move the text to the second PC by a private channel. Click "Done".',
            _JOIN_START + ' Paste the text into "Paste invite" and click "Join with this invite", then "Start sharing".',
            "`p2pc --json machines` lists the new node with no `approval` field (approved) at once.",
            _PAUSE_HUB + " " + _JOB + " The job runs on the new node and succeeds with no approval. Click \"Resume\" "
            "on the hub PC.",
        ),
        measures=(
            Measure("approved_at_once", "The node was approved as soon as it joined", "yes_no", expect=True),
            Measure("job_ran", "The job ran on the new node with no approval", "yes_no", expect=True),
        ),
        notes=(h2lab.ADMIN_CLI,),
    ),
)


def run(ctx) -> h2core.Result:
    res = ctx.begin(ID, TITLE)
    h2si.add_test_check(res, ctx, PENDING, rows=("SI-H2-19",))
    ctx.add_manual(res, sys.modules[__name__])
    return res
