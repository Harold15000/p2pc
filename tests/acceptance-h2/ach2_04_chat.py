# SPDX-License-Identifier: Apache-2.0
"""AC-H2-4: the private chat from a phone on 4G: launch to healthy, the first model download with visible progress,
the cached start within 60 s (H), the first token within 3 s (H), and 20 messages without an error.

Nothing here can be checked on this machine: it needs the reference PC's GPU and a phone. The spec has the web app's
debug panel record the timings; this build of the web app has none, so the protocols time with a screen recording.
"""

from __future__ import annotations

import sys

import h2core
import h2lab
from h2manual import Measure, Protocol

ID = "AC-H2-4"
TITLE = "Private chat from the phone"
SPEC = (
    "Private chat from the phone on 4G: launch → healthy; first model download with visible progress; with the model "
    "cached, service start to healthy ≤ 60 s **(H)**; first token ≤ 3 s after sending **(H)**; a 20-message "
    "conversation without error."
)
HOW = "**Manual**; the web app's debug panel records the timings."
AUTOMATED: tuple[str, ...] = ()

READY_LIMIT_S = 60
FIRST_TOKEN_LIMIT_S = 3
MESSAGES = 20

_NO_PANEL = (
    "This build of the web app has no debug panel (a question for the spec in the release PR): time from the phone's "
    "screen recording, frame by frame, and keep the recording next to the sheet."
)
_OPEN_CHAT = (
    'On the phone (4G/5G, Wi-Fi off), open P2PC from the Home Screen or the installed app and open "Private chat".'
)

PROTOCOLS = (
    Protocol(
        key="first-download",
        title="First start: the model downloads with visible progress",
        lab=(
            h2lab.REFERENCE_PC + ", whose chat model was never downloaded (a fresh hub of AC-H2-1)",
            "one phone of " + h2lab.PHONES + ", paired (AC-H2-3)",
            h2lab.STOPWATCH,
        ),
        steps=(
            "Start the phone's screen recording. " + _OPEN_CHAT,
            'Keep the default "Model" and tap "Start the chat". Start the stopwatch.',
            'Watch the states: "Waiting for a PC" or "Starting the chat service", then "Downloading the model" with a '
            "progress bar that moves, then \"Ready\". Do not leave the page.",
            'Stop the stopwatch at "Ready". Write down what the page shows under "Ready" (nothing, or "Running on CPU: '
            'slow").',
        ),
        measures=(
            Measure("progress_visible", "The model download showed a progress bar that moved", "yes_no", expect=True),
            Measure("reached_ready", 'The page reached "Ready" without an error', "yes_no", expect=True),
            Measure("first_start_s", 'From "Start the chat" to "Ready", the download included', "seconds"),
            Measure("under_ready", 'What the page showed under "Ready"', "text", optional=True),
            Measure("recording", "The screen recording, a file next to the sheet", "file", optional=True),
        ),
        notes=(_NO_PANEL,),
    ),
    Protocol(
        key="cached-start",
        title="Start with the model cached",
        lab=(h2lab.REFERENCE_PC + ", after the first download", "the same phone, on 4G/5G with Wi-Fi off", h2lab.STOPWATCH),
        steps=(
            "Start the screen recording. " + _OPEN_CHAT,
            'If the chat runs, tap "Stop the chat service" and wait until the page offers "Start the chat" again.',
            'Tap "Start the chat" and start the stopwatch. Stop it at "Ready".',
            "Do it three times and write down the slowest.",
        ),
        measures=(
            Measure(
                "cached_start_s",
                'The slowest of three starts, from "Start the chat" to "Ready", the model cached',
                "seconds",
                max=READY_LIMIT_S,
                hypothesis=True,
            ),
            Measure("recording", "The screen recording, a file next to the sheet", "file", optional=True),
        ),
        notes=(_NO_PANEL,),
    ),
    Protocol(
        key="conversation",
        title="First token and a 20-message conversation",
        lab=(h2lab.REFERENCE_PC + ", the chat \"Ready\"", "the same phone, on 4G/5G with Wi-Fi off"),
        steps=(
            "Start the screen recording. " + _OPEN_CHAT,
            'Type a short question ("What is the capital of France?") and tap "Send". On the recording, measure from '
            "the tap to the first word of the answer.",
            f"Go on until you have sent {MESSAGES} messages in the same conversation, each answered before the next. "
            "Mix short and long questions. Count every error message, every answer that stops without an end and "
            "every reload you needed.",
        ),
        measures=(
            Measure(
                "first_token_s",
                'From tapping "Send" to the first word of the first answer',
                "seconds",
                max=FIRST_TOKEN_LIMIT_S,
                hypothesis=True,
            ),
            Measure("messages_sent", "Messages sent in the conversation", "count", min=MESSAGES),
            Measure("errors", "Errors, cut answers and reloads", "count", max=0),
            Measure("recording", "The screen recording, a file next to the sheet", "file", optional=True),
        ),
        notes=(_NO_PANEL,),
    ),
)


def run(ctx) -> h2core.Result:
    res = ctx.begin(ID, TITLE)
    ctx.add_manual(res, sys.modules[__name__])
    return res
