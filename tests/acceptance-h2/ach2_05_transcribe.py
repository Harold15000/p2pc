# SPDX-License-Identifier: Apache-2.0
"""AC-H2-5: transcribe a 30-minute recording (about 30 MB) uploaded from a phone within 10 minutes (H) on the reference
PC's CPU, also with the tab closed during the job; the same flow through the CLI.

Scripted part, on this machine: a real hub on loopback (``h2local``) and the CLI of this checkout (``p2pc``). The
harness writes a 30-minute recording of silence (16-bit mono WAV at 8 kHz: 28.8 MB), uploads it with
``p2pc blobs put``, which must print the file's digest, and launches ``p2pc templates launch transcribe`` with
``model=small``: the hub must queue a job of the ``transcribe`` template that reads that blob at ``/inputs/audio``, asks
for the 4 processor threads of §7.6 and pins the blob. The hub has no node, so the job stays queued and the harness
cancels it. The transcript itself needs a PC: the second protocol runs the same commands on the lab to the end.
"""

from __future__ import annotations

import hashlib
import json
import sys
import wave
from pathlib import Path

import h2core
import h2lab
import h2local
from h2manual import Measure, Protocol

ID = "AC-H2-5"
TITLE = "Transcribe a 30-minute recording"
SPEC = (
    "With the chat service of AC-H2-4 stopped, transcribe a 30-minute audio file (≈ 30 MB) uploaded from the phone; "
    "the transcript arrives within 10 minutes **(H)** on the reference PC's CPU with model `small` on 4 threads "
    "(T2-50's checks measured 286 s on a PC with 20 logical processors, 4 threads used, which is not the floor; §7.6), "
    "also when the tab was closed during the job. The same flow passes through the CLI (`p2pc blobs put`, "
    "`p2pc templates launch transcribe`)."
)
HOW = "Manual (phone) + **scripted** (CLI)."
AUTOMATED = (
    "a hub on loopback and this checkout's CLI: `p2pc blobs put` of a 30-minute recording (28.8 MB) prints its digest, "
    "and `p2pc templates launch transcribe --param model=small` queues a transcribe job that reads that blob, asks for "
    "4 processor threads and pins the blob",
)

LIMIT_S = 600
THREADS = 4
CLI_FLOW = "p2pc blobs put and p2pc templates launch transcribe, against a hub on loopback"
MINUTES = 30
RATE_HZ = 8000


def write_recording(path: Path, minutes: int = MINUTES, rate: int = RATE_HZ) -> str:
    """Writes ``minutes`` of silence as 16-bit mono WAV; returns its ``sha256:<hex>``."""
    minute = b"\x00\x00" * rate * 60
    with wave.open(str(path), "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(rate)
        for _ in range(minutes):
            w.writeframes(minute)
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            digest.update(block)
    return "sha256:" + digest.hexdigest()


_CHAT_STOPPED = (
    'On the phone, open "Private chat": if the chat runs, tap "Stop the chat service" and wait until the page offers '
    '"Start the chat" again.'
)
_WARM_UP = (
    "If this hub PC never transcribed anything, transcribe a short file first, so that the model download (\"The first "
    'transcription on a PC first downloads about … MiB to that PC.") is not part of the measure.'
)

PROTOCOLS = (
    Protocol(
        key="phone-upload",
        title="Transcribe from the phone, closing the tab during the job",
        lab=(
            h2lab.REFERENCE_PC,
            "one phone of " + h2lab.PHONES + ", paired (AC-H2-3)",
            "a 30-minute recording of speech of about 30 MB (MP3 or M4A) on the phone",
            h2lab.STOPWATCH,
        ),
        steps=(
            _CHAT_STOPPED,
            _WARM_UP,
            'Open "Transcribe". Under "Audio file" choose the 30-minute recording; keep "small" as the model. Write '
            "down the file's size.",
            'Tap "Transcribe" and start the stopwatch. Write down the time when the upload\'s progress bar ends.',
            "Once the upload has ended, close the tab (Android: swipe Chrome or the app away; iPhone: swipe P2PC away "
            "from the app switcher). Wait 3 minutes.",
            'Open P2PC again and "Transcribe": under "Your transcriptions" the job is listed. Open it and stop the '
            'stopwatch when "Download text" appears.',
            'Tap "Download text" and read the start, the middle and the end of the transcript against the recording.',
        ),
        measures=(
            Measure("file_mb", "The recording's size", "number"),
            Measure("upload_s", "From tapping \"Transcribe\" to the end of the upload", "seconds"),
            Measure(
                "transcript_after_upload_s",
                'From the end of the upload to "Download text", the tab closed for 3 minutes of it',
                "seconds",
                max=LIMIT_S,
                hypothesis=True,
            ),
            Measure("arrived_with_tab_closed", "The job went on and finished while the tab was closed", "yes_no", expect=True),
            Measure("transcript_matches", "The transcript follows the recording at the start, the middle and the end", "yes_no", expect=True),
        ),
    ),
    Protocol(
        key="cli-on-the-lab",
        title="The same flow through the CLI, to the transcript",
        lab=(h2lab.REFERENCE_PC, "the admin CLI on the hub PC (see the notes)", "the same 30-minute recording, as a file on that PC"),
        steps=(
            _CHAT_STOPPED.replace("On the phone, open", "Open (phone, or the web app on the PC)"),
            "Run `p2pc blobs put talk-30min.mp3` (your file's name). It prints `sha256:<64 hex>`.",
            "Run `p2pc --json templates launch transcribe --param audio=sha256:<…> --param model=small`. Start the "
            "stopwatch. Write down the job's `id`.",
            "Run `p2pc --json status <job id>` every 30 s. Stop the stopwatch when its `status` is `succeeded`.",
            "Run `p2pc results <job id> --out transcript`: the folder holds `transcript.txt`, `transcript.srt` and "
            "`transcript.vtt`; read the text against the recording.",
        ),
        measures=(
            Measure("cli_job_s", "From the launch to `succeeded`", "seconds", max=LIMIT_S, hypothesis=True),
            Measure("results_complete", "p2pc results wrote the text and both subtitle files, and the text matches", "yes_no", expect=True),
        ),
        notes=(h2lab.ADMIN_CLI,),
    ),
)


def _json(step: h2core.Step, what: str):
    try:
        return json.loads(step.stdout)
    except ValueError:
        raise h2core.CheckFailed(f"{what} printed no JSON: {h2core.excerpt(step.stdout or step.stderr)}") from None


def _cli_flow(ctx, res: h2core.Result, c: h2core.CheckScope, session: dict) -> None:
    server, cli = ctx.binary("p2pc-server"), ctx.binary("p2pc")
    work = ctx.temp_dir("p2pc-h2-transcribe-")
    hub = h2local.LocalHub(server, work / "hub", record=res.record_step)
    session["hub"] = hub
    try:
        hub.start()
    except h2local.HubError as e:
        raise h2core.CheckFailed(str(e)) from None
    audio = work / "talk-30min.wav"
    digest = write_recording(audio)
    c.evidence["recording_bytes"] = audio.stat().st_size
    env = {"P2PC_SERVER": hub.url, "P2PC_API_KEY": hub.key, "P2PC_CONFIG_DIR": str(work / "cli"), "NO_COLOR": "1"}

    put = ctx.exec([cli, "blobs", "put", audio], label="p2pc blobs put", timeout=300, env=env)
    c.require(put.ok, f"p2pc blobs put exited with {put.exit_code}: {h2core.last_line(put.stderr)}")
    c.require(put.stdout.strip() == digest, f"p2pc blobs put printed {h2core.excerpt(put.stdout)!r}, not {digest}")

    launch = ctx.exec(
        [cli, "--json", "templates", "launch", "transcribe", "--param", f"audio={digest}", "--param", "model=small"],
        label="p2pc templates launch transcribe",
        timeout=60,
        env=env,
    )
    c.require(launch.ok, f"p2pc templates launch exited with {launch.exit_code}: {h2core.last_line(launch.stderr)}")
    job = _json(launch, "p2pc templates launch")
    session["job"], spec = job.get("id"), job.get("spec") or {}
    c.evidence.update(job=job.get("id"), status=job.get("status"), template=spec.get("template"))
    c.require(job.get("status") == "queued", f"the job is {job.get('status')!r}, not queued (the hub has no node)")
    c.require((spec.get("template") or {}).get("id") == "transcribe", "the job is not of the transcribe template")
    c.require({"path": "/inputs/audio", "blob": digest} in (spec.get("inputs") or []), "the job does not read the blob at /inputs/audio")
    cpu = (spec.get("resources") or {}).get("cpu")
    c.evidence["cpu"] = cpu
    c.require(cpu == THREADS, f"the job asks for {cpu} processor threads, not the {THREADS} of §7.6")

    status = ctx.exec([cli, "--json", "status", job["id"]], label="p2pc status", timeout=60, env=env)
    c.require(status.ok and _json(status, "p2pc status").get("id") == job["id"], "p2pc status does not show the job")

    listing = ctx.exec([cli, "--json", "blobs", "ls"], label="p2pc blobs ls", timeout=60, env=env)
    c.require(listing.ok, f"p2pc blobs ls exited with {listing.exit_code}")
    rows = [b for b in _json(listing, "p2pc blobs ls") if f"sha256:{b.get('sha256')}" == digest]
    c.evidence["blob"] = rows[0] if rows else None
    c.require(rows and rows[0].get("referenced_by", 0) >= 1, "the uploaded blob is not pinned by the job")


def run(ctx) -> h2core.Result:
    res = ctx.begin(ID, TITLE)
    session: dict = {}
    try:
        with res.check(CLI_FLOW) as c:
            _cli_flow(ctx, res, c, session)
    finally:
        hub = session.get("hub")
        if hub is not None:
            if session.get("job"):
                try:
                    hub.api("POST", f"/v1/jobs/{session['job']}/cancel")
                except OSError:
                    pass  # the hub is stopped next anyway
            hub.stop()
    ctx.add_manual(res, sys.modules[__name__])
    return res
