# SPDX-License-Identifier: Apache-2.0
"""AC-H2-14: a beta tester guide, a self-hosting guide, and SECURITY.md with its residual risks let a tester do
AC-H2-1 to AC-H2-5 without help.

Scripted part: each guide exists and covers every topic the spec lists, quoting the app's own words where a tester
has to find a button; SECURITY.md has its H2 section and its known limits; and every relative link of the two guides
points to a file of this checkout. Whether a person who did not build P2PC gets through with them alone is the
protocol.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

import h2core
from h2manual import Measure, Protocol

ID = "AC-H2-14"
TITLE = "Docs for beta testers and self-hosters"
SPEC = (
    "Docs: a beta tester guide (install with SmartScreen, the first-run choice on automatic checks, where it asks "
    'testers to choose "Yes", the possible Windows firewall prompt, share, pair, chat, transcribe, uninstall), a '
    "self-hosting guide (relay and web app), and updated `SECURITY.md` and residual risks let a tester do AC-H2-1 to "
    "AC-H2-5 without help."
)
HOW = "Manual: one tester who did not build it."
AUTOMATED = (
    "docs/beta-guide.md covers each topic the spec lists (with the app's own words) plus joining a second PC and how to "
    "report a problem, and states the free space that the app's disk arithmetic asks for; docs/self-hosting.md covers "
    "the web app and the relay; SECURITY.md has its H2 section and its known limits; every button and message the "
    "guides quote is still in the app's sources; every relative link of both guides resolves, to its heading when it "
    "names one",
)

BETA_GUIDE = "docs/beta-guide.md"
SELF_HOSTING = "docs/self-hosting.md"
SECURITY = "SECURITY.md"
# The first run's disk arithmetic (§8.2): the beta guide must state the free space it asks for.
DISK_RS = "apps/desktop/src-tauri/src/setup/disk.rs"
_DISK_CONSTS = ("FLOOR_GIB", "IMAGE_ALLOWANCE_GIB", "TEMPLATES_SHARE_GIB", "DEFAULT_SHARE_CAP_GIB", "BLOB_QUOTA_CAP_GIB")

# (topic, the words a tester looks for): every word must be in the guide.
BETA_TOPICS = (
    ("installing past SmartScreen", ("SmartScreen", "More info", "Run anyway")),
    (
        'the first-run choice on automatic checks, answered "Yes"',
        ("Check for updates and verify the web app automatically", '"Yes"'),
    ),
    ("the possible Windows firewall prompt", ("firewall",)),
    ("what the PC shares", ("What this PC shares",)),
    ("pairing the phone", ("Show the pairing code", "Scan pairing code", "Add to Home Screen")),
    ("joining a second PC", ("Join my cloud", "Approve")),
    ("the private chat", ("Private chat", "Start the chat")),
    ("transcribing", ("Transcribe", "Download text")),
    ("uninstalling", ("Uninstall", "I understand: delete my cloud")),
    ("what to report and how", ("Report a vulnerability", "p2pc-uninstall-")),
)
SELF_TOPICS = (
    ("the web app on your own host", ("deploy/web", "web_app_origin", "P2PC_WEB_RELAYS")),
    ("your own relay", ("deploy/relay", "[iroh] relays")),
    ("the hub PC's own settings", ("Relays of your cloud", "Save and restart my cloud")),
    ("what the desktop app verifies", ("Not verified: self-built copy",)),
)
SECURITY_TOPICS = (
    ("the desktop app and the phone web app", ("(H2)",)),
    ("residual risks", ("Known limits",)),
)

# The app's own words that each guide quotes, so that a renamed button or message fails here rather than in front of a
# tester: each must be in the guide and in the app's sources (not only in their tests).
GUIDE_APP_WORDS = {
    BETA_GUIDE: (
        "The AI chat and transcription may not run on this PC",
        "Check for updates and verify the web app automatically:",
        "Checking this PC",
        "Install WSL",
        "Restart your PC to finish installing WSL. P2PC opens again after the restart.",
        "What this PC shares",
        "Disk space for P2PC",
        "Keep this PC awake while sharing",
        "Create my cloud",
        "Join my cloud",
        "Add my phone",
        "Show the pairing code",
        "Scan this code with your phone's camera.",
        "Your cloud is ready",
        "Add P2PC to your Home Screen first",
        "Scan pairing code",
        "Install P2PC to open it like an app.",
        # The tray shows these with a "…" that it adds at run time (tray.rs): the sources hold them without it.
        "Stop sharing this PC",
        "Turn off my cloud",
        "Stop sharing",
        "Private chat",
        "Start the chat",
        "Waiting for a PC",
        "Starting the chat service",
        "Downloading the model",
        "Running on CPU: slow",
        "Stop the chat service",
        "Clear history",
        "Audio file",
        "Your transcriptions",
        "Download text",
        "Download subtitles (SRT)",
        "Download subtitles (VTT)",
        "Scan invite code",
        "Add this PC",
        "Scan this code with your paired phone, then tap “Add this PC”. The code is valid for 15 minutes.",
        "Your hub PC will show these words",
        "A new PC wants to join your cloud",
        "Check the words on the new PC",
        "Your phone shows a phrase too: join only if it is the same.",
        "This PC has joined your cloud and shares what you chose.",
        "Copy invite",
        "Paste invite",
        "Join with this invite",
        "New PC waiting",
        "This PC hosts your cloud. Uninstalling deletes your cloud: your phone and your other PCs will lose it.",
        "I understand: delete my cloud",
        "Also delete these backups",
        "Removing P2PC… This can take a minute.",
        "P2PC was removed from this PC.",
        "p2pc-uninstall-",
        "Forget this cloud",
        # The short labels it quotes in bold: the first run's fields and buttons, the tray's states and menu, the
        # phone's pages and buttons, and the hub PC's "Add a PC" tab. (Windows', Safari's and GitHub's own labels are
        # not the app's.)
        "Welcome",
        "Yes",
        "No",
        "Start",
        "CPU cores",
        "RAM (GiB)",
        "Share the GPU",
        "Continue",
        "Create or join",
        "Sharing",
        "Paused",
        "Stopped",
        "Pause",
        "Resume",
        "Open P2PC",
        "Quit",
        "New code",
        "Paired with",
        "Install",
        "Paired:",
        "Revoke",
        "Chat",
        "Model",
        "Ready",
        "Message",
        "Send",
        "Stop",
        "Transcribe",
        "Share",
        "Add a PC",
        "Add a PC to",
        "Approve",
        "Reject",
        "Join",
        "Invite text",
        "Pre-approve",
        "Start sharing",
        "Uninstall",
        "Settings",
        "Versions",
    ),
    SELF_HOSTING: (
        "The address your phone opens (pairing QR codes point to it)",
        "Relays of your cloud, one per line",
        "Save and restart my cloud",
        "This is the P2PC web app of this release.",
        "Not verified: self-built copy",
        "Verify web app",
        "How to verify this app",
        "Settings",
        "Web app",
        "After a change of the address, pair your phones again",
        "Sharing",
        "Versions",
    ),
}
APP_SOURCES = ("apps/web/src", "apps/desktop/src-tauri/src")
_APP_SUFFIXES = (".ts", ".tsx", ".rs")
# Test code, which does not count as the app: test files, the helpers only tests use (src/testing/, the `testing`,
# `testkit` and `harness` modules), and in a Rust file, an item marked #[cfg(test)] (rustfmt ends it with a `}` at its
# own indentation).
_TEST_NAME = re.compile(r"(\.test\.[a-z]+|(^|_)tests?\.rs|^(testing|testkit|harness)\.(ts|rs))$")
_TEST_DIRS = {"tests", "__tests__", "testing"}
_RUST_TEST_ITEM = re.compile(r"^([ \t]*)#\[cfg\(test\)\]\n(?:\1#\[[^\n]*\]\n)*\1[^\n;{]*\{\n.*?^\1\}$", re.M | re.S)

_LINK_RE = re.compile(r"\]\(([^)\s]+)\)")
_FENCE = re.compile(r"^\s*(```|~~~)")
_HEADING = re.compile(r"^#{1,6}\s+(.+?)\s*#*\s*$")

PROTOCOLS = (
    Protocol(
        key="fresh-tester",
        title="A tester who did not build P2PC does AC-H2-1 to AC-H2-5 with the guide alone",
        lab=(
            "a person who did not build P2PC and has not seen it running",
            "the lab of AC-H2-1 to AC-H2-5 (the clean VM or a Windows 11 PC, a second PC, a phone)",
            "docs/beta-guide.md as the only help (printed or on another screen)",
        ),
        steps=(
            "Give the tester the guide and the installer, and nothing else. Do not answer questions: write each one "
            "down, with where in the guide it came up, and only then help.",
            "The tester installs P2PC, chooses what the PC shares, pairs a phone, joins the second PC, chats and "
            "transcribes, as the guide says (AC-H2-1 to AC-H2-5), then uninstalls the second PC.",
            "Write down every question, every place where the guide and the screen did not match, and every step the "
            "tester could not finish.",
        ),
        measures=(
            Measure("finished_ac_h2_1_to_5", "The tester did AC-H2-1 to AC-H2-5 with the guide alone", "yes_no", expect=True),
            Measure("questions", "Questions the tester had to ask", "count", max=0),
            Measure("mismatches", "Places where the guide and the screen did not match (in the notes)", "count", max=0),
        ),
    ),
)


def _covers(c: h2core.CheckScope, repo: Path, rel: str, topics) -> None:
    path = repo / rel
    c.require(path.is_file(), f"{rel} does not exist")
    # Markdown wraps its lines anywhere: compare with every run of white space as one space.
    text = " ".join(path.read_text(encoding="utf-8").split())
    missing = []
    for topic, words in topics:
        absent = [w for w in words if w not in text]
        if absent:
            missing.append(f"{topic} ({', '.join(repr(w) for w in absent)} missing)")
    c.evidence["topics"] = [t for t, _ in topics]
    c.require(not missing, f"{rel} does not cover: " + "; ".join(missing))


def disk_needs(repo: Path) -> dict[str, int]:
    """The amounts of disk, in GiB, that the first run asks for (§8.2 "Disk arithmetic"), from the app's own constants.
    Free space is the share plus the image store and the floor that stays free, plus the hub's blob quota on the hub
    PC."""
    text = (repo / DISK_RS).read_text(encoding="utf-8")
    gib = {}
    for name in _DISK_CONSTS:
        m = re.search(rf"^pub const {name}: u64 = (\d+);$", text, re.M)
        if m is None:
            raise h2core.CheckFailed(f"{DISK_RS} has no `pub const {name}: u64 = <GiB>;`")
        gib[name] = int(m.group(1))
    fixed, hub = gib["FLOOR_GIB"] + gib["IMAGE_ALLOWANCE_GIB"], gib["BLOB_QUOTA_CAP_GIB"]
    return {
        "the share the AI chat and transcription need": gib["TEMPLATES_SHARE_GIB"],
        "free space for the AI chat and transcription": fixed + gib["TEMPLATES_SHARE_GIB"],
        "free space for the AI chat and transcription on the hub PC": fixed + gib["TEMPLATES_SHARE_GIB"] + hub,
        "free space for the suggested share": fixed + gib["DEFAULT_SHARE_CAP_GIB"],
        "free space for the suggested share on the hub PC": fixed + gib["DEFAULT_SHARE_CAP_GIB"] + hub,
    }


def _states_disk_needs(c: h2core.CheckScope, repo: Path) -> None:
    c.require((repo / BETA_GUIDE).is_file(), f"{BETA_GUIDE} does not exist")
    c.require((repo / DISK_RS).is_file(), f"{DISK_RS} does not exist")
    guide = " ".join((repo / BETA_GUIDE).read_text(encoding="utf-8").split())
    needs = disk_needs(repo)
    c.evidence["gib"] = needs
    missing = [f"{what} ({n} GiB)" for what, n in needs.items() if not _holds(guide, f"{n} GiB")]
    c.require(not missing, f"{BETA_GUIDE} does not state: " + ", ".join(missing))


def _app_text(repo: Path) -> str:
    """The app's sources, not their tests, with every run of white space as one space: the formatter wraps JSX text
    anywhere, and the page shows it with one space (the guides are compared the same way)."""
    parts = []
    for top in APP_SOURCES:
        root = repo / top
        for path in sorted(root.rglob("*")) if root.is_dir() else ():
            inner = path.relative_to(root).parts[:-1]
            if path.suffix not in _APP_SUFFIXES or not path.is_file():
                continue
            if _TEST_NAME.search(path.name) or _TEST_DIRS.intersection(inner):
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            parts.append(_RUST_TEST_ITEM.sub("", text) if path.suffix == ".rs" else text)
    return " ".join("\n".join(parts).split())


def _holds(text: str, words: str) -> bool:
    """Whether ``text`` holds ``words`` as whole words: "No" is not in "Node", nor "Pause" in "Paused"."""
    return re.search(rf"(?<!\w){re.escape(words)}(?!\w)", text) is not None


def missing_app_words(repo: Path, words) -> list[str]:
    """The ``words`` that no source file of the desktop app or the web app holds (their tests do not count)."""
    text = _app_text(repo)
    return [w for w in words if not _holds(text, w)]


def _quotes_the_app(c: h2core.CheckScope, repo: Path, quoted: dict) -> None:
    app = _app_text(repo)
    not_in_guide, not_in_app = [], []
    for rel, words in quoted.items():
        path = repo / rel
        guide = " ".join(path.read_text(encoding="utf-8").split()) if path.is_file() else ""
        not_in_guide += [f"{rel}: {w!r}" for w in words if not _holds(guide, w)]
        not_in_app += [f"{rel}: {w!r}" for w in words if not _holds(app, w)]
    c.evidence["words"] = sum(len(words) for words in quoted.values())
    problems = []
    if not_in_app:
        problems.append("not in the app: " + ", ".join(not_in_app))
    if not_in_guide:
        problems.append("not in the guide: " + ", ".join(not_in_guide))
    c.require(not problems, "; ".join(problems))


def _anchors(doc: Path) -> set[str]:
    """The anchors GitHub gives the headings of the Markdown file ``doc``: lower case, punctuation dropped, spaces as
    hyphens, and "-1", "-2"… after a name seen before. A "#" line inside a fenced code block is no heading."""
    counts: dict[str, int] = {}
    anchors: set[str] = set()
    fenced = False
    for line in doc.read_text(encoding="utf-8").splitlines():
        if _FENCE.match(line):
            fenced = not fenced
            continue
        heading = None if fenced else _HEADING.match(line)
        if heading:
            slug = re.sub(r"[^\w\- ]", "", heading.group(1).lower()).replace(" ", "-")
            n = counts.get(slug, 0)
            counts[slug] = n + 1
            anchors.add(slug if n == 0 else f"{slug}-{n}")
    return anchors


def broken_links(repo: Path, rel: str) -> list[str]:
    """The relative links of the Markdown file ``rel`` that point to no file or folder of ``repo``, or to a heading
    that the Markdown file they point to does not have."""
    doc = repo / rel
    broken = []
    for target in _LINK_RE.findall(doc.read_text(encoding="utf-8")):
        if re.match(r"^[a-z][a-z0-9+.-]*:", target):
            continue  # a URL or mailto:
        path, _, anchor = target.partition("#")
        resolved = (doc.parent / path).resolve() if path else doc.resolve()
        if not resolved.is_relative_to(repo.resolve()) or not resolved.exists():
            broken.append(target)
        elif anchor and resolved.suffix == ".md" and resolved.is_file() and anchor not in _anchors(resolved):
            broken.append(target)
    return broken


def run(ctx) -> h2core.Result:
    res = ctx.begin(ID, TITLE)
    repo = Path(ctx.repo)
    with res.check("the beta tester guide covers what the spec lists") as c:
        _covers(c, repo, BETA_GUIDE, BETA_TOPICS)
    with res.check("the beta tester guide states the free space that the app's disk arithmetic asks for") as c:
        _states_disk_needs(c, repo)
    with res.check("the self-hosting guide covers the web app and the relay") as c:
        _covers(c, repo, SELF_HOSTING, SELF_TOPICS)
    with res.check("SECURITY.md covers H2 and its residual risks") as c:
        _covers(c, repo, SECURITY, SECURITY_TOPICS)
    with res.check("the app's words that the guides quote are still the app's") as c:
        _quotes_the_app(c, repo, GUIDE_APP_WORDS)
    with res.check("every relative link of both guides resolves") as c:
        broken = [f"{rel}: {t}" for rel in (BETA_GUIDE, SELF_HOSTING) if (repo / rel).is_file() for t in broken_links(repo, rel)]
        c.require((repo / BETA_GUIDE).is_file() and (repo / SELF_HOSTING).is_file(), "a guide is missing")
        c.require(not broken, "broken links: " + ", ".join(broken))
    ctx.add_manual(res, sys.modules[__name__])
    return res
