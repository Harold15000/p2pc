# SPDX-License-Identifier: Apache-2.0
"""What a criterion gets: the run's options, a way to run commands that records them, the binaries, temporary
folders, and the results that several criteria share (one ``cargo test`` run of the workspace).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import h2core
import h2manual

# The binaries the local checks start, and how to build them (no network needed once the dependencies are fetched).
BUILD_HINTS = {
    "p2pc-server": "cargo build -p p2pc-server",
    "p2pc": "cargo build -p p2pc-cli",
    "p2pc-agent": "cargo build -p p2pc-agent",
    "p2pc-device-test-client": "cargo build -p p2pc-device --features test-client --bin p2pc-device-test-client",
}


@dataclass
class Options:
    repo: Path
    bin_dir: Path
    sheet: h2manual.Sheet | None = None
    relays: list[str] = field(default_factory=list)  # --relay: https URLs, or "n0" for n0's public relays
    web_url: str | None = None
    h1_machines: Path | None = None  # the H1 harness's machines file (AC-H2-12)
    h1_cli: Path | None = None  # the v0.1 release's p2pc binary (AC-H2-12)
    h1_sdk: Path | None = None  # the v0.1 release's sdk/python folder (AC-H2-12)
    kvm_agent: list[str] | None = None  # --kvm-agent: the command that runs this node's p2pc-agent (AC-H2-15)
    live_node: str | None = None  # --live-node: the ID of the Linux node the balloon runs on (AC-H2-17)
    live_node_shell: list[str] | None = None  # --live-node-shell: runs a command line on that node (AC-H2-17)
    cargo: bool = True
    include_ignored: bool = False


class Context:
    def __init__(self, options: Options, run_dir: Path | None = None):
        self.options = options
        self.repo = Path(options.repo)
        self.run_dir = run_dir
        self.result: h2core.Result | None = None
        self.state: dict[str, Any] = {}
        self._closers: list[Callable[[], None]] = []
        h2core.REDACTOR.add_alias(str(self.repo.resolve()), "<repo>")
        h2core.REDACTOR.add_alias(str(self.repo), "<repo>")
        h2core.REDACTOR.add_alias(tempfile.gettempdir(), "<tmp>")

    # -- results ------------------------------------------------------------------------------------------------

    def begin(self, ident: str, title: str) -> h2core.Result:
        self.result = h2core.Result(ident, title)
        return self.result

    @property
    def sheet(self) -> h2manual.Sheet | None:
        return self.options.sheet

    def add_manual(self, result: h2core.Result, module: Any) -> None:
        h2manual.add_checks(result, module, self.options.sheet)

    # -- commands -----------------------------------------------------------------------------------------------

    def exec(
        self,
        argv: list[str],
        *,
        label: str,
        timeout: float,
        env: dict[str, str] | None = None,
        input: str | None = None,
        cwd: Path | None = None,
        merge_stderr: bool = False,
    ) -> h2core.Step:
        """Runs ``argv`` (never through a shell) and records it in the current check. Secrets go through ``input`` or
        ``env``, never the arguments."""
        for arg in argv:
            if h2core.contains_secret(str(arg)):
                raise h2core.CheckFailed(f"harness bug: a secret in the arguments of {label!r}")
        full_env = {**os.environ, **(env or {})}
        t0 = time.monotonic()
        step = h2core.Step(label=label, command=[str(a) for a in argv], exit_code=None)
        try:
            cp = subprocess.run(
                [str(a) for a in argv],
                input=input,
                stdin=None if input is not None else subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT if merge_stderr else subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                env=full_env,
                cwd=str(cwd) if cwd else None,
            )
            step.exit_code, step.stdout, step.stderr = cp.returncode, cp.stdout or "", cp.stderr or ""
        except subprocess.TimeoutExpired as e:
            step.timed_out = True
            step.stdout = _text(e.stdout)
            step.stderr = _text(e.stderr)
        except OSError as e:
            step.error = f"{type(e).__name__}: {e.strerror or e}"
        step.duration_s = time.monotonic() - t0
        if self.result is not None:
            self.result.record_step(step)
        return step

    # -- binaries and folders -----------------------------------------------------------------------------------

    def binary(self, name: str) -> Path:
        """A binary of this checkout, or ``Skipped`` with the command that builds it."""
        path = Path(self.options.bin_dir) / name
        if path.is_file() and os.access(path, os.X_OK):
            return path
        hint = BUILD_HINTS.get(name, "cargo build")
        raise h2core.Skipped(f"{name} is not built in {self.options.bin_dir.name}/: run `{hint}` (or pass --bin-dir)")

    def temp_dir(self, prefix: str) -> Path:
        """A private (0700) folder with a random name, removed when the run ends."""
        path = Path(tempfile.mkdtemp(prefix=prefix))
        self.on_close(lambda: shutil.rmtree(path, ignore_errors=True))
        return path

    def on_close(self, fn: Callable[[], None]) -> None:
        self._closers.append(fn)

    def close(self) -> None:
        while self._closers:
            fn = self._closers.pop()
            try:
                fn()
            except Exception:  # cleanup must never hide the run's result
                pass


def _text(data: Any) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return str(data)
