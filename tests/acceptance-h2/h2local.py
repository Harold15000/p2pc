# SPDX-License-Identifier: Apache-2.0
"""A real hub and real test devices on this Linux machine, started by the harness.

**On loopback by default, but not hermetic.** The hub binds its REST API and its iroh endpoint to loopback only
(``127.0.0.0/8``), and the test devices (``p2pc-device-test-client``) dial it at those loopback sockets with relays
off: their traffic stays on this machine. Their name lookups do not. A hub must name an ``https`` relay (spec H2 §10.3:
``p2pc-server serve`` refuses a map a phone cannot use, and an empty map means n0's public relays), so its map holds a
placeholder, ``https://relay.example.invalid/``, that nobody can reach, and the iroh endpoints try to resolve names
now and then: a resolver answers that ``.invalid`` names do not exist (RFC 6761); with no local resolver (a sandbox
with no network), iroh asks public DNS-over-HTTPS resolvers, on port 443, which then fail too. No relay and no other
service is contacted and nothing private is sent, but these are connections out of the machine: the self-tests that
start a hub run only with ``P2PC_ACCEPTANCE_NET=1``.

**With a real relay** (``--relay``, AC-H2-13) the hub uses that relay and the devices reach it through the relay
only, with no direct address: that is the one mode that needs the internet.

Secrets: the hub's admin key and the pairing tickets are registered with the redactor as soon as they are known, and
a ticket reaches a test device on its standard input, never in its arguments.
"""

from __future__ import annotations

import json
import os
import re
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable

import h2core

PLACEHOLDER_RELAY = "https://relay.example.invalid/"
WEB_ORIGIN = "https://web.example.invalid"
LOOPBACK = "127.0.0.0/8"

_ADMIN_KEY_RE = re.compile(r"ADMIN API KEY \(shown once\): (\S+)")


def free_port() -> int:
    """A TCP port that is free on 127.0.0.1 now (the hub binds it a moment later)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _toml_str(value: str) -> str:
    # A TOML basic string: JSON's escaping of quotes, backslashes and control characters is valid TOML.
    return json.dumps(value, ensure_ascii=False)


def hub_config(
    *,
    port: int,
    data_dir: Path,
    relays: list[str] | None,
    direct_addresses: list[str] | str | None,
    web_app_origin: str = WEB_ORIGIN,
) -> str:
    """The ``p2pc-server serve`` config of a harness hub. ``relays``: None for the placeholder (no relay anyone can
    reach), ``[]`` for n0's public relays, else the URLs. ``direct_addresses``: None for loopback only, ``"none"`` for
    no IP transport, else CIDRs."""
    relay_list = [PLACEHOLDER_RELAY] if relays is None else list(relays)
    if direct_addresses is None:
        direct: str = f"[{_toml_str(LOOPBACK)}]"
    elif isinstance(direct_addresses, str):
        direct = _toml_str(direct_addresses)
    else:
        direct = "[" + ", ".join(_toml_str(c) for c in direct_addresses) + "]"
    return (
        f"bind = {_toml_str(f'127.0.0.1:{port}')}\n"
        f"data_dir = {_toml_str(str(data_dir))}\n"
        "\n[iroh]\n"
        f"relays = [{', '.join(_toml_str(r) for r in relay_list)}]\n"
        f"direct_addresses = {direct}\n"
        "\n[devices]\n"
        f"web_app_origin = {_toml_str(web_app_origin)}\n"
    )


def parse_admin_key(init_output: str) -> str | None:
    m = _ADMIN_KEY_RE.search(init_output)
    return m.group(1) if m else None


def parse_gateway_sockets(line: str) -> list[str] | None:
    """The UDP sockets of the hub's iroh endpoint, from its "node gateway listening … sockets=[…]" log line."""
    line = h2core.strip_ansi(line)
    if "node gateway listening" not in line:
        return None
    start = line.find("sockets=[")
    if start < 0:
        return None
    i, depth, inner = start + len("sockets=["), 1, []
    while i < len(line) and depth:
        ch = line[i]
        depth += 1 if ch == "[" else -1 if ch == "]" else 0
        if depth:
            inner.append(ch)
        i += 1
    text = "".join(inner).strip()
    return [s.strip() for s in text.split(",") if s.strip()] if text else []


class LinePump:
    """Reads a text stream line by line on a thread; others wait on what it has read, with a deadline."""

    def __init__(self, stream, on_line: Callable[[str], None] | None = None):
        self.lines: list[str] = []
        self._cond = threading.Condition()
        self._on_line = on_line
        self.closed = False
        self._thread = threading.Thread(target=self._run, args=(stream,), daemon=True)
        self._thread.start()

    def _run(self, stream) -> None:
        try:
            for raw in stream:
                line = raw.rstrip("\n")
                with self._cond:
                    self.lines.append(line)
                    if self._on_line:
                        self._on_line(line)
                    self._cond.notify_all()
        except (OSError, ValueError):
            pass
        finally:
            try:
                stream.close()  # the pipe is ours: close it at EOF, not when the garbage collector finds it
            except OSError:
                pass
            with self._cond:
                self.closed = True
                self._cond.notify_all()

    def wait_until(self, pred: Callable[[], bool], timeout: float) -> bool:
        deadline = time.monotonic() + timeout
        with self._cond:
            while not pred():
                left = deadline - time.monotonic()
                if left <= 0:
                    return False
                self._cond.wait(left)
            return True

    def join(self, timeout: float) -> None:
        self._thread.join(timeout)

    def text(self) -> str:
        with self._cond:
            return "\n".join(self.lines)


class HubError(Exception):
    """The hub did not start; the message says why (from its own log, redacted)."""


class LocalHub:
    """``p2pc-server init`` and ``serve`` in a private folder, on loopback."""

    def __init__(
        self,
        server_bin: Path,
        workdir: Path,
        *,
        relays: list[str] | None = None,
        direct_addresses: list[str] | str | None = None,
        record: Callable[[h2core.Step], None] | None = None,
    ):
        self.server_bin = Path(server_bin)
        self.workdir = Path(workdir)
        self.relays = relays
        self.direct_addresses = direct_addresses
        self._record = record or (lambda step: None)
        self.port = 0
        self.key = ""
        self.sockets: list[str] = []
        self.node_id = ""
        self.proc: subprocess.Popen | None = None
        self.log: LinePump | None = None

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def _init(self, data_dir: Path) -> None:
        t0 = time.monotonic()
        argv = [str(self.server_bin), "init", "--data-dir", str(data_dir), "--bind", f"127.0.0.1:{self.port}"]
        step = h2core.Step(label="p2pc-server init", command=argv, exit_code=None)
        try:
            cp = subprocess.run(argv, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError) as e:
            step.error = f"{type(e).__name__}: {e}"
            self._record(step)
            raise HubError(f"p2pc-server init did not run: {step.error}") from None
        key = parse_admin_key(cp.stdout)
        h2core.REDACTOR.add_secret(key)
        step.exit_code, step.stdout, step.stderr = cp.returncode, cp.stdout, cp.stderr
        step.duration_s = time.monotonic() - t0
        self._record(step)
        if cp.returncode != 0 or not key:
            raise HubError(f"p2pc-server init failed (exit {cp.returncode}): {h2core.last_line(cp.stderr)}")
        self.key = key

    def start(self, timeout: float = 30) -> None:
        """Initialises and starts the hub; returns once its iroh endpoint is listening. ``HubError`` otherwise."""
        data_dir = self.workdir / "hub"
        self.port = free_port()
        self._init(data_dir)
        config = self.workdir / "harness-hub.toml"
        config.write_text(
            hub_config(port=self.port, data_dir=data_dir, relays=self.relays, direct_addresses=self.direct_addresses),
            encoding="utf-8",
        )
        argv = [str(self.server_bin), "serve", "--config", str(config)]
        env = {**os.environ, "NO_COLOR": "1", "RUST_LOG": os.environ.get("P2PC_H2_HUB_LOG", "info")}
        self.proc = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
        )
        self.log = LinePump(self.proc.stdout)
        found: dict[str, Any] = {}

        def listening() -> bool:
            for line in self.log.lines:
                sockets = parse_gateway_sockets(line)
                if sockets is not None:
                    found["sockets"] = sockets
                    m = re.search(r"node_id=([0-9a-f]{64})", line)
                    found["node_id"] = m.group(1) if m else ""
                    return True
            return self.log.closed

        t0 = time.monotonic()
        self.log.wait_until(listening, timeout)
        self._record(
            h2core.Step(
                label="p2pc-server serve (until its gateway listens)",
                command=argv,
                exit_code=self.proc.poll(),
                duration_s=time.monotonic() - t0,
                stdout=self.log.text()[-4000:],
            )
        )
        if "sockets" not in found:
            code = self.proc.poll()
            self.stop()
            why = "it exited" if code is not None else f"no 'node gateway listening' line within {timeout:.0f} s"
            raise HubError(f"the hub did not start: {why}: {h2core.last_line(self.log.text())}")
        self.sockets, self.node_id = found["sockets"], found["node_id"]

    def api(self, method: str, path: str, body: Any = None, timeout: float = 10, *, key: str | None = None) -> tuple[int, Any]:
        """One REST call, straight to loopback (proxies bypassed), with the admin key unless ``key`` is another."""
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(
            self.url + path,
            method=method,
            data=data,
            headers={"Authorization": f"Bearer {key or self.key}", "Content-Type": "application/json"},
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=timeout) as resp:
                return resp.status, _json_or_text(resp.read())
        except urllib.error.HTTPError as e:
            with e:  # the refusals a check asks for on purpose (403, 422) must not leave their responses open
                return e.code, _json_or_text(e.read())

    def pairing_ticket(self, label: str, scopes: list[str] | None = None) -> str:
        body: dict[str, Any] = {"label": label}
        if scopes is not None:
            body["scopes"] = scopes
        status, answer = self.api("POST", "/v1/devices/pairing-tickets", body)
        ticket = answer.get("ticket") if isinstance(answer, dict) else None
        h2core.REDACTOR.add_secret(ticket)
        if status != 201 or not ticket:
            raise h2core.CheckFailed(f"POST /v1/devices/pairing-tickets answered {status}")
        return ticket

    def devices(self) -> list[dict]:
        """``GET /v1/devices``: the paired devices (one page is enough for a harness hub)."""
        status, page = self.api("GET", "/v1/devices")
        if status != 200 or not isinstance(page, dict) or not isinstance(page.get("items"), list):
            raise h2core.CheckFailed(f"GET /v1/devices answered {status} without a list of items")
        return page["items"]

    def stop(self, timeout: float = 10) -> int | None:
        if self.proc is None:
            return None
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout)
        if self.log is not None:
            self.log.join(timeout)
        return self.proc.returncode


def _json_or_text(raw: bytes) -> Any:
    if not raw:
        return None
    try:
        return json.loads(raw)
    except ValueError:
        return raw.decode("utf-8", errors="replace")


class TestDevice:
    """One ``p2pc-device-test-client``: it pairs with the ticket it reads on stdin, then reports JSON events."""

    __test__ = False  # not a pytest test class, whatever its name

    def __init__(
        self,
        client_bin: Path,
        ticket: str,
        *,
        label: str,
        hub_addrs: list[str],
        relays: bool = False,
        direct_addresses: str = LOOPBACK,
        interval_ms: int = 200,
        follow: list[str] = (),
    ):
        self.ticket = ticket
        argv = [str(client_bin), "--label", label, "--interval-ms", str(interval_ms), "--direct-addresses", direct_addresses]
        if not relays:
            argv.append("--no-relays")
        for addr in hub_addrs:
            argv += ["--hub-addr", addr]
        for path in follow:
            argv += ["--follow", path]
        self.argv = argv
        self.label = label
        self.proc: subprocess.Popen | None = None
        self._events: list[dict] = []
        self._raw: list[str] = []
        self.out: LinePump | None = None
        self.err: LinePump | None = None

    def _on_line(self, line: str) -> None:
        try:
            ev = json.loads(line)
        except ValueError:
            self._raw.append(line)
            return
        if isinstance(ev, dict):
            ev["_t"] = time.monotonic()
            self._events.append(ev)
        else:
            self._raw.append(line)

    def start(self) -> None:
        self.proc = subprocess.Popen(
            self.argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        self.out = LinePump(self.proc.stdout, self._on_line)
        self.err = LinePump(self.proc.stderr)
        assert self.proc.stdin is not None
        self.proc.stdin.write(self.ticket + "\n")
        self.proc.stdin.flush()

    def events(self, kind: str | None = None) -> list[dict]:
        evs = list(self._events)
        return evs if kind is None else [e for e in evs if e.get("event") == kind]

    def count(self, kind: str, **fields: Any) -> int:
        return sum(1 for e in self.events(kind) if all(e.get(k) == v for k, v in fields.items()))

    def raw_lines(self) -> list[str]:
        return list(self._raw)

    def wait_until(self, pred: Callable[[], bool], timeout: float) -> bool:
        assert self.out is not None
        return self.out.wait_until(pred, timeout)

    def wait_for(self, pred: Callable[[dict], bool], timeout: float) -> dict | None:
        found: list[dict] = []

        def seen() -> bool:
            found[:] = [e for e in self._events if pred(e)][:1]
            return bool(found)

        self.wait_until(seen, timeout)
        return found[0] if found else None

    def exited(self, timeout: float) -> int | None:
        assert self.proc is not None
        try:
            return self.proc.wait(timeout)
        except subprocess.TimeoutExpired:
            return None

    def stop(self, timeout: float = 10) -> int | None:
        """Closes stdin (the client's stop signal) and waits for it to exit; kills it past ``timeout``."""
        if self.proc is None:
            return None
        if self.proc.stdin and not self.proc.stdin.closed:
            try:
                self.proc.stdin.close()
            except OSError:
                pass
        code = self.exited(timeout)
        if code is None:
            self.proc.kill()
            code = self.exited(timeout)
        for pump in (self.out, self.err):
            if pump is not None:
                pump.join(timeout)
        return code

    def stderr_tail(self) -> str:
        return h2core.last_line(self.err.text()) if self.err else ""
