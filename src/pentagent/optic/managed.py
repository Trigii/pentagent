"""Embedded/managed OPTIC — spawn and supervise OPTIC, then auto-connect.

pentagent and OPTIC stay two programs. Managed mode does not merge them; it
keeps OPTIC as a **vendored dependency** (a pinned checkout under
``optic.managed.optic_path`` — a git submodule or a pinned clone) and lets
pentagent bring it up as a set of child processes:

- the OPTIC **proxy** (the intercepting capture that fills DB1), always; and
- the OPTIC **MCP server**, when the transport is ``http`` (over ``stdio`` the
  MCP SDK spawns ``optic mcp`` itself, so only the proxy needs supervising).

:class:`ManagedOptic` is a small process supervisor: it spawns the configured
commands, waits for each port to accept connections, and tears the children
down on exit (SIGTERM, then kill). :func:`connect_managed` chains it to the
existing :func:`pentagent.optic.transport.connect`, so one call yields a live,
connected :class:`~pentagent.optic.client.OpticClient` with capture running
underneath — the natural backend for a future GUI "OPTIC: on" toggle.

The **evidence boundary is unchanged**: pentagent never reaches into OPTIC's
store or process state; it starts and stops a separate program and talks to it
only over the MCP tool surface, exactly as in unmanaged mode.

Process spawning and the readiness probe are injectable, so the whole
supervisor is unit-testable with fakes — no real OPTIC or open socket needed.
"""
from __future__ import annotations

import os
import socket
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Protocol

from ..logging_setup import get_logger

logger = get_logger(__name__)


class ManagedOpticError(RuntimeError):
    """A managed OPTIC child failed to start, died, or was misconfigured."""


class Proc(Protocol):
    """The slice of :class:`subprocess.Popen` the supervisor relies on."""

    pid: int

    def poll(self) -> int | None: ...
    def terminate(self) -> None: ...
    def kill(self) -> None: ...
    def wait(self, timeout: float | None = None) -> int: ...


# spawn(argv, cwd, env) -> Proc
SpawnFn = Callable[[list[str], "str | None", "dict[str, str]"], Proc]
# ready(host, port) -> bool
ReadyFn = Callable[[str, int], bool]


def _default_spawn(argv: list[str], cwd: str | None, env: dict[str, str]) -> Proc:
    return subprocess.Popen(  # noqa: S603 — argv is operator-configured, not user input
        argv, cwd=cwd, env=env,
        stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT,
    )


def _tcp_ready(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=0.5):
            return True
    except OSError:
        return False


@dataclass
class _Child:
    name: str                       # "proxy" | "mcp"
    argv: list[str]
    host: str
    port: int
    proc: Proc | None = None


@dataclass
class ManagedOptic:
    """Supervise the OPTIC proxy (+ MCP server over HTTP) as child processes."""

    children: list[_Child]
    cwd: str | None = None
    env: dict[str, str] = field(default_factory=dict)
    startup_timeout_s: float = 30.0
    shutdown_timeout_s: float = 5.0
    spawn: SpawnFn = _default_spawn
    ready: ReadyFn = _tcp_ready
    _started: bool = False

    # -- construction ---------------------------------------------------
    @classmethod
    def from_settings(cls, settings, *, spawn: SpawnFn | None = None,
                      ready: ReadyFn | None = None) -> "ManagedOptic":
        """Build a supervisor from a :class:`~pentagent.config.Settings`.

        Reads ``settings.optic.managed`` and ``settings.optic.transport``: the
        proxy is always supervised; the MCP server is added only over HTTP.
        Raises :class:`ManagedOpticError` if a required command is unset.
        """
        m = settings.optic.managed
        transport = settings.optic.transport
        subs = {
            "proxy_host": m.proxy_host, "proxy_port": str(m.proxy_port),
            "mcp_host": m.mcp_host, "mcp_port": str(m.mcp_port),
        }

        def _fill(argv: list[str]) -> list[str]:
            python = m.python or _default_python(m.optic_path)
            out = []
            for tok in argv:
                if tok == "{python}":
                    out.append(python)
                    continue
                out.append(tok.format(**subs))
            return out

        children: list[_Child] = []
        if not m.proxy_command:
            raise ManagedOpticError(
                "managed OPTIC is enabled but optic.managed.proxy_command is unset — "
                "set the argv that launches the OPTIC proxy (cwd = optic_path)."
            )
        children.append(_Child("proxy", _fill(m.proxy_command), m.proxy_host, m.proxy_port))
        if transport == "http":
            if not m.mcp_command:
                raise ManagedOpticError(
                    "managed OPTIC over http transport needs optic.managed.mcp_command — "
                    "set the argv that launches the OPTIC MCP server, or use transport='stdio' "
                    "(the MCP SDK then spawns 'optic mcp' itself and only the proxy is managed)."
                )
            children.append(_Child("mcp", _fill(m.mcp_command), m.mcp_host, m.mcp_port))

        env = {**os.environ, **m.env}
        return cls(
            children=children,
            cwd=m.optic_path,
            env=env,
            startup_timeout_s=m.startup_timeout_s,
            shutdown_timeout_s=m.shutdown_timeout_s,
            spawn=spawn or _default_spawn,
            ready=ready or _tcp_ready,
        )

    # -- lifecycle ------------------------------------------------------
    def start(self) -> "ManagedOptic":
        """Spawn every child and block until each port is ready. Idempotent.

        On timeout or an early exit, tears down whatever started and raises
        :class:`ManagedOpticError`, so a failed start never leaks processes.
        """
        if self._started:
            return self
        try:
            for child in self.children:
                logger.info("managed optic: starting %s → %s", child.name, " ".join(child.argv))
                child.proc = self.spawn(child.argv, self.cwd, self.env)
                self._await_ready(child)
            self._started = True
            logger.info("managed optic: all children ready")
            return self
        except Exception:
            self.stop()
            raise

    def _await_ready(self, child: _Child) -> None:
        deadline = time.time() + self.startup_timeout_s
        while time.time() < deadline:
            rc = child.proc.poll() if child.proc is not None else -1
            if rc is not None:
                raise ManagedOpticError(
                    f"managed optic: {child.name} exited with code {rc} during startup"
                )
            if self.ready(child.host, child.port):
                logger.info("managed optic: %s ready on %s:%s", child.name, child.host, child.port)
                return
            time.sleep(0.1)
        raise ManagedOpticError(
            f"managed optic: {child.name} not ready on {child.host}:{child.port} "
            f"within {self.startup_timeout_s:g}s"
        )

    def check(self) -> None:
        """Raise if a child that should be running has died (for supervision)."""
        for child in self.children:
            if child.proc is not None and child.proc.poll() is not None:
                raise ManagedOpticError(
                    f"managed optic: {child.name} is no longer running "
                    f"(exit code {child.proc.poll()})"
                )

    def stop(self) -> None:
        """Terminate children gracefully (SIGTERM, wait, then kill)."""
        for child in reversed(self.children):
            proc = child.proc
            if proc is None:
                continue
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=self.shutdown_timeout_s)
                except Exception:
                    proc.kill()
                    try:
                        proc.wait(timeout=self.shutdown_timeout_s)
                    except Exception:
                        pass
            child.proc = None
        self._started = False

    def status(self) -> dict:
        """A GUI-friendly snapshot: overall + per-child pid/port/alive."""
        def _alive(p: Proc | None) -> bool:
            return bool(p is not None and p.poll() is None)

        return {
            "running": self._started and all(_alive(c.proc) for c in self.children),
            "children": [
                {
                    "name": c.name,
                    "pid": (c.proc.pid if c.proc is not None else None),
                    "host": c.host, "port": c.port,
                    "alive": _alive(c.proc),
                }
                for c in self.children
            ],
        }

    def __enter__(self) -> "ManagedOptic":
        return self.start()

    def __exit__(self, *exc) -> None:
        self.stop()


def _default_python(optic_path: str | None) -> str:
    """Pick the interpreter to run OPTIC: its venv if the checkout has one,
    else the interpreter running pentagent."""
    if optic_path:
        for candidate in (".venv/bin/python", "venv/bin/python", ".venv/Scripts/python.exe"):
            p = Path(optic_path) / candidate
            if p.exists():
                return str(p)
    return sys.executable


def connect_managed(settings, *, spawn: SpawnFn | None = None, ready: ReadyFn | None = None):
    """Start managed OPTIC, then connect the MCP client to it.

    Returns ``(supervisor, transport)``. The caller wraps ``transport`` in an
    :class:`~pentagent.optic.client.OpticClient` (as unmanaged mode does) and
    calls ``supervisor.stop()`` when the run ends — or uses the supervisor as a
    context manager. Over HTTP the client targets the managed MCP port; over
    stdio the MCP SDK spawns ``optic mcp`` and only the proxy is supervised.
    """
    from . import transport as _transport

    supervisor = ManagedOptic.from_settings(settings, spawn=spawn, ready=ready).start()
    try:
        m = settings.optic.managed
        if settings.optic.transport == "http":
            url = f"http://{m.mcp_host}:{m.mcp_port}/mcp"
            t = _transport.connect("http", url=url)
        else:
            t = _transport.connect(
                "stdio",
                command=settings.optic.stdio_command,
                args=settings.optic.stdio_args,
            )
        return supervisor, t
    except Exception:
        supervisor.stop()
        raise


__all__ = [
    "ManagedOptic",
    "ManagedOpticError",
    "connect_managed",
    "Proc",
]
