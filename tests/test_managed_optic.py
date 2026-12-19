"""Tests for embedded/managed OPTIC supervision — fakes, no real OPTIC."""
from __future__ import annotations

import pytest

from pentagent.config import Settings
from pentagent.optic.managed import ManagedOptic, ManagedOpticError


# --- fakes -----------------------------------------------------------------
class FakeProc:
    def __init__(self, argv):
        self.argv = argv
        self.pid = 4242
        self._rc: int | None = None
        self.terminated = False
        self.killed = False

    def poll(self):
        return self._rc

    def terminate(self):
        self.terminated = True
        self._rc = 0

    def kill(self):
        self.killed = True
        self._rc = -9

    def wait(self, timeout=None):
        return self._rc if self._rc is not None else 0

    def die(self, rc=1):
        self._rc = rc


def _settings(**managed) -> Settings:
    base = {
        "enabled": True,
        "proxy_command": ["{python}", "-m", "optic.proxy", "--port", "{proxy_port}"],
        "mcp_command": ["{python}", "-m", "optic.mcp", "--port", "{mcp_port}"],
        "python": "/usr/bin/python3",
    }
    base.update(managed)
    data = {
        "llm": {"providers": {}, "default": "none"},
        "optic": {"enabled": True, "transport": "http", "managed": base},
    }
    return Settings.model_validate(data)


def test_start_spawns_and_readies_all_children():
    spawned: list[FakeProc] = []

    def spawn(argv, cwd, env):
        p = FakeProc(argv)
        spawned.append(p)
        return p

    sup = ManagedOptic.from_settings(_settings(), spawn=spawn, ready=lambda h, p: True).start()
    assert len(spawned) == 2  # proxy + mcp (http)
    st = sup.status()
    assert st["running"] is True
    assert {c["name"] for c in st["children"]} == {"proxy", "mcp"}
    sup.stop()
    assert all(p.terminated for p in spawned)
    assert sup.status()["running"] is False


def test_placeholders_and_python_substituted():
    captured: list[list[str]] = []

    def spawn(argv, cwd, env):
        captured.append(argv)
        return FakeProc(argv)

    ManagedOptic.from_settings(
        _settings(proxy_port=9090, mcp_port=9765),
        spawn=spawn, ready=lambda h, p: True,
    ).start()
    proxy_argv = captured[0]
    assert proxy_argv[0] == "/usr/bin/python3"
    assert "9090" in proxy_argv
    assert "{proxy_port}" not in " ".join(proxy_argv)


def test_stdio_transport_supervises_proxy_only():
    data = {
        "llm": {"providers": {}, "default": "none"},
        "optic": {
            "enabled": True, "transport": "stdio",
            "managed": {"enabled": True, "proxy_command": ["optic", "proxy"]},
        },
    }
    settings = Settings.model_validate(data)
    sup = ManagedOptic.from_settings(settings, spawn=lambda *a: FakeProc(a[0]), ready=lambda h, p: True).start()
    assert [c["name"] for c in sup.status()["children"]] == ["proxy"]


def test_missing_proxy_command_raises():
    data = {
        "llm": {"providers": {}, "default": "none"},
        "optic": {"enabled": True, "transport": "stdio", "managed": {"enabled": True}},
    }
    with pytest.raises(ManagedOpticError, match="proxy_command"):
        ManagedOptic.from_settings(Settings.model_validate(data))


def test_http_without_mcp_command_raises():
    with pytest.raises(ManagedOpticError, match="mcp_command"):
        ManagedOptic.from_settings(_settings(mcp_command=[]))


def test_readiness_timeout_tears_down():
    spawned: list[FakeProc] = []

    def spawn(argv, cwd, env):
        p = FakeProc(argv)
        spawned.append(p)
        return p

    sup = ManagedOptic.from_settings(
        _settings(startup_timeout_s=0.3), spawn=spawn, ready=lambda h, p: False,
    )
    with pytest.raises(ManagedOpticError, match="not ready"):
        sup.start()
    # the proxy that was spawned is cleaned up
    assert spawned and spawned[0].terminated


def test_child_dies_during_startup_raises():
    def spawn(argv, cwd, env):
        p = FakeProc(argv)
        p.die(rc=3)
        return p

    sup = ManagedOptic.from_settings(_settings(), spawn=spawn, ready=lambda h, p: False)
    with pytest.raises(ManagedOpticError, match="exited with code 3"):
        sup.start()


def test_check_detects_dead_child():
    procs: list[FakeProc] = []

    def spawn(argv, cwd, env):
        p = FakeProc(argv)
        procs.append(p)
        return p

    sup = ManagedOptic.from_settings(_settings(), spawn=spawn, ready=lambda h, p: True).start()
    sup.check()  # all alive
    procs[1].die()
    with pytest.raises(ManagedOpticError, match="no longer running"):
        sup.check()
    sup.stop()


def test_start_is_idempotent():
    n = {"count": 0}

    def spawn(argv, cwd, env):
        n["count"] += 1
        return FakeProc(argv)

    sup = ManagedOptic.from_settings(_settings(), spawn=spawn, ready=lambda h, p: True)
    sup.start()
    sup.start()
    assert n["count"] == 2  # proxy + mcp spawned once, not again
    sup.stop()


def test_context_manager_starts_and_stops():
    procs: list[FakeProc] = []
    sup = ManagedOptic.from_settings(
        _settings(), spawn=lambda a, c, e: procs.append(FakeProc(a)) or procs[-1],
        ready=lambda h, p: True,
    )
    with sup:
        assert sup.status()["running"]
    assert all(p.terminated for p in procs)
