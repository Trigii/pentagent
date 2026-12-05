"""Tests for increment 5 wiring: OPTIC export_report hook on the orchestrator,
the kill-switch CLI helper, and the OpticConfig auto-send override."""
from __future__ import annotations

import pytest

from pentagent.cli import engage_kill_switch
from pentagent.config import Settings
from pentagent.orchestrator.orchestrator import Orchestrator
from pentagent.safety import Scope


def _settings(**optic_send):
    raw = {
        "session": {"max_iterations": 3, "wallclock_minutes": 3},
        "llm": {"default": "anthropic",
                "providers": {"anthropic": {"model": "m", "api_key_env": "K"}}},
        "tools": {},
    }
    if optic_send:
        raw["optic"] = {"enabled": False, "send": optic_send}
    return Settings.model_validate(raw)


def _scope():
    return Scope(program_name="t", authorized_by="me", authorized_on="2026-01-01",
                 authorization_source="tests", operator="t@example.com",
                 include=["*.example.com"], aggressive_opt_in=["*.example.com"])


def _orch(tmp_path):
    return Orchestrator(settings=_settings(), scope=_scope(), planner_llm=None,
                        session_dir=tmp_path / "sess", seed_targets=["https://api.example.com"])


class _FakeOpticReport:
    def __init__(self):
        self.calls = []

    def export_report(self, fmt="markdown"):
        self.calls.append(fmt)
        return {"markdown": "# report\nok", "json": '{"findings": []}', "sarif": "{}"}[fmt]


def test_optic_export_writes_files(tmp_path):
    o = _orch(tmp_path)
    try:
        o.optic = _FakeOpticReport()
        out = o._run_optic_export()
        assert set(out.keys()) == {"optic_markdown", "optic_json", "optic_sarif"}
        assert (o.session_dir / "optic_report.md").read_text().startswith("# report")
        assert (o.session_dir / "optic_report.json").exists()
        assert o.optic.calls == ["markdown", "json", "sarif"]
    finally:
        o.close()


def test_optic_export_noop_without_optic(tmp_path):
    o = _orch(tmp_path)
    try:
        assert o._run_optic_export() == {}
    finally:
        o.close()


def test_kill_switch_helper_writes_file(tmp_path):
    ks = engage_kill_switch(tmp_path / "sess", "STOP")
    assert ks.exists() and ks.name == "STOP"
    assert ks.read_text().strip() == "stop"


def test_auto_send_override_in_config():
    s = _settings(auto_send="full")
    assert s.optic.send.auto_send == "full"
