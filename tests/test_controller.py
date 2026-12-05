"""Tests for the controller wiring added to the Orchestrator: specialist
team, OPTIC toggle, analyst-distil hook, and the LLM `is_done` cadence.

These construct a real Orchestrator (cheap: no tools are spawned) and poke
the small helper methods, so the wiring is covered without running the loop.
"""
from __future__ import annotations

import pytest

from pentagent.config import Settings
from pentagent.orchestrator.orchestrator import Orchestrator
from pentagent.safety import Scope


def _settings(**session_over):
    raw = {
        "session": {"max_iterations": 5, "wallclock_minutes": 5, **session_over},
        "llm": {"default": "anthropic",
                "providers": {"anthropic": {"model": "m", "api_key_env": "K"}}},
        "tools": {},
    }
    return Settings.model_validate(raw)


def _scope():
    return Scope(
        program_name="t", authorized_by="me", authorized_on="2026-01-01",
        authorization_source="tests", operator="t@example.com",
        include=["*.example.com"], aggressive_opt_in=["*.example.com"],
    )


def _orch(tmp_path, settings=None, planner_llm=None):
    return Orchestrator(
        settings=settings or _settings(),
        scope=_scope(),
        planner_llm=planner_llm,
        session_dir=tmp_path / "sess",
        seed_targets=["https://api.example.com"],
    )


def test_team_wired_and_optic_off_by_default(tmp_path):
    o = _orch(tmp_path)
    try:
        assert o.team is not None
        assert o.optic is None and o.sender is None and o.analyst is None
    finally:
        o.close()


def test_should_check_done_false_without_llm(tmp_path):
    o = _orch(tmp_path)
    try:
        assert o._should_check_done() is False
    finally:
        o.close()


class _FakeLLMPlanner:
    def __init__(self, done=False):
        self._done = done
        self.calls = 0

    def is_done(self, store):
        self.calls += 1
        return self._done, "fake"


def test_should_check_done_cadence(tmp_path):
    o = _orch(tmp_path, settings=_settings(llm_done_every=3))
    try:
        o.llm_planner = _FakeLLMPlanner()
        o.budget.iterations = 0
        assert o._should_check_done() is True      # 0 % 3 == 0
        o.budget.iterations = 1
        assert o._should_check_done() is False
        o.budget.iterations = 3
        assert o._should_check_done() is True
    finally:
        o.close()


def test_should_check_done_disabled_by_flag(tmp_path):
    o = _orch(tmp_path, settings=_settings(llm_done_check=False))
    try:
        o.llm_planner = _FakeLLMPlanner()
        assert o._should_check_done() is False
    finally:
        o.close()


class _FakeAnalyst:
    def __init__(self):
        self.calls = []

    def distil(self, *, since_id=0):
        self.calls.append(since_id)
        from pentagent.analyst import AnalystResult
        return AnalystResult(findings_ingested=1, cursor=since_id + 2)


def test_analyst_distil_hook_advances_cursor(tmp_path):
    o = _orch(tmp_path)
    try:
        o.analyst = _FakeAnalyst()
        assert o._optic_cursor == 0
        o._run_analyst_distil()
        assert o._optic_cursor == 2
        o._run_analyst_distil()
        assert o._optic_cursor == 4
        assert o.analyst.calls == [0, 2]
    finally:
        o.close()


def test_analyst_distil_noop_without_optic(tmp_path):
    o = _orch(tmp_path)
    try:
        o._run_analyst_distil()   # analyst is None → must not raise
        assert o._optic_cursor == 0
    finally:
        o.close()
