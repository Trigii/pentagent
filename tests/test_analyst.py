"""Tests for the analyst agent: OPTIC finding → curated KnowledgeStore (DB2).

Uses a real in-memory-ish KnowledgeStore (temp file) and a fake OpticClient,
so the DB1→DB2 distillation is exercised without a live OPTIC server.
"""
from __future__ import annotations

import pytest

from pentagent.analyst import Analyst
from pentagent.memory import KnowledgeStore, Severity


class FakeOptic:
    """Stands in for OpticClient: canned findings keyed by id, plus a prose
    list_findings listing. Records whether run_correlation was called."""

    def __init__(self, findings: dict[int, dict]):
        self._f = findings
        self.correlated = False

    def run_correlation(self):
        self.correlated = True
        return "ok"

    def list_findings(self, min_severity=None, host=None, status=None, source=None,
                      since_id=None, in_scope_only=None, limit=None):
        since = since_id or 0
        lines = []
        for fid, f in sorted(self._f.items()):
            if fid <= since:
                continue
            lines.append(f"[{fid}] {f['severity'].upper():<8} {f['title']} — "
                         f"{f['host']}{f.get('path') or ''} · flow #{f.get('flow_id', 0)} · open")
        return "\n".join(lines) if lines else "No findings match these filters."

    def get_finding(self, finding_id: int):
        return self._f[finding_id]


@pytest.fixture
def store(tmp_path):
    s = KnowledgeStore(tmp_path / "db2.db")
    yield s
    s.close()


def _finding(fid, host, title, severity="high", path="", check_id="xss-reflected",
             confidence="firm", **extra):
    f = {"id": fid, "host": host, "title": title, "severity": severity, "path": path,
         "check_id": check_id, "confidence": confidence, "description": "d",
         "remediation": "fix it", "evidence": "GET / ...", "source": "engine"}
    f.update(extra)
    return f


def test_distil_ingests_findings_and_builds_entities(store):
    optic = FakeOptic({
        1: _finding(1, "api.example.com", "Reflected XSS", path="/search", check_id="xss-reflected"),
        2: _finding(2, "api.example.com", "Missing HSTS", severity="low", check_id="hsts-missing"),
    })
    a = Analyst(store=store, optic=optic)  # type: ignore[arg-type]
    res = a.distil()
    assert optic.correlated is True
    assert res.findings_ingested == 2
    assert res.cursor == 2
    # one host, one webapp (same host), one endpoint (the /search path)
    assert len(store.hosts()) == 1
    assert len(store.webapps()) == 1
    assert len(store.endpoints()) == 1
    findings = store.findings()
    assert len(findings) == 2
    kinds = {f.kind for f in findings}
    assert "xss-reflected" in kinds and "hsts-missing" in kinds
    # path-bound finding is attached to the Endpoint, the other to the WebApp
    by_kind = {f.kind: f for f in findings}
    assert by_kind["xss-reflected"].entity_type == "Endpoint"
    assert by_kind["hsts-missing"].entity_type == "WebApp"
    # severity + source mapping
    assert by_kind["xss-reflected"].severity == Severity.high
    assert by_kind["xss-reflected"].source_tool == "optic:engine"
    # evidence is linked
    assert by_kind["xss-reflected"].evidence_id is not None


def test_distil_is_idempotent_via_upsert(store):
    optic = FakeOptic({1: _finding(1, "api.example.com", "Reflected XSS", path="/s")})
    a = Analyst(store=store, optic=optic)  # type: ignore[arg-type]
    a.distil()
    a.distil()   # again — natural-key upsert must not duplicate
    assert len(store.findings()) == 1
    assert len(store.webapps()) == 1


def test_cursor_limits_to_new_findings(store):
    optic = FakeOptic({
        1: _finding(1, "a.example.com", "f1"),
        2: _finding(2, "b.example.com", "f2"),
        3: _finding(3, "c.example.com", "f3"),
    })
    a = Analyst(store=store, optic=optic)  # type: ignore[arg-type]
    res = a.distil(since_id=1)
    assert res.findings_ingested == 2       # only #2 and #3
    assert res.cursor == 3


def test_confidence_word_maps_to_float(store):
    optic = FakeOptic({1: _finding(1, "api.example.com", "t", confidence="tentative")})
    a = Analyst(store=store, optic=optic)  # type: ignore[arg-type]
    a.distil()
    assert store.findings()[0].confidence == 0.4


def test_invalid_severity_defaults_to_info(store):
    optic = FakeOptic({1: _finding(1, "api.example.com", "t", severity="bogus")})
    a = Analyst(store=store, optic=optic)  # type: ignore[arg-type]
    a.distil()
    assert store.findings()[0].severity == Severity.info


def test_no_findings_is_a_noop(store):
    optic = FakeOptic({})
    a = Analyst(store=store, optic=optic, run_correlation=False)  # type: ignore[arg-type]
    res = a.distil()
    assert res.findings_ingested == 0
    assert store.findings() == []


def test_run_correlation_can_be_disabled(store):
    optic = FakeOptic({1: _finding(1, "api.example.com", "t")})
    a = Analyst(store=store, optic=optic, run_correlation=False)  # type: ignore[arg-type]
    a.distil()
    assert optic.correlated is False
