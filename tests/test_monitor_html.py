"""HTML dashboard export for the monitor."""
from __future__ import annotations

import sys

from pentagent.reporting.monitor import read_snapshot, render_html

sys.path.insert(0, "tests")
from test_monitor import _seed_db, _write_audit  # reuse fixtures  # noqa: E402


def test_render_html_is_standalone_and_populated(tmp_path):
    _seed_db(tmp_path / "knowledge.db")
    _write_audit(tmp_path / "audit.jsonl")
    (tmp_path / "report.md").write_text("# r")
    snap = read_snapshot(tmp_path, verify_audit=True)
    html = render_html(snap)

    assert html.startswith("<!doctype html>")
    assert "</html>" in html.strip()
    # self-contained: no scripts and no external asset references
    assert "<script" not in html.lower()
    assert "src=" not in html.lower() and "href=" not in html.lower()
    assert "<link" not in html.lower()
    # content present
    assert "SQLi in /search" in html
    assert "httpx" in html
    assert "DONE (goals_met)" in html
    assert "chain ok" in html
    assert "high=1" in html


def test_render_html_escapes_finding_titles(tmp_path):
    from pentagent.memory import Finding, Host, KnowledgeStore, Observation, Severity

    store = KnowledgeStore(tmp_path / "knowledge.db")
    try:
        store.commit(Observation(hosts=[Host(hostname="x")]))
        hid = store.hosts()[0].id
        store.commit(Observation(findings=[
            Finding(kind="xss", severity=Severity.high, entity_type="Host", entity_id=hid,
                    title="<script>alert(1)</script>", template_id="t1"),
        ]))
    finally:
        store.close()
    snap = read_snapshot(tmp_path)
    html = render_html(snap)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


def test_render_html_empty_session(tmp_path):
    snap = read_snapshot(tmp_path)
    html = render_html(snap)  # must not raise
    assert "no findings yet" in html
