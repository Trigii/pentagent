"""Live monitor: snapshot reading over knowledge.db + audit.jsonl."""
from __future__ import annotations

import json

from pentagent.memory import Finding, Host, KnowledgeStore, Observation, Severity, WebApp
from pentagent.reporting.monitor import read_snapshot, render_dashboard
from pentagent.safety import AuditLog


def _seed_db(path):
    store = KnowledgeStore(path)
    try:
        store.commit(Observation(
            hosts=[Host(hostname="api.example.com", ip="1.2.3.4")],
            webapps=[WebApp(host_id=-1, scheme="https", base_url="https://api.example.com")],
        ))
        hid = store.hosts()[0].id
        store.commit(Observation(findings=[
            Finding(kind="sqli", severity=Severity.high, entity_type="Host", entity_id=hid,
                    confidence=0.9, title="SQLi in /search", template_id="sqli-1"),
            Finding(kind="misconfig", severity=Severity.low, entity_type="Host", entity_id=hid,
                    confidence=0.6, title="Missing HSTS", template_id="hsts-1"),
        ]))
    finally:
        store.close()


def _write_audit(path, *, ended=True):
    log = AuditLog(path)
    log.log("session_start", {"program_name": "demo", "authorized_by": "Tris",
                              "seed_targets": ["https://api.example.com"]})
    log.log("phase_transition", {"from": "recon", "to": "enum"})
    log.log("iter_summary", {"action": {"tool": "httpx", "phase": "enum"}})
    log.log("iter_summary", {"action": {"tool": "nuclei", "phase": "enum"}})
    log.log("iter_summary", {"action": {"tool": "httpx", "phase": "enum"}})
    log.log("optic_connected", {"url": "http://127.0.0.1:8765/mcp"})
    log.log("poc_sent", {"poc_id": 1, "status_code": 200})
    log.log("poc_sent", {"poc_id": 2, "status_code": 500})
    if ended:
        log.log("session_end", {"reason": "goals_met"})


def test_snapshot_reads_graph_and_findings(tmp_path):
    _seed_db(tmp_path / "knowledge.db")
    _write_audit(tmp_path / "audit.jsonl")
    snap = read_snapshot(tmp_path)
    assert snap.graph["hosts"] == 1
    assert snap.graph["findings"] == 2
    assert snap.overall_risk == "HIGH"
    assert snap.sev_counts.get("high") == 1
    assert snap.top_findings[0][0] == "HIGH"  # highest severity first


def test_snapshot_reads_tools_phases_optic_from_audit(tmp_path):
    _seed_db(tmp_path / "knowledge.db")
    _write_audit(tmp_path / "audit.jsonl")
    snap = read_snapshot(tmp_path)
    # This is the payload-vs-data regression: tool/phase counts must be non-empty.
    assert snap.tool_counts == {"httpx": 2, "nuclei": 1}
    assert snap.phases == ["enum"]
    assert snap.optic_connected is True
    assert snap.pocs_sent == 2
    assert snap.seed_targets == ["https://api.example.com"]
    assert snap.program_name == "demo"


def test_snapshot_running_vs_ended(tmp_path):
    _seed_db(tmp_path / "knowledge.db")
    _write_audit(tmp_path / "audit.jsonl", ended=False)
    snap = read_snapshot(tmp_path)
    assert snap.running is True
    assert snap.stop_reason is None

    _write_audit(tmp_path / "audit2.jsonl", ended=True)
    # point reader at a dir whose audit is ended
    (tmp_path / "audit.jsonl").write_text((tmp_path / "audit2.jsonl").read_text())
    snap2 = read_snapshot(tmp_path)
    assert snap2.running is False
    assert snap2.stop_reason == "goals_met"


def test_snapshot_verifies_audit_chain(tmp_path):
    _seed_db(tmp_path / "knowledge.db")
    _write_audit(tmp_path / "audit.jsonl")
    assert read_snapshot(tmp_path, verify_audit=True).audit_ok is True


def test_snapshot_tolerates_empty_session(tmp_path):
    snap = read_snapshot(tmp_path)
    assert snap.graph == {}
    assert snap.running is False
    assert snap.tool_counts == {}


def test_snapshot_skips_corrupt_audit_lines(tmp_path):
    _seed_db(tmp_path / "knowledge.db")
    ap = tmp_path / "audit.jsonl"
    _write_audit(ap)
    with ap.open("a") as f:
        f.write("not json at all\n")
    snap = read_snapshot(tmp_path)  # must not raise
    assert snap.graph["findings"] == 2


def test_render_dashboard_smoke(tmp_path):
    _seed_db(tmp_path / "knowledge.db")
    _write_audit(tmp_path / "audit.jsonl")
    snap = read_snapshot(tmp_path, verify_audit=True)
    panel = render_dashboard(snap)
    from rich.console import Console

    out = Console(record=True, width=100)
    out.print(panel)
    text = out.export_text()
    assert "SQLi in /search" in text
    assert "httpx" in text
