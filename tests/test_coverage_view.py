"""Per-asset test-coverage matrix."""
from __future__ import annotations

import json
import time

import pytest

from pentagent.memory.models import Host, Observation, WebApp
from pentagent.memory.store import KnowledgeStore
from pentagent.reporting.coverage import (
    EXPECTED,
    coverage_summary,
    per_asset_coverage,
    render_coverage_table,
)


@pytest.fixture
def store(tmp_path):
    s = KnowledgeStore(tmp_path / "kb.db")
    yield s
    s.close()


def _seed(store: KnowledgeStore):
    obs = Observation(
        hosts=[Host(hostname="app.example.com", ip="10.0.0.5")],
        webapps=[WebApp(host_id=-1, scheme="https", base_url="https://app.example.com")],
        source_tool="seed",
    )
    store.commit(obs)
    return store.hosts()[0], store.webapps()[0]


def _run(store, tool, params, exit_code=0):
    store.record_action(
        tool=tool, params_json=json.dumps(params),
        started_at=time.time(), finished_at=time.time(),
        exit_code=exit_code, cache_key=f"{tool}:{json.dumps(params)}",
    )


def test_empty_store_has_no_rows(store):
    assert per_asset_coverage(store) == []


def test_untested_assets_report_zero_coverage(store):
    _seed(store)
    rows = per_asset_coverage(store)
    assert len(rows) == 2
    for r in rows:
        assert r.categories == set()
        assert r.pct == 0
        assert r.missing == list(EXPECTED[r.asset_type])


def test_credits_run_by_webapp_id(store):
    _, w = _seed(store)
    _run(store, "nuclei", {"webapp_id": w.id})          # vuln-scan
    _run(store, "whatweb", {"webapp_id": w.id})         # fingerprint
    rows = {r.asset_type: r for r in per_asset_coverage(store)}
    wa = rows["WebApp"]
    assert "vuln-scan" in wa.categories and "fingerprint" in wa.categories
    assert "nuclei" in wa.tools and "whatweb" in wa.tools
    assert "content-discovery" in wa.missing


def test_credits_run_by_target_string_for_host(store):
    h, _ = _seed(store)
    _run(store, "nmap", {"target": "app.example.com"})   # port-scan → Host
    rows = {r.asset_type: r for r in per_asset_coverage(store)}
    assert "port-scan" in rows["Host"].categories
    assert "vuln-scan" in rows["Host"].missing


def test_credits_webapp_by_url_target(store):
    _seed(store)
    _run(store, "ffuf", {"url": "https://app.example.com"})  # content-discovery
    wa = {r.asset_type: r for r in per_asset_coverage(store)}["WebApp"]
    assert "content-discovery" in wa.categories


def test_failed_runs_not_credited(store):
    _, w = _seed(store)
    _run(store, "nuclei", {"webapp_id": w.id}, exit_code=-1)   # dead-tool marker
    wa = {r.asset_type: r for r in per_asset_coverage(store)}["WebApp"]
    assert "vuln-scan" not in wa.categories


def test_pct_and_full_coverage(store):
    _, w = _seed(store)
    for tool in ("whatweb", "ffuf", "arjun", "nuclei", "sqlmap"):
        _run(store, tool, {"webapp_id": w.id})
    wa = {r.asset_type: r for r in per_asset_coverage(store)}["WebApp"]
    # whatweb=fingerprint, ffuf=content-discovery, arjun=param-discovery,
    # nuclei=vuln-scan, sqlmap=exploitation → all 5 expected covered
    assert wa.missing == []
    assert wa.pct == 100


def test_summary_counts(store):
    _, w = _seed(store)
    _run(store, "whatweb", {"webapp_id": w.id})
    s = coverage_summary(per_asset_coverage(store))
    assert s["assets"] == 2
    assert s["untested"] == 1          # the host was never touched
    assert 0 <= s["avg_pct"] <= 100


def test_render_table_smoke(store):
    _seed(store)
    _run(store, "whatweb", {"webapp_id": store.webapps()[0].id})
    table = render_coverage_table(per_asset_coverage(store))
    assert table is not None  # constructs without error
