"""Tests for host-header injection / cache-poisoning probes."""
from __future__ import annotations

from pentagent.exploit import hostheader as H

CANARY = "deadbeef.pentagent-oob.test"


def test_payloads_cover_each_header():
    sets = H.host_header_payloads(CANARY)
    seen = set()
    for s in sets:
        seen.update(s.keys())
    assert "Host" in seen and "X-Forwarded-Host" in seen
    # Forwarded uses the host=... syntax.
    fwd = [s for s in sets if "Forwarded" in s][0]
    assert fwd["Forwarded"] == f"host={CANARY}"


def test_new_host_canary_shape():
    c = H.new_host_canary("abc")
    assert c == "abc.pentagent-oob.test"
    auto = H.new_host_canary()
    assert auto.endswith(".pentagent-oob.test") and auto != c


def test_is_cacheable():
    assert H.is_cacheable(200, {"Cache-Control": "public, max-age=60"})
    assert H.is_cacheable(200, {"Age": "12"})
    assert H.is_cacheable(200, {"X-Cache": "HIT from edge"})
    assert not H.is_cacheable(200, {"Cache-Control": "no-store"})
    assert not H.is_cacheable(200, {"Cache-Control": "private, max-age=0"})
    assert not H.is_cacheable(200, {})


def test_reflection_in_location_is_high():
    issues = H.detect_host_injection(
        canary_host=CANARY, request_header="X-Forwarded-Host", status=302,
        response_headers={"Location": f"https://{CANARY}/reset?token=abc"},
    )
    assert any(i.kind == "host-header-injection" and i.severity == "high" for i in issues)
    assert not any(i.kind == "cache-poisoning" for i in issues)  # 302 not cacheable


def test_reflection_in_body_url_is_medium():
    issues = H.detect_host_injection(
        canary_host=CANARY, request_header="Host", status=200,
        response_headers={},
        body=f'<a href="https://{CANARY}/verify">click</a>',
    )
    assert any(i.kind == "host-header-injection" and i.severity == "medium" for i in issues)


def test_reflection_plus_cacheable_escalates_to_cache_poisoning():
    issues = H.detect_host_injection(
        canary_host=CANARY, request_header="X-Forwarded-Host", status=200,
        response_headers={"Cache-Control": "public, max-age=300"},
        body=f'<link rel="canonical" href="https://{CANARY}/">',
    )
    kinds = {i.kind for i in issues}
    assert "host-header-injection" in kinds and "cache-poisoning" in kinds
    assert any(i.header == "X-Forwarded-Host" for i in issues)


def test_no_reflection_no_issue():
    issues = H.detect_host_injection(
        canary_host=CANARY, request_header="Host", status=200,
        response_headers={"Location": "https://legit.example.com/"},
        body="<p>nothing here</p>",
    )
    assert issues == []


def test_findings_conversion():
    issues = H.detect_host_injection(
        canary_host=CANARY, request_header="X-Forwarded-Host", status=302,
        response_headers={"Location": f"https://{CANARY}/x"},
    )
    findings = H.hostheader_findings(issues, entity_type="Endpoint", entity_id=3)
    assert findings and findings[0].entity_type == "Endpoint"
    assert findings[0].source_tool == "hostheader-probe"
    assert findings[0].severity.value == "high"
