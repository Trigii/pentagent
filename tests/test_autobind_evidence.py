"""Auto-binding OPTIC evidence onto confirmed PoCs/findings."""
from __future__ import annotations

import json

import pytest

from pentagent.exploit import ActiveExploiter
from pentagent.memory.models import Severity
from pentagent.memory.store import KnowledgeStore
from pentagent.optic import EvidenceBinder, OpticClient
from pentagent.optic.sender import SendResult, SenderHalted


FLOW_PROSE = (
    "Flow #903 · https://api.example.com · 5 ms\n\n"
    "===== REQUEST =====\nGET /search?q=PENTAGENTAABB HTTP/1.1\nHost: api.example.com\n\n"
    "===== RESPONSE =====\nHTTP/1.1 200 OK\n\n<html>PENTAGENTAABB</html>\n"
)


class FakeTransport:
    def __init__(self, responses):
        self.responses = responses
        self.calls = []

    def call_tool(self, name, arguments):
        self.calls.append((name, arguments))
        val = self.responses.get(name, "")
        return val if isinstance(val, str) else json.dumps(val)


@pytest.fixture
def store(tmp_path):
    s = KnowledgeStore(tmp_path / "kb.db")
    yield s
    s.close()


# --------------------------------------------------- record_confirmed (binder)
def test_record_confirmed_files_finding_and_binds_flow(store):
    client = OpticClient(FakeTransport({"get_flow": FLOW_PROSE}))
    binder = EvidenceBinder(client, store)

    bound = binder.record_confirmed(
        kind="xss", severity="high", entity_type="WebApp", entity_id=1,
        title="xss probe: q on /search", description="confirmed", flow_id=903,
        payload="xss: q",
    )
    assert bound.attached and bound.flow_id == 903

    findings = store.findings()
    assert len(findings) == 1
    f = findings[0]
    assert f.kind == "xss" and f.severity == Severity.high
    assert f.entity_type == "WebApp" and f.entity_id == 1
    assert f.evidence_id == bound.evidence_id

    ev = store.evidence_for(f)
    assert ev is not None
    assert ev.request.startswith("GET /search")
    assert ev.response.startswith("HTTP/1.1 200 OK")
    assert ev.payload == "xss: q"


def test_record_confirmed_coerces_severity_and_dedupes(store):
    client = OpticClient(FakeTransport({"get_flow": FLOW_PROSE}))
    binder = EvidenceBinder(client, store)
    kw = dict(kind="sqli", entity_type="WebApp", entity_id=2,
              title="t", flow_id=903)
    binder.record_confirmed(severity="bogus", **kw)      # coerces to info
    binder.record_confirmed(severity="high", **kw)       # same natural key → upsert
    findings = store.findings()
    assert len(findings) == 1                            # not duplicated
    assert findings[0].severity == Severity.high         # updated


def test_record_confirmed_requires_exactly_one_source(store):
    binder = EvidenceBinder(OpticClient(FakeTransport({})), store)
    with pytest.raises(ValueError):
        binder.record_confirmed(kind="xss", severity="low", entity_type="WebApp",
                                entity_id=1, title="t")  # neither flow nor poc
    with pytest.raises(ValueError):
        binder.record_confirmed(kind="xss", severity="low", entity_type="WebApp",
                                entity_id=1, title="t", flow_id=1, poc_id=2)  # both


# --------------------------------------------------- exploiter integration
class FakeOptic:
    def __init__(self):
        self.requests = {}
        self.next_id = 100
        self.findings = []
        self.poc_status = {}

    def list_flows(self, **kw):
        return "#3 GET 200 https://api.example.com/search"

    def get_flow(self, flow_id, max_body_chars=None):
        return FLOW_PROSE

    def add_poc(self, base_flow_id, title, technique, request, rationale="", what_to_look_for=""):
        pid = self.next_id
        self.next_id += 1
        self.requests[pid] = request
        return {"created_poc": pid, "id": pid}

    def update_poc(self, poc_id, status=None, notes=None):
        self.poc_status[poc_id] = status
        return {}

    def add_finding(self, **kwargs):
        self.findings.append(kwargs)
        return {}


class FakeSender:
    def __init__(self, optic, responder):
        self.optic = optic
        self.responder = responder
        self._results = {}

    def send(self, poc_id):
        raw = self.optic.requests[poc_id]
        self._results[poc_id] = {"result_flow_id": 903, "response": self.responder(raw)}
        return SendResult(poc_id=poc_id, sent=True, host="api.example.com", status_code=200)

    def read_result(self, poc_id):
        return self._results.get(poc_id)


def _reflect_all(raw: str) -> str:
    return f"HTTP/1.1 200 OK\n\n<html>{raw}</html>"


def test_exploiter_autobinds_confirmed_probe(store):
    optic = FakeOptic()
    sender = FakeSender(optic, _reflect_all)
    binder = EvidenceBinder(optic, store)
    ex = ActiveExploiter(client=optic, sender=sender, classes=("xss",),
                         discover=False, binder=binder)
    report = ex.run([{"host": "api.example.com", "path": "/search",
                      "params": ["q"], "webapp_id": 7}])

    confirmed = [o for o in report.outcomes if o.confirmed]
    assert confirmed
    o = confirmed[0]
    assert o.finding_id is not None and o.evidence_id is not None

    # the store now carries the finding with its proving evidence bound
    findings = store.findings()
    assert findings and findings[0].entity_type == "WebApp" and findings[0].entity_id == 7
    ev = store.evidence_for(findings[0])
    assert ev is not None and ev.response and "200 OK" in ev.response


def test_exploiter_without_binder_does_not_write_store(store):
    optic = FakeOptic()
    sender = FakeSender(optic, _reflect_all)
    # No binder passed → backward-compatible: nothing written to the store.
    ex = ActiveExploiter(client=optic, sender=sender, classes=("xss",), discover=False)
    report = ex.run([{"host": "api.example.com", "path": "/search",
                      "params": ["q"], "webapp_id": 7}])
    assert any(o.confirmed for o in report.outcomes)
    assert all(o.finding_id is None for o in report.outcomes)
    assert store.findings() == []


def test_exploiter_binder_but_no_entity_skips_autobind(store):
    optic = FakeOptic()
    sender = FakeSender(optic, _reflect_all)
    binder = EvidenceBinder(optic, store)
    ex = ActiveExploiter(client=optic, sender=sender, classes=("xss",),
                         discover=False, binder=binder)
    # target carries no entity ref → OPTIC finding still filed, store untouched
    report = ex.run([{"host": "api.example.com", "path": "/search", "params": ["q"]}])
    assert any(o.confirmed for o in report.outcomes)
    assert store.findings() == []
    assert optic.findings  # OPTIC-side finding still filed
