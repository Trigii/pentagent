"""Binding OPTIC's captured HTTP evidence onto pentagent findings.

Exercises the flow-prose splitter and the EvidenceBinder end to end against
a fake OPTIC transport and a real (temp) KnowledgeStore — no live server.
"""
from __future__ import annotations

import json

import pytest

from pentagent.memory.models import (
    Finding,
    Host,
    Observation,
    Severity,
    WebApp,
)
from pentagent.memory.store import KnowledgeStore
from pentagent.optic import EvidenceBinder, OpticClient, OpticError, split_flow_sections


class FakeTransport:
    def __init__(self, responses: dict[str, object] | None = None):
        self.responses = responses or {}
        self.calls: list[tuple[str, dict]] = []

    def call_tool(self, name: str, arguments: dict) -> str:
        self.calls.append((name, arguments))
        val = self.responses.get(name, "")
        return val if isinstance(val, str) else json.dumps(val)


FLOW_PROSE = """Flow #42  GET https://api.example.com/items?id=1  -> 200

=== REQUEST ===
GET /items?id=1 HTTP/1.1
Host: api.example.com
Accept: */*

=== RESPONSE ===
HTTP/1.1 200 OK
Content-Type: application/json

{"id": 1, "owner": "someone-else"}
"""


# --------------------------------------------------------------------------
# splitter
# --------------------------------------------------------------------------
def test_split_flow_sections_basic():
    req, resp = split_flow_sections(FLOW_PROSE)
    assert req is not None and resp is not None
    assert req.startswith("GET /items?id=1 HTTP/1.1")
    assert "Host: api.example.com" in req
    assert "RESPONSE" not in req  # header line consumed, not leaked into request
    assert resp.startswith("HTTP/1.1 200 OK")
    assert '"owner": "someone-else"' in resp


def test_split_flow_sections_plain_decorations():
    prose = "REQUEST:\nGET / HTTP/1.1\nHost: x\n\nRESPONSE:\nHTTP/1.1 204 No Content\n"
    req, resp = split_flow_sections(prose)
    assert req == "GET / HTTP/1.1\nHost: x"
    assert resp == "HTTP/1.1 204 No Content"


def test_split_flow_sections_no_headers_keeps_everything_as_request():
    prose = "just some blob with no sections"
    req, resp = split_flow_sections(prose)
    assert req == "just some blob with no sections"
    assert resp is None


def test_split_flow_sections_response_only():
    prose = "GET / HTTP/1.1\nHost: x\n--- RESPONSE ---\nHTTP/1.1 200 OK\n"
    req, resp = split_flow_sections(prose)
    assert req == "GET / HTTP/1.1\nHost: x"
    assert resp == "HTTP/1.1 200 OK"


def test_split_flow_sections_empty():
    assert split_flow_sections("") == (None, None)


# --------------------------------------------------------------------------
# fixtures for binding
# --------------------------------------------------------------------------
@pytest.fixture
def store(tmp_path):
    s = KnowledgeStore(tmp_path / "kb.db")
    yield s
    s.close()


def _seed_finding(store: KnowledgeStore) -> int:
    obs = Observation(
        hosts=[Host(hostname="api.example.com")],
        webapps=[WebApp(host_id=-1, scheme="https", base_url="https://api.example.com")],
        findings=[
            Finding(
                kind="idor",
                severity=Severity.high,
                entity_type="WebApp",
                entity_id=1,
                title="IDOR on /items",
            )
        ],
        source_tool="seed",
    )
    store.commit(obs)
    return store.findings()[0].id


# --------------------------------------------------------------------------
# bind_flow
# --------------------------------------------------------------------------
def test_bind_flow_persists_and_attaches(store):
    fid = _seed_finding(store)
    client = OpticClient(FakeTransport({"get_flow": FLOW_PROSE}))
    binder = EvidenceBinder(client, store)

    bound = binder.bind_flow(fid, 42, payload="idor: /items?id=1")
    assert bound.attached is True
    assert bound.flow_id == 42
    assert bound.finding_id == fid

    ev = store.evidence_for(fid)
    assert ev is not None and ev.id == bound.evidence_id
    assert ev.request.startswith("GET /items?id=1")
    assert ev.response.startswith("HTTP/1.1 200 OK")
    assert ev.payload == "idor: /items?id=1"
    assert ev.raw_excerpt and "Flow #42" in ev.raw_excerpt

    # finding now points at the evidence
    assert store.get_finding(fid).evidence_id == bound.evidence_id


def test_bind_flow_unknown_finding_still_stores_but_not_attached(store):
    client = OpticClient(FakeTransport({"get_flow": FLOW_PROSE}))
    binder = EvidenceBinder(client, store)
    bound = binder.bind_flow(999, 42)
    assert bound.attached is False
    # evidence is still persisted so nothing is lost
    assert store.get_evidence(bound.evidence_id) is not None


def test_evidence_from_flow_raises_on_empty(store):
    client = OpticClient(FakeTransport({"get_flow": ""}))
    binder = EvidenceBinder(client, store)
    with pytest.raises(OpticError):
        binder.evidence_from_flow(7)


def test_bind_flow_passes_max_body_chars(store):
    fid = _seed_finding(store)
    ft = FakeTransport({"get_flow": FLOW_PROSE})
    binder = EvidenceBinder(OpticClient(ft), store)
    binder.bind_flow(fid, 42, max_body_chars=256)
    name, args = ft.calls[-1]
    assert name == "get_flow"
    assert args["flow_id"] == 42 and args["max_body_chars"] == 256


# --------------------------------------------------------------------------
# bind_poc
# --------------------------------------------------------------------------
def test_bind_poc_prefers_correlated_flow(store):
    fid = _seed_finding(store)
    poc = {
        "id": 5,
        "technique": "idor",
        "title": "IDOR on /items",
        "rationale": "object id is user-controlled",
        "ready_to_send_request": "GET /items?id=2 HTTP/1.1\nHost: api.example.com\n",
        "result": {"result_flow_id": 42},
    }
    ft = FakeTransport({"get_poc": poc, "get_flow": FLOW_PROSE})
    binder = EvidenceBinder(OpticClient(ft), store)

    bound = binder.bind_poc(fid, 5)
    assert bound.flow_id == 42 and bound.attached
    ev = store.evidence_for(fid)
    # request/response came from the captured flow, not the crafted request
    assert ev.request.startswith("GET /items?id=1")
    assert ev.response.startswith("HTTP/1.1 200 OK")
    assert ev.payload == "idor: IDOR on /items — object id is user-controlled"
    # it fetched the correlated flow
    assert any(c[0] == "get_flow" and c[1]["flow_id"] == 42 for c in ft.calls)


def test_bind_poc_without_result_uses_crafted_request(store):
    fid = _seed_finding(store)
    poc = {
        "id": 6,
        "technique": "xss",
        "title": "reflected",
        "ready_to_send_request": "GET /q?s=<script> HTTP/1.1\nHost: api.example.com\n",
        "result": {"response_preview": "HTTP/1.1 200 OK\n...<script>..."},
    }
    ft = FakeTransport({"get_poc": poc})
    binder = EvidenceBinder(OpticClient(ft), store)

    bound = binder.bind_poc(fid, 6)
    assert bound.flow_id is None and bound.attached
    ev = store.evidence_for(fid)
    assert ev.request.startswith("GET /q?s=<script>")
    assert ev.response.startswith("HTTP/1.1 200 OK")
    assert ev.payload == "xss: reflected"
    # no flow fetch happened
    assert all(c[0] != "get_flow" for c in ft.calls)


def test_bind_poc_no_response_block(store):
    fid = _seed_finding(store)
    poc = {
        "id": 8,
        "technique": "idor",
        "ready_to_send_request": "GET /x HTTP/1.1\nHost: api.example.com\n",
    }
    ft = FakeTransport({"get_poc": poc})
    binder = EvidenceBinder(OpticClient(ft), store)
    bound = binder.bind_poc(fid, 8)
    ev = store.evidence_for(fid)
    assert ev.request.startswith("GET /x")
    assert ev.response is None
    assert ev.payload == "idor"
