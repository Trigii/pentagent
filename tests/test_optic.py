"""Tests for the OPTIC integration substrate: raw-HTTP parsing, the typed
MCP client over a fake transport, and the PoC sender's guardrails.

No live OPTIC server or the `mcp` SDK is required — a fake transport and an
injected byte-sender exercise all the safety-critical logic.
"""
from __future__ import annotations

import json

import pytest

from pentagent.config import Settings, OpticConfig
from pentagent.optic import (
    OpticClient,
    OpticError,
    PocSender,
    SenderHalted,
    parse_request,
)
from pentagent.optic.rawhttp import RawHttpError
from pentagent.safety import Scope, ScopeGuard
from pentagent.safety.ratelimit import RateLimiter


# --------------------------------------------------------------------------
# fixtures / helpers
# --------------------------------------------------------------------------
def _scope(**overrides):
    base = dict(
        program_name="test",
        authorized_by="me",
        authorized_on="2026-01-01",
        authorization_source="tests",
        operator="tester@example.com",
        include=["*.example.com", "example.com"],
        exclude=["admin.example.com"],
        aggressive_opt_in=["*.example.com", "example.com"],
    )
    base.update(overrides)
    return Scope(**base)


class FakeTransport:
    """Records calls and returns canned responses keyed by tool name."""

    def __init__(self, responses: dict[str, object] | None = None):
        self.responses = responses or {}
        self.calls: list[tuple[str, dict]] = []

    def call_tool(self, name: str, arguments: dict) -> str:
        self.calls.append((name, arguments))
        val = self.responses.get(name, "")
        return val if isinstance(val, str) else json.dumps(val)


def _marked_request(method="GET", host="api.example.com", path="/items?id=1",
                    poc_id=7, body=""):
    lines = [f"{method} {path} HTTP/1.1", f"Host: {host}", f"X-Optic-PoC: {poc_id}",
             "User-Agent: artex", "Accept: */*"]
    raw = "\r\n".join(lines) + "\r\n\r\n" + body
    return raw


def _poc_response(poc_id=7, **over):
    base = {
        "id": poc_id, "base_flow_id": 3, "status": "proposed", "technique": "idor",
        "title": "t", "target": "GET api.example.com/items?id=1",
        "ready_to_send_request": _marked_request(poc_id=poc_id, **over),
    }
    return base


def _sender(transport, *, auto_send="full", http_send=None, **kw):
    client = OpticClient(transport)
    guard = ScopeGuard(_scope())
    rl = RateLimiter(per_host_rps=1000, global_rps=1000)
    sent_log: list = []

    def _default_send(method, url, headers, body, host):
        sent_log.append({"method": method, "url": url, "headers": headers,
                         "body": body, "host": host})
        return 200, "ok"

    s = PocSender(
        client=client, scope_guard=guard, rate_limiter=rl,
        auto_send=auto_send, http_send=http_send or _default_send, **kw,
    )
    s._sent_log = sent_log  # type: ignore[attr-defined]
    return s


# --------------------------------------------------------------------------
# rawhttp
# --------------------------------------------------------------------------
def test_parse_basic_request():
    req = parse_request(_marked_request(method="POST", path="/login", body="u=a&p=b"))
    assert req.method == "POST"
    assert req.host() == "api.example.com"
    assert req.path() == "/login"
    assert req.header("X-Optic-PoC") == "7"
    assert req.body == "u=a&p=b"
    assert req.url() == "https://api.example.com/login"


def test_parse_handles_lf_only_and_absolute_target():
    raw = "GET http://x.example.com/a?b=1 HTTP/1.1\nHost: x.example.com\nX-Optic-PoC: 1\n\n"
    req = parse_request(raw)
    assert req.host() == "x.example.com"
    assert req.path() == "/a?b=1"
    # absolute-form target wins over default scheme
    assert req.url(default_scheme="https") == "http://x.example.com/a?b=1"


def test_parse_rejects_garbage():
    with pytest.raises(RawHttpError):
        parse_request("")
    with pytest.raises(RawHttpError):
        parse_request("NOTAREQUESTLINE\n\n")


# --------------------------------------------------------------------------
# client
# --------------------------------------------------------------------------
def test_client_parses_json_and_passes_args():
    t = FakeTransport({"get_flow": {"id": 3, "host": "api.example.com"}})
    c = OpticClient(t)
    assert c.get_flow(3) == {"id": 3, "host": "api.example.com"}
    # None args are dropped
    c.list_flows(host="api.example.com")
    name, args = t.calls[-1]
    assert name == "list_flows" and args == {"host": "api.example.com"}


def test_client_prose_result_passthrough():
    t = FakeTransport({"list_pocs": "No PoCs yet."})
    assert OpticClient(t).list_pocs() == "No PoCs yet."


def test_client_add_poc_error_surfaces():
    t = FakeTransport({"add_poc": "Flow #3 is out of scope (evil.com)."})
    with pytest.raises(OpticError):
        OpticClient(t).add_poc(3, "t", "idor", "GET / HTTP/1.1")


def test_client_export_report_renames_format_arg():
    t = FakeTransport({"export_report": "# report"})
    OpticClient(t).export_report("sarif")
    name, args = t.calls[-1]
    assert name == "export_report" and args == {"format": "sarif"}


# --------------------------------------------------------------------------
# sender — happy path
# --------------------------------------------------------------------------
def test_sender_replays_through_proxy_with_marker():
    t = FakeTransport({"get_poc": _poc_response()})
    s = _sender(t)
    res = s.send(7)
    assert res.sent and res.status_code == 200
    assert res.host == "api.example.com"
    sent = s._sent_log[-1]  # type: ignore[attr-defined]
    # marker header is preserved verbatim on the outbound request
    assert ("X-Optic-PoC", "7") in sent["headers"]
    assert s.sent_count == 1


def test_sender_refuses_request_without_marker():
    raw = "GET /x HTTP/1.1\r\nHost: api.example.com\r\n\r\n"  # no marker
    t = FakeTransport({"get_poc": {"id": 7, "ready_to_send_request": raw}})
    s = _sender(t)
    res = s.send(7)
    assert not res.sent and "marker" in (res.skipped_reason or "").lower()
    assert s.sent_count == 0


def test_sender_rechecks_scope_and_refuses_out_of_scope():
    t = FakeTransport({"get_poc": _poc_response(host="evil.com")})
    s = _sender(t)
    res = s.send(7)
    assert not res.sent and "scope" in (res.skipped_reason or "").lower()
    assert s.sent_count == 0


# --------------------------------------------------------------------------
# sender — policy, budget, kill switch
# --------------------------------------------------------------------------
def test_safe_policy_gates_state_changing_methods():
    t = FakeTransport({"get_poc": _poc_response(method="POST", path="/delete")})
    s = _sender(t, auto_send="safe")
    res = s.send(7)
    assert not res.sent and "policy" in (res.skipped_reason or "").lower()


def test_safe_policy_allows_idempotent_methods():
    t = FakeTransport({"get_poc": _poc_response(method="GET")})
    s = _sender(t, auto_send="safe")
    assert s.send(7).sent


def test_full_policy_sends_state_changing_methods():
    t = FakeTransport({"get_poc": _poc_response(method="POST", path="/delete")})
    s = _sender(t, auto_send="full")
    assert s.send(7).sent


def test_budget_halts_run():
    t = FakeTransport({"get_poc": _poc_response()})
    s = _sender(t, max_requests=2)
    assert s.send(7).sent
    assert s.send(7).sent
    with pytest.raises(SenderHalted):
        s.send(7)
    assert s.sent_count == 2


def test_kill_switch_file_halts(tmp_path):
    ks = tmp_path / "STOP"
    t = FakeTransport({"get_poc": _poc_response()})
    s = _sender(t, kill_switch_path=ks)
    assert s.send(7).sent
    ks.write_text("halt")
    with pytest.raises(SenderHalted):
        s.send(7)


def test_in_process_halt():
    t = FakeTransport({"get_poc": _poc_response()})
    s = _sender(t)
    s.halt()
    with pytest.raises(SenderHalted):
        s.send(7)


def test_read_result_returns_correlated_block():
    resp = _poc_response()
    resp["result"] = {"result_flow_id": 9, "status_code": 200, "response": "..."}
    t = FakeTransport({"get_poc": resp})
    s = _sender(t)
    assert s.read_result(7) == {"result_flow_id": 9, "status_code": 200, "response": "..."}


# --------------------------------------------------------------------------
# config
# --------------------------------------------------------------------------
def test_optic_config_defaults_off():
    cfg = OpticConfig()
    assert cfg.enabled is False
    assert cfg.send.auto_send == "safe"
    assert cfg.send.max_requests == 500


def test_settings_accepts_optic_block():
    raw = {
        "llm": {"default": "anthropic",
                "providers": {"anthropic": {"model": "m", "api_key_env": "K"}}},
        "optic": {"enabled": True, "send": {"auto_send": "full", "max_requests": 10}},
    }
    s = Settings.model_validate(raw)
    assert s.optic.enabled is True
    assert s.optic.send.auto_send == "full"
    assert s.optic.send.max_requests == 10
