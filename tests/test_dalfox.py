"""dalfox XSS tool: argv builder, auth injection, JSONL parser."""
from __future__ import annotations

import json

import pytest

from pentagent.auth import AuthProfile
from pentagent.parsers import parse_for
from pentagent.tools import default_registry
from pentagent.tools.base import ToolResult


def _tool(name):
    return default_registry.get(name)


def _result(stdout):
    return ToolResult(tool="dalfox", argv=[], stdout=stdout, stderr="", exit_code=0, duration_s=0.1)


def test_dalfox_registered_and_aggressive():
    assert "dalfox" in default_registry.names()
    t = _tool("dalfox")
    assert t.mode_required({}) == "aggressive"
    assert t.spec.supports_modes == ("aggressive",)


def test_dalfox_builds_url_mode_argv():
    argv = _tool("dalfox").build_argv({"url": "https://x/search?q=1"})
    assert argv[0] == "url" and argv[1] == "https://x/search?q=1"
    assert "--format" in argv and "jsonl" in argv
    assert "--silence" in argv


def test_dalfox_optional_flags():
    argv = _tool("dalfox").build_argv({
        "url": "https://x", "method": "POST", "data": "q=1",
        "cookie": "s=abc", "param": "q", "blind": "https://cb", "worker": 20,
    })
    assert "-X" in argv and "POST" in argv
    assert "-d" in argv and "q=1" in argv
    assert "-C" in argv and "s=abc" in argv
    assert "-p" in argv and "q" in argv
    assert "-b" in argv and "https://cb" in argv
    assert "-w" in argv and "20" in argv


def test_dalfox_requires_url():
    with pytest.raises(ValueError):
        _tool("dalfox").build_argv({})


def test_dalfox_targets():
    assert _tool("dalfox").targets({"url": "https://x"}) == ["https://x"]


def test_auth_profile_injects_headers_into_dalfox():
    p = AuthProfile(bearer="tok", cookie="sess=1")
    out = p.apply("dalfox", {"url": "https://x"})
    assert "-H" in out["flags"]
    assert any("Authorization: Bearer tok" in f for f in out["flags"])


def test_parse_dalfox_verified_vuln():
    out = "\n".join([
        json.dumps({"type": "I", "message": "scanning"}),
        json.dumps({"type": "V", "param": "q", "severity": "High",
                    "payload": "<script>alert(1)</script>", "inject_type": "inHTML"}),
        json.dumps({"type": "V", "param": "name", "severity": "High", "payload": "\"><svg onload=1>"}),
    ])
    obs = parse_for("dalfox", _result(out), {"webapp_id": 5})
    assert obs.findings and obs.findings[0].kind == "xss"
    assert obs.findings[0].entity_type == "WebApp"
    assert "q" in obs.findings[0].description and "name" in obs.findings[0].description
    assert obs.findings[0].severity.value == "high"


def test_parse_dalfox_no_verified_no_finding():
    out = json.dumps({"type": "G", "param": "q", "message": "reflected but not triggered"})
    obs = parse_for("dalfox", _result(out), {"webapp_id": 5})
    assert obs.findings == []


def test_parse_dalfox_needs_entity():
    out = json.dumps({"type": "V", "param": "q", "payload": "x"})
    assert parse_for("dalfox", _result(out), {}).findings == []


def test_parse_dalfox_tolerates_noise():
    out = "not json\n" + json.dumps({"type": "V", "param": "q", "payload": "x"}) + "\ngarbage"
    obs = parse_for("dalfox", _result(out), {"webapp_id": 1})
    assert len(obs.findings) == 1
