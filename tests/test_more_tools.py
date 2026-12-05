"""Tests for the broadened tool set: argv builders + their parsers."""
from __future__ import annotations

import json

import pytest

from pentagent.parsers import parse_for
from pentagent.tools import default_registry
from pentagent.tools.base import ToolResult


def _tool(name):
    return default_registry.get(name)


def _result(name, stdout):
    return ToolResult(tool=name, argv=[], stdout=stdout, stderr="", exit_code=0, duration_s=0.1)


# --------------------------------------------------------------------------
# registration
# --------------------------------------------------------------------------
def test_all_new_tools_registered():
    names = set(default_registry.names())
    assert {"dnsx", "waybackurls", "gau", "naabu", "whatweb", "wafw00f",
            "testssl", "arjun", "hydra"} <= names


# --------------------------------------------------------------------------
# argv builders
# --------------------------------------------------------------------------
def test_waybackurls_argv_and_target():
    t = _tool("waybackurls")
    assert t.build_argv({"domain": "example.com"})[-1] == "example.com"
    assert t.targets({"domain": "example.com"}) == ["example.com"]


def test_naabu_top_ports_default_and_explicit():
    t = _tool("naabu")
    assert "-top-ports" in t.build_argv({"host": "h"})
    argv = t.build_argv({"host": "h", "ports": "80,443"})
    assert "-p" in argv and "80,443" in argv


def test_whatweb_argv_json_stdout():
    argv = _tool("whatweb").build_argv({"url": "https://x"})
    assert "--log-json=-" in argv and argv[-1] == "https://x"


def test_hydra_requires_target_and_service_and_is_aggressive():
    t = _tool("hydra")
    with pytest.raises(ValueError):
        t.build_argv({"target": "h"})
    argv = t.build_argv({"target": "10.0.0.1", "service": "ssh",
                         "username": "root", "passlist": "/wl"})
    assert "ssh" in argv and "10.0.0.1" in argv and "-L" not in argv and "-l" in argv
    assert t.mode_required({}) == "aggressive"


def test_arjun_builds_method_flag():
    argv = _tool("arjun").build_argv({"url": "https://x/api", "method": "POST"})
    assert "-m" in argv and "POST" in argv


# --------------------------------------------------------------------------
# parsers
# --------------------------------------------------------------------------
def test_parse_dnsx_resolves_hosts():
    stdout = json.dumps({"host": "api.example.com", "a": ["1.2.3.4"]})
    obs = parse_for("dnsx", _result("dnsx", stdout))
    assert obs.hosts and obs.hosts[0].hostname == "api.example.com"
    assert obs.hosts[0].ip == "1.2.3.4"


def test_parse_url_list_makes_endpoints_with_params():
    stdout = "https://api.example.com/search?q=1&p=2\nhttps://api.example.com/search?q=9\n"
    obs = parse_for("waybackurls", _result("waybackurls", stdout), {"webapp_id": 5})
    paths = {e.path for e in obs.endpoints}
    assert paths == {"/search"}                       # deduped
    assert set(obs.endpoints[0].params) == {"q", "p"}
    assert any(h.hostname == "api.example.com" for h in obs.hosts)


def test_parse_naabu_services_need_host_id():
    stdout = json.dumps({"ip": "1.2.3.4", "port": 22}) + "\n" + json.dumps({"port": 80})
    assert parse_for("naabu", _result("naabu", stdout)).services == []
    obs = parse_for("naabu", _result("naabu", stdout), {"host_id": 3})
    assert {s.port for s in obs.services} == {22, 80}


def test_parse_whatweb_emits_tech_finding():
    stdout = json.dumps([{"plugins": {"WordPress": {}, "PHP": {}, "HTTPServer": {}}}])
    obs = parse_for("whatweb", _result("whatweb", stdout), {"webapp_id": 7})
    assert obs.findings and obs.findings[0].kind == "tech-fingerprint"
    assert "WordPress" in obs.findings[0].description
    assert "HTTPServer" not in obs.findings[0].description


def test_parse_wafw00f_detects():
    stdout = json.dumps([{"detected": True, "firewall": "Cloudflare"}])
    obs = parse_for("wafw00f", _result("wafw00f", stdout), {"webapp_id": 7})
    assert obs.findings and "Cloudflare" in obs.findings[0].title


def test_parse_testssl_maps_severity_and_skips_ok():
    stdout = json.dumps([
        {"id": "BREACH", "severity": "HIGH", "finding": "vulnerable"},
        {"id": "cipher", "severity": "OK", "finding": "fine"},
    ])
    obs = parse_for("testssl", _result("testssl", stdout), {"webapp_id": 7})
    kinds = {f.kind for f in obs.findings}
    assert "tls:BREACH" in kinds and "tls:cipher" not in kinds
    assert obs.findings[0].severity.value == "high"


def test_parse_arjun_discovers_params():
    stdout = json.dumps({"https://x/api": ["id", "token"]})
    obs = parse_for("arjun", _result("arjun", stdout), {"webapp_id": 2, "path": "/api"})
    assert obs.endpoints and set(obs.endpoints[0].params) == {"id", "token"}


def test_parse_hydra_recovers_credentials():
    stdout = "[22][ssh] host: 10.0.0.1   login: root   password: toor\n"
    assert parse_for("hydra", _result("hydra", stdout)).findings == []  # needs entity
    obs = parse_for("hydra", _result("hydra", stdout), {"host_id": 1})
    assert obs.findings and obs.findings[0].kind == "weak-credentials"
    assert "root:toor" in obs.findings[0].description
