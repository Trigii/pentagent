"""Tests for authenticated scanning: AuthProfile and its tool/probe application."""
from __future__ import annotations

from pentagent.auth import AuthProfile
from pentagent.config import AuthConfig
from pentagent.exploit.probe import build_probe_request


def test_profile_header_pairs_from_bearer_and_cookie():
    p = AuthProfile(headers={"X-Api-Key": "k"}, cookie="session=abc", bearer="tok")
    pairs = dict(p.header_pairs())
    assert pairs["X-Api-Key"] == "k"
    assert pairs["Authorization"] == "Bearer tok"
    assert pairs["Cookie"] == "session=abc"
    assert p.active


def test_explicit_authorization_header_not_overridden_by_bearer():
    p = AuthProfile(headers={"Authorization": "Basic xyz"}, bearer="tok")
    assert dict(p.header_pairs())["Authorization"] == "Basic xyz"


def test_from_config_resolves_env(monkeypatch):
    monkeypatch.setenv("TOK_ENV", "secret-token")
    cfg = AuthConfig(bearer_env="TOK_ENV")
    p = AuthProfile.from_config(cfg)
    assert p.bearer == "secret-token"
    assert ("Authorization", "Bearer secret-token") in p.header_pairs()


def test_inactive_profile_is_noop():
    p = AuthProfile()
    assert not p.active
    assert p.apply("httpx", {"targets": ["x"]}) == {"targets": ["x"]}


def test_apply_dash_h_tools_append_header_flags():
    p = AuthProfile(bearer="tok")
    out = p.apply("nuclei", {"targets": ["x"], "flags": ["-v"]})
    assert "-H" in out["flags"]
    assert "Authorization: Bearer tok" in out["flags"]
    assert "-v" in out["flags"]            # existing flags preserved


def test_apply_sqlmap_uses_cookie_param_not_header():
    p = AuthProfile(cookie="session=abc", bearer="tok")
    out = p.apply("sqlmap", {"url": "u"})
    assert out["cookie"] == "session=abc"
    # bearer still added as -H, but Cookie is NOT duplicated as -H
    assert "Authorization: Bearer tok" in out["flags"]
    assert not any("Cookie:" in f for f in out["flags"])


def test_apply_arjun_uses_headers_blob():
    p = AuthProfile(bearer="tok", headers={"X-A": "1"})
    out = p.apply("arjun", {"url": "u"})
    assert "--headers" in out["flags"]
    blob = out["flags"][out["flags"].index("--headers") + 1]
    assert "Authorization: Bearer tok" in blob and "X-A: 1" in blob


def test_apply_leaves_non_http_tools_untouched():
    p = AuthProfile(bearer="tok")
    assert p.apply("nmap", {"target": "h"}) == {"target": "h"}


def test_probe_request_merges_auth_headers_with_defaults():
    raw = build_probe_request(host="h", path="/x", param="q", payload="1",
                              extra_headers=[("Authorization", "Bearer tok")])
    assert "Authorization: Bearer tok" in raw
    assert "User-Agent:" in raw           # defaults preserved
    assert "Host: h" in raw
