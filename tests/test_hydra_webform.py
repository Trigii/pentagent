"""hydra web-form mode: structured params → hydra form spec."""
from __future__ import annotations

import pytest

from pentagent.tools import default_registry


def _hydra():
    return default_registry.get("hydra")


def _argv(params):
    return _hydra().build_argv(params)


def test_webform_https_post_builds_service_target_and_spec():
    argv = _argv({
        "url": "https://api.example.com/login",
        "username": "admin",
        "passlist": "/wordlists/rockyou.txt",
        "fail": "Invalid credentials",
    })
    # service + target are the last two positional args before the form spec
    assert "https-post-form" in argv
    assert "api.example.com" in argv
    spec = argv[-1]
    assert spec == "/login:username=^USER^&password=^PASS^:F=Invalid credentials"
    # creds wired through
    assert "-l" in argv and "admin" in argv
    assert "-P" in argv and "/wordlists/rockyou.txt" in argv


def test_webform_custom_field_names_and_extra_fields():
    spec = _argv({
        "url": "http://h/auth",
        "user_field": "email",
        "pass_field": "pass",
        "extra": {"csrf": "TOKEN123", "remember": "1"},
        "fail": "bad",
    })[-1]
    assert spec == "/auth:email=^USER^&pass=^PASS^&csrf=TOKEN123&remember=1:F=bad"


def test_webform_http_scheme_and_get_method():
    argv = _argv({"url": "http://h/login", "method": "GET", "fail": "nope"})
    assert "http-get-form" in argv


def test_webform_success_condition():
    spec = _argv({"url": "http://h/login", "success": "Dashboard"})[-1]
    assert spec.endswith(":S=Dashboard")


def test_webform_raw_condition_overrides():
    spec = _argv({"url": "http://h/login", "fail": "x", "condition": "F=custom"})[-1]
    assert spec.endswith(":F=custom")


def test_webform_requires_a_match_marker():
    with pytest.raises(ValueError):
        _argv({"url": "http://h/login", "username": "a", "password": "b"})


def test_webform_explicit_port_from_url_netloc():
    argv = _argv({"url": "https://h:8443/login", "fail": "x"})
    assert "-s" in argv and "8443" in argv


def test_webform_no_scheme_defaults_http():
    argv = _argv({"url": "h/login", "fail": "x"})
    assert "http-post-form" in argv and "h" in argv


def test_webform_query_string_preserved_in_path():
    spec = _argv({"url": "http://h/login?next=/home", "fail": "x"})[-1]
    assert spec.startswith("/login?next=/home:")


def test_webform_escapes_colon_in_condition():
    spec = _argv({"url": "http://h/login", "fail": "error: nope"})[-1]
    # the literal colon inside the failure text is escaped, segment separators are not
    assert spec == "/login:username=^USER^&password=^PASS^:F=error\\: nope"


def test_webform_targets_returns_host():
    assert _hydra().targets({"url": "https://api.example.com/login"}) == ["api.example.com"]


def test_raw_mode_still_works():
    argv = _argv({"target": "10.0.0.1", "service": "ssh", "username": "root", "password": "toor"})
    assert "ssh" in argv and "10.0.0.1" in argv and "-l" in argv
    assert argv[-1] == "ssh"


def test_raw_mode_missing_service_errors():
    with pytest.raises(ValueError):
        _argv({"target": "h"})
