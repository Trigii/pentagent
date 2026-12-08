"""Audit redaction of secrets in URL query strings."""
from __future__ import annotations

import json

from pentagent.safety import REDACTED, redact_secrets


def test_redacts_token_query_param_keeps_path_and_other_params():
    url = "https://api.example.com/v1/users?access_token=sk-live-abc&page=2"
    out = redact_secrets(url)
    assert "sk-live-abc" not in out
    assert REDACTED in out
    assert "/v1/users" in out
    assert "page=2" in out


def test_redacts_multiple_sensitive_params():
    url = "http://x/cb?code=xyz&api_key=K123&foo=bar"
    out = redact_secrets(url)
    assert "xyz" not in out and "K123" not in out
    assert "foo=bar" in out


def test_non_sensitive_url_untouched():
    url = "https://x/search?q=hello&page=1"
    assert redact_secrets(url) == url


def test_url_without_query_untouched():
    url = "https://x/path/only"
    assert redact_secrets(url) == url


def test_redacts_url_inside_argv_list():
    argv = ["httpx", "-u", "https://x/?session=deadbeef", "-silent"]
    out = redact_secrets({"argv": argv})["argv"]
    assert "deadbeef" not in json.dumps(out)
    assert out[0] == "httpx" and out[3] == "-silent"


def test_redacts_token_in_non_sensitive_header_value():
    # a Referer header is not itself sensitive, but the URL it carries has a token
    line = "Referer: https://x/callback?token=leakme"
    out = redact_secrets(line)
    assert "leakme" not in out
    assert out.startswith("Referer: https://x/callback?token=")


def test_sensitive_header_still_fully_redacted():
    out = redact_secrets("Authorization: Bearer abc.def")
    assert out == f"Authorization: Bearer {REDACTED}"


def test_plain_string_untouched():
    assert redact_secrets("just some text, not a url") == "just some text, not a url"
