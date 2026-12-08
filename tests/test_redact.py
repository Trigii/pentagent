"""Audit secret redaction."""
from __future__ import annotations

import json

from pentagent.auth import AuthProfile
from pentagent.safety import AuditLog, REDACTED, redact_secrets


def test_redacts_authorization_header_flag_but_keeps_scheme():
    argv = ["httpx", "-H", "Authorization: Bearer sk-live-abc123", "-u", "http://x"]
    out = redact_secrets({"argv": argv})["argv"]
    assert out[2] == f"Authorization: Bearer {REDACTED}"
    # structure and non-secret flags preserved
    assert out[0] == "httpx" and out[1] == "-H" and out[3] == "-u"
    assert "sk-live-abc123" not in json.dumps(out)


def test_redacts_cookie_and_api_key_headers():
    argv = ["-H", "Cookie: session=deadbeef; csrf=99", "-H", "X-Api-Key: topsecret"]
    out = redact_secrets({"argv": argv})["argv"]
    assert out[1] == f"Cookie: {REDACTED}"
    assert out[3] == f"X-Api-Key: {REDACTED}"
    assert "deadbeef" not in json.dumps(out)
    assert "topsecret" not in json.dumps(out)


def test_non_sensitive_headers_untouched():
    argv = ["-H", "User-Agent: pentagent", "-H", "Accept: application/json"]
    out = redact_secrets({"argv": argv})["argv"]
    assert out[1] == "User-Agent: pentagent"
    assert out[3] == "Accept: application/json"


def test_bare_cookie_flag_value_redacted():
    argv = ["sqlmap", "--cookie", "session=abc; role=admin"]
    out = redact_secrets({"argv": argv})["argv"]
    assert out[2] == REDACTED
    assert "abc" not in json.dumps(out)


def test_arjun_headers_blob_redacted_per_line():
    blob = "Authorization: Bearer tok123\\nX-A: 1"
    argv = ["arjun", "--headers", blob]
    out = redact_secrets({"argv": argv})["argv"]
    assert "tok123" not in out[2]
    assert "X-A: 1" in out[2]  # non-secret header kept
    assert REDACTED in out[2]


def test_secret_param_keys_masked():
    params = {"url": "http://x", "cookie": "session=abc", "bearer": "tok", "flags": ["-v"]}
    out = redact_secrets(params)
    assert out["cookie"] == REDACTED
    assert out["bearer"] == REDACTED
    assert out["url"] == "http://x"
    assert out["flags"] == ["-v"]


def test_headers_dict_values_masked():
    params = {"headers": {"Authorization": "Bearer x", "Accept": "text/html"}}
    out = redact_secrets(params)
    assert out["headers"]["Authorization"] == REDACTED
    assert out["headers"]["Accept"] == "text/html"


def test_jscrawl_headers_list_of_lines_redacted():
    params = {"headers": ["Authorization: Bearer tok", "X-Trace: on"]}
    out = redact_secrets(params)
    assert out["headers"][0] == f"Authorization: Bearer {REDACTED}"
    assert out["headers"][1] == "X-Trace: on"


def test_real_auth_profile_argv_is_redacted():
    """End-to-end: the shape AuthProfile.apply produces must not leak."""
    p = AuthProfile(bearer="super-secret-token", cookie="session=zzz")
    applied = p.apply("nuclei", {"targets": ["http://x"], "flags": ["-v"]})
    argv = ["nuclei", *[str(f) for f in applied["flags"]]]
    out = redact_secrets({"argv": argv, "params": applied})
    dumped = json.dumps(out)
    assert "super-secret-token" not in dumped
    assert "session=zzz" not in dumped
    assert "nuclei" in dumped  # tool name survives


def test_audit_log_redacts_on_write(tmp_path):
    p = tmp_path / "audit.jsonl"
    log = AuditLog(p)
    log.log("exec_start", {"tool": "httpx", "argv": ["httpx", "-H", "Authorization: Bearer leakme"]})
    text = p.read_text()
    assert "leakme" not in text
    assert REDACTED in text
    # chain still verifies against the stored (redacted) form
    ok, n = AuditLog(p).verify()
    assert ok and n == 1


def test_audit_redactor_can_be_disabled(tmp_path):
    p = tmp_path / "audit.jsonl"
    log = AuditLog(p, redactor=None)
    log.log("exec_start", {"argv": ["-H", "Authorization: Bearer keep"]})
    assert "keep" in p.read_text()
