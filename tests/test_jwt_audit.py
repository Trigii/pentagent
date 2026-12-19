"""Static JWT/auth analysis."""
from __future__ import annotations

import base64
import json
import time

from pentagent.auth import audit_jwt, audit_text, decode_jwt, find_jwts, jwt_findings


def _b64(obj) -> str:
    raw = json.dumps(obj).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _jwt(header: dict, payload: dict, sig: str = "sig") -> str:
    return f"{_b64(header)}.{_b64(payload)}.{sig}"


def _kinds(issues):
    return {i.kind for i in issues}


# --------------------------------------------------------------- decode
def test_decode_roundtrip():
    tok = _jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "1", "exp": 9999999999})
    h, p = decode_jwt(tok)
    assert h["alg"] == "HS256" and p["sub"] == "1"


def test_decode_rejects_non_jwt():
    assert decode_jwt("not.a.jwt") is None
    assert decode_jwt("only-one-part") is None
    assert decode_jwt(12345) is None  # type: ignore[arg-type]


# --------------------------------------------------------------- alg
def test_alg_none_is_critical():
    tok = _jwt({"alg": "none"}, {"sub": "x"}, sig="")
    issues = audit_jwt(tok)
    assert "jwt-alg-none" in _kinds(issues)
    assert any(i.severity == "critical" for i in issues if i.kind == "jwt-alg-none")


def test_hs256_flagged_symmetric():
    tok = _jwt({"alg": "HS256"}, {"sub": "x", "exp": time.time() + 3600})
    assert "jwt-symmetric-hmac" in _kinds(audit_jwt(tok))


def test_rs256_flags_key_confusion_low():
    tok = _jwt({"alg": "RS256"}, {"sub": "x", "exp": time.time() + 3600})
    issues = audit_jwt(tok)
    assert "jwt-key-confusion" in _kinds(issues)


# --------------------------------------------------------------- header fields
def test_jku_is_high():
    tok = _jwt({"alg": "RS256", "jku": "https://evil/keys"}, {"exp": time.time() + 3600})
    issues = audit_jwt(tok)
    assert "jwt-remote-key" in _kinds(issues)
    assert any(i.severity == "high" for i in issues if i.kind == "jwt-remote-key")


def test_kid_flagged():
    tok = _jwt({"alg": "HS256", "kid": "../../key"}, {"exp": time.time() + 3600})
    assert "jwt-kid" in _kinds(audit_jwt(tok))


# --------------------------------------------------------------- expiry
def test_missing_exp_is_medium():
    tok = _jwt({"alg": "HS256"}, {"sub": "x"})
    assert "jwt-no-exp" in _kinds(audit_jwt(tok))


def test_expired_token():
    tok = _jwt({"alg": "HS256"}, {"sub": "x", "exp": 1000})  # 1970-ish
    assert "jwt-expired" in _kinds(audit_jwt(tok))


def test_excessive_lifetime():
    now = time.time()
    tok = _jwt({"alg": "HS256"}, {"iat": now, "exp": now + 400 * 24 * 3600})
    assert "jwt-long-lifetime" in _kinds(audit_jwt(tok, now=now))


# --------------------------------------------------------------- claims
def test_sensitive_and_privileged_claims():
    tok = _jwt({"alg": "RS256"}, {"password": "p", "role": "admin", "exp": time.time() + 3600})
    kinds = _kinds(audit_jwt(tok))
    assert "jwt-sensitive-claim" in kinds
    assert "jwt-privileged" in kinds


# --------------------------------------------------------------- scanning
def test_find_jwts_in_blob():
    tok = _jwt({"alg": "none"}, {"sub": "x"}, sig="")
    blob = f"GET / HTTP/1.1\r\nAuthorization: Bearer {tok}\r\nHost: x\r\n"
    found = find_jwts(blob)
    assert tok in found


def test_audit_text_returns_tokens_with_issues():
    good = _jwt({"alg": "RS256"}, {"exp": time.time() + 3600})  # only low key-confusion
    bad = _jwt({"alg": "none"}, {"sub": "x"}, sig="")
    blob = f"a={good}&b={bad}"
    results = audit_text(blob)
    toks = {t for t, _ in results}
    assert bad in toks


def test_jwt_findings_bind_to_entity():
    tok = _jwt({"alg": "none"}, {"sub": "x"}, sig="")
    findings = jwt_findings(f"Bearer {tok}", entity_type="WebApp", entity_id=3)
    assert findings
    f = findings[0]
    assert f.entity_type == "WebApp" and f.entity_id == 3
    assert f.source_tool == "jwt-audit"
    assert any(x.kind == "jwt-alg-none" and x.severity.value == "critical" for x in findings)
