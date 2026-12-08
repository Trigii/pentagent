"""Tests for the session-fixation / session-cookie analyzers."""
from __future__ import annotations

from pentagent.auth import session as S


def test_parse_set_cookie_attributes():
    c = S.parse_set_cookie("SESSIONID=abc123; Path=/; HttpOnly; Secure; SameSite=Lax; Domain=ex.com")
    assert c is not None
    assert c.name == "SESSIONID" and c.value == "abc123"
    assert c.http_only and c.secure
    assert c.same_site == "Lax"
    assert c.path == "/" and c.domain == "ex.com"
    assert c.looks_like_session


def test_parse_set_cookie_rejects_malformed():
    assert S.parse_set_cookie("") is None
    assert S.parse_set_cookie("HttpOnly; Secure") is None  # no name=value pair


def test_non_session_cookie_not_flagged():
    issues = S.cookie_security_issues(["theme=dark; Path=/"])
    assert issues == []


def test_cookie_missing_httponly_and_secure():
    issues = S.cookie_security_issues(["sessionid=x; Path=/"], https=True)
    kinds = {i.title for i in issues}
    assert any("HttpOnly" in t for t in kinds)
    assert any("Secure" in t for t in kinds)
    assert any("SameSite" in t for t in kinds)


def test_cookie_samesite_none_without_secure():
    issues = S.cookie_security_issues(["auth=x; HttpOnly; SameSite=None"], https=True)
    assert any("SameSite=None without Secure" in i.title for i in issues)
    # HttpOnly present, so no HttpOnly finding.
    assert not any("HttpOnly" in i.title for i in issues)


def test_secure_not_required_over_http():
    issues = S.cookie_security_issues(["sid=x; HttpOnly; SameSite=Lax"], https=False)
    assert not any("Secure" in i.title for i in issues)


def test_fixation_flagged_when_id_unchanged_after_login():
    issues = S.check_session_fixation(
        pre_auth_headers=["JSESSIONID=SAME; Path=/"],
        post_auth_headers=["JSESSIONID=SAME; Path=/; HttpOnly"],
        authenticated=True,
    )
    assert len(issues) == 1
    assert issues[0].kind == "session-fixation" and issues[0].severity == "high"


def test_no_fixation_when_id_rotates():
    issues = S.check_session_fixation(
        pre_auth_headers=["JSESSIONID=OLD; Path=/"],
        post_auth_headers=["JSESSIONID=NEW; Path=/"],
        authenticated=True,
    )
    assert issues == []


def test_fixation_requires_authenticated_flag():
    issues = S.check_session_fixation(
        pre_auth_headers=["sid=SAME"],
        post_auth_headers=["sid=SAME"],
        authenticated=False,
    )
    assert issues == []


def test_login_sets_no_new_session_cookie():
    issues = S.check_session_fixation(
        pre_auth_headers=["sid=PRESET; Path=/"],
        post_auth_headers=["csrf=rotates; Path=/"],  # no session-like cookie
        authenticated=True,
    )
    assert any(i.kind == "session-fixation" for i in issues)
    assert any("no new session cookie" in i.title.lower() for i in issues)


def test_analyze_session_combines_checks():
    issues = S.analyze_session(
        pre_auth_headers=["sessionid=SAME"],
        post_auth_headers=["sessionid=SAME; Path=/"],  # unchanged + weak attrs
        authenticated=True,
        https=True,
    )
    kinds = {i.kind for i in issues}
    assert "session-fixation" in kinds and "session-cookie" in kinds


def test_session_findings_conversion():
    issues = S.check_session_fixation(
        pre_auth_headers=["sessionid=SAME"],
        post_auth_headers=["sessionid=SAME"],
        authenticated=True,
    )
    findings = S.session_findings(issues, entity_type="WebApp", entity_id=7)
    assert len(findings) == 1
    f = findings[0]
    assert f.kind == "session-fixation"
    assert f.entity_type == "WebApp" and f.entity_id == 7
    assert f.severity.value == "high"
    assert f.source_tool == "session-analyzer"
