"""CSRF-token-aware form submission."""
from __future__ import annotations

from pentagent.exploit.csrf import (
    build_submission,
    cookie_csrf_token,
    meta_csrf_token,
    parse_forms,
    select_form,
)

LOGIN_FORM = """
<html><body>
<form action="/login" method="POST">
  <input type="hidden" name="csrfmiddlewaretoken" value="TOKEN123">
  <input type="hidden" name="next" value="/dashboard">
  <input type="text" name="username">
  <input type="password" name="password">
  <button type="submit">Go</button>
</form>
</body></html>
"""

META_SPA = """
<head><meta name="csrf-token" content="METATOK"></head>
<body><form action="/api/post" method="POST">
  <input name="_csrf" value="">
  <input name="title">
</form></body>
"""


# --------------------------------------------------------------- parsing
def test_parse_forms_collects_fields():
    forms = parse_forms(LOGIN_FORM)
    assert len(forms) == 1
    f = forms[0]
    assert f.action == "/login" and f.method == "POST"
    assert f.fields["csrfmiddlewaretoken"] == "TOKEN123"
    assert "username" in f.fields and "password" in f.fields


def test_csrf_field_detection():
    f = parse_forms(LOGIN_FORM)[0]
    assert f.csrf_field() == ("csrfmiddlewaretoken", "TOKEN123")


def test_meta_csrf_token():
    assert meta_csrf_token(META_SPA) == "METATOK"
    assert meta_csrf_token("<html>no meta</html>") is None


# --------------------------------------------------------------- cookie token
def test_cookie_csrf_token():
    sc = "XSRF-TOKEN=abc123; Path=/; Secure, session=zzz; HttpOnly"
    assert cookie_csrf_token(sc) == ("XSRF-TOKEN", "abc123")


def test_cookie_csrf_token_absent():
    assert cookie_csrf_token("session=zzz; HttpOnly") is None
    assert cookie_csrf_token(None) is None


# --------------------------------------------------------------- submission
def test_build_submission_preserves_token_and_applies_overrides():
    sub = build_submission(LOGIN_FORM, {"username": "admin", "password": "x"})
    assert sub.action == "/login" and sub.method == "POST"
    assert sub.csrf_field == "csrfmiddlewaretoken"
    assert sub.fields["csrfmiddlewaretoken"] == "TOKEN123"   # carried through
    assert sub.fields["next"] == "/dashboard"                # hidden preserved
    assert sub.fields["username"] == "admin"                 # override applied
    assert sub.csrf_header is None


def test_build_submission_backfills_token_from_meta():
    sub = build_submission(META_SPA, {"title": "hi"})
    # form's _csrf was empty → filled from the <meta> tag
    assert sub.csrf_field == "_csrf"
    assert sub.fields["_csrf"] == "METATOK"


def test_build_submission_double_submit_header_when_no_field():
    html = '<form action="/api" method="POST"><input name="data"></form>'
    sub = build_submission(html, {"data": "x"},
                           set_cookie="XSRF-TOKEN=cookieval; Path=/")
    # no csrf field in the form → token offered as a header for the caller
    assert sub.csrf_field is None
    assert sub.csrf_header == ("X-CSRF-Token", "cookieval")


def test_select_form_prefers_one_with_csrf():
    html = (
        '<form action="/search" method="GET"><input name="q"></form>'
        '<form action="/login" method="POST"><input name="_token" value="T"><input name="u"></form>'
    )
    f = select_form(html)
    assert f.action == "/login"


def test_build_submission_none_when_no_form():
    assert build_submission("<html>nothing</html>", {}) is None
