"""Authenticated scanning — one credential set, applied everywhere."""
from __future__ import annotations

from .profile import AuthProfile
from .jwt_audit import JwtIssue, audit_jwt, audit_text, decode_jwt, find_jwts, jwt_findings
from .jwt_forge import (
    forge_alg_none,
    forge_hs_secret,
    forge_key_confusion,
    forge_variants,
    looks_authorized,
    sign_hs,
    swap_bearer,
)
from .session import (
    SessionCookie,
    SessionIssue,
    analyze_session,
    check_session_fixation,
    cookie_security_issues,
    parse_set_cookie,
    session_findings,
)

__all__ = [
    "AuthProfile",
    "JwtIssue",
    "audit_jwt",
    "audit_text",
    "decode_jwt",
    "find_jwts",
    "jwt_findings",
    "forge_alg_none",
    "forge_hs_secret",
    "forge_key_confusion",
    "forge_variants",
    "looks_authorized",
    "sign_hs",
    "swap_bearer",
    "SessionCookie",
    "SessionIssue",
    "parse_set_cookie",
    "cookie_security_issues",
    "check_session_fixation",
    "analyze_session",
    "session_findings",
]
