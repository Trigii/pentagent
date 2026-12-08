"""Authenticated scanning — one credential set, applied everywhere."""
from __future__ import annotations

from .profile import AuthProfile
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
    "SessionCookie",
    "SessionIssue",
    "parse_set_cookie",
    "cookie_security_issues",
    "check_session_fixation",
    "analyze_session",
    "session_findings",
]
