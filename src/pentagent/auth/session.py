"""Session-handling analyzers — fixation and weak session-cookie attributes.

Two pure checks on captured ``Set-Cookie`` headers, no network:

- **Session fixation** — a server that keeps the *same* session identifier
  across the authentication boundary lets an attacker who plants a known id in
  a victim's browser ride the victim's authenticated session. The fix is to
  rotate the session id on every privilege change (login, step-up). We compare
  the session cookie the server issued *before* authenticating against the one
  it issued *after*: no rotation on a real login is the finding.
- **Cookie attributes** — a session cookie missing ``HttpOnly`` (readable by
  XSS), ``Secure`` (sent in clear), or a ``SameSite`` policy (ridable
  cross-site), or set ``SameSite=None`` without ``Secure`` (rejected / unsafe).

The caller captures the headers — an unauthenticated request, then a login —
and feeds them in. :func:`session_findings` lifts the issues into graph
:class:`~pentagent.memory.Finding` objects (lazy import to keep this leaf pure).
"""
from __future__ import annotations

from dataclasses import dataclass, field

# Cookie names that look like a session/auth token (case-insensitive substring).
_SESSION_NAME_HINTS = (
    "session", "sess", "sid", "auth", "token", "jwt", "csrftoken",
    "phpsessid", "jsessionid", "asp.net_sessionid", "connect.sid", "_session",
)


@dataclass
class SessionCookie:
    """A parsed ``Set-Cookie`` header."""

    name: str
    value: str
    secure: bool = False
    http_only: bool = False
    same_site: str = ""                 # "", "Strict", "Lax", "None"
    path: str = ""
    domain: str = ""
    attributes: dict[str, str] = field(default_factory=dict)

    @property
    def looks_like_session(self) -> bool:
        low = self.name.lower()
        return any(h in low for h in _SESSION_NAME_HINTS)


@dataclass
class SessionIssue:
    kind: str                           # "session-fixation" | "session-cookie"
    severity: str                       # info|low|medium|high|critical
    title: str
    detail: str = ""
    confidence: float = 0.6


def parse_set_cookie(header: str) -> SessionCookie | None:
    """Parse one ``Set-Cookie`` header value into a :class:`SessionCookie`.

    Returns ``None`` for an empty/malformed header (no ``name=value`` pair).
    """
    if not header or "=" not in header.split(";", 1)[0]:
        return None
    parts = [p.strip() for p in header.split(";")]
    name, _, value = parts[0].partition("=")
    name = name.strip()
    if not name:
        return None
    cookie = SessionCookie(name=name, value=value.strip())
    for attr in parts[1:]:
        if not attr:
            continue
        key, _, val = attr.partition("=")
        key_l = key.strip().lower()
        val = val.strip()
        cookie.attributes[key_l] = val
        if key_l == "secure":
            cookie.secure = True
        elif key_l == "httponly":
            cookie.http_only = True
        elif key_l == "samesite":
            cookie.same_site = val or ""
        elif key_l == "path":
            cookie.path = val
        elif key_l == "domain":
            cookie.domain = val
    return cookie


def _session_cookies(set_cookie_headers: list[str]) -> list[SessionCookie]:
    out: list[SessionCookie] = []
    for h in set_cookie_headers or []:
        c = parse_set_cookie(h)
        if c is not None:
            out.append(c)
    return out


def cookie_security_issues(set_cookie_headers: list[str], *, https: bool = True) -> list[SessionIssue]:
    """Flag weak attributes on *session-like* cookies in the given headers."""
    issues: list[SessionIssue] = []
    for c in _session_cookies(set_cookie_headers):
        if not c.looks_like_session:
            continue
        if not c.http_only:
            issues.append(SessionIssue(
                "session-cookie", "medium",
                f"Session cookie '{c.name}' missing HttpOnly",
                "readable by client-side script — an XSS can steal the session",
                0.7,
            ))
        if https and not c.secure:
            issues.append(SessionIssue(
                "session-cookie", "medium",
                f"Session cookie '{c.name}' missing Secure",
                "sent over plaintext HTTP — interceptable in transit",
                0.7,
            ))
        if not c.same_site:
            issues.append(SessionIssue(
                "session-cookie", "low",
                f"Session cookie '{c.name}' has no SameSite policy",
                "defaults vary by browser — may be sent cross-site (CSRF surface)",
                0.6,
            ))
        elif c.same_site.lower() == "none" and not c.secure:
            issues.append(SessionIssue(
                "session-cookie", "medium",
                f"Session cookie '{c.name}' is SameSite=None without Secure",
                "invalid per spec — browsers reject it or send it unsafely",
                0.7,
            ))
    return issues


def check_session_fixation(
    *,
    pre_auth_headers: list[str],
    post_auth_headers: list[str],
    authenticated: bool = True,
) -> list[SessionIssue]:
    """Compare the session cookie issued before vs after authentication.

    ``authenticated`` asserts the post-auth capture followed a *successful*
    login (otherwise an unchanged id proves nothing). Fixation is flagged when a
    session cookie keeps the same value across the boundary, or when login
    issues no new session cookie at all while reusing a pre-existing one.
    """
    if not authenticated:
        return []
    pre = {c.name: c for c in _session_cookies(pre_auth_headers) if c.looks_like_session}
    post = {c.name: c for c in _session_cookies(post_auth_headers) if c.looks_like_session}
    issues: list[SessionIssue] = []
    for name, pre_cookie in pre.items():
        if not pre_cookie.value:
            continue
        post_cookie = post.get(name)
        if post_cookie is not None and post_cookie.value == pre_cookie.value:
            issues.append(SessionIssue(
                "session-fixation", "high",
                f"Session id '{name}' not rotated on login",
                "the pre-authentication session identifier survives a successful "
                "login — an attacker who fixes a victim's session id rides their "
                "authenticated session",
                0.85,
            ))
    # Login that set no fresh session cookie at all, yet a pre-auth one existed:
    # the server is relying on the fixed id.
    if pre and not post:
        names = ", ".join(sorted(pre))
        issues.append(SessionIssue(
            "session-fixation", "medium",
            "Login issued no new session cookie",
            f"a pre-auth session cookie ({names}) existed and login set none — "
            "the session identifier is almost certainly reused across the "
            "authentication boundary",
            0.6,
        ))
    return issues


def analyze_session(
    *,
    pre_auth_headers: list[str],
    post_auth_headers: list[str],
    authenticated: bool = True,
    https: bool = True,
) -> list[SessionIssue]:
    """Run both checks: fixation across the boundary + weak attributes on the
    post-auth session cookies."""
    issues = check_session_fixation(
        pre_auth_headers=pre_auth_headers,
        post_auth_headers=post_auth_headers,
        authenticated=authenticated,
    )
    issues.extend(cookie_security_issues(post_auth_headers, https=https))
    return issues


def session_findings(issues: list[SessionIssue], *, entity_type: str, entity_id: int):
    """Convert :class:`SessionIssue` objects into graph ``Finding`` objects."""
    from ..memory import Finding, Severity

    def _sev(word: str) -> "Severity":
        try:
            return Severity(word)
        except ValueError:
            return Severity.info

    findings = []
    for i in issues:
        findings.append(Finding(
            kind=i.kind,
            severity=_sev(i.severity),
            entity_type=entity_type,
            entity_id=entity_id,
            confidence=i.confidence,
            title=i.title,
            description=i.detail,
            recommendation=(
                "Rotate the session identifier on every privilege change and set "
                "HttpOnly, Secure and an explicit SameSite policy on session cookies."
            ),
            source_tool="session-analyzer",
        ))
    return findings


__all__ = [
    "SessionCookie",
    "SessionIssue",
    "parse_set_cookie",
    "cookie_security_issues",
    "check_session_fixation",
    "analyze_session",
    "session_findings",
]
