"""Pure HTTP-misconfiguration analyzers.

Each function takes already-captured response data and returns structured
issues — no I/O, so they're trivially testable and reusable. The orchestrator
(or any caller) fetches the headers and feeds them in.

Covers:
  - missing / weak security response headers
  - permissive CORS (reflected or wildcard with credentials)
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass
class MisconfigIssue:
    kind: str                 # "security-header", "cors"
    severity: str             # info|low|medium|high|critical
    title: str
    detail: str = ""
    confidence: float = 0.6


def _lower_headers(headers: dict[str, str]) -> dict[str, str]:
    return {str(k).lower(): str(v) for k, v in (headers or {}).items()}


# Header → (severity, why it matters). Absence is the finding.
_SECURITY_HEADERS: dict[str, tuple[str, str]] = {
    "strict-transport-security": ("medium", "no HSTS — susceptible to TLS downgrade / SSL-strip"),
    "content-security-policy": ("medium", "no CSP — weaker XSS/data-injection defense"),
    "x-content-type-options": ("low", "no X-Content-Type-Options: nosniff — MIME sniffing"),
    "x-frame-options": ("low", "no X-Frame-Options/CSP frame-ancestors — clickjacking"),
    "referrer-policy": ("info", "no Referrer-Policy — referrer leakage"),
}


def check_security_headers(url: str, status: int, headers: dict[str, str]) -> list[MisconfigIssue]:
    h = _lower_headers(headers)
    issues: list[MisconfigIssue] = []
    # HSTS only meaningful over HTTPS.
    for name, (sev, why) in _SECURITY_HEADERS.items():
        if name == "strict-transport-security" and not url.lower().startswith("https"):
            continue
        # X-Frame-Options can be satisfied by CSP frame-ancestors.
        if name == "x-frame-options" and "frame-ancestors" in h.get("content-security-policy", ""):
            continue
        if name not in h:
            issues.append(MisconfigIssue(
                kind="security-header", severity=sev,
                title=f"Missing security header: {name}",
                detail=why, confidence=0.7,
            ))
    return issues


def check_cors(url: str, request_origin: str, response_headers: dict[str, str]) -> list[MisconfigIssue]:
    """Evaluate a CORS preflight/simple response. `request_origin` is the
    Origin we sent (e.g. an attacker origin); the response is misconfigured if
    it reflects an arbitrary origin or wildcards with credentials."""
    h = _lower_headers(response_headers)
    acao = h.get("access-control-allow-origin")
    acac = h.get("access-control-allow-credentials", "").lower() == "true"
    if not acao:
        return []
    issues: list[MisconfigIssue] = []
    if acao == "*" and acac:
        issues.append(MisconfigIssue(
            kind="cors", severity="high",
            title="CORS: wildcard origin with credentials",
            detail="Access-Control-Allow-Origin: * together with "
                   "Allow-Credentials: true lets any site read authenticated responses.",
            confidence=0.8,
        ))
    elif request_origin and acao == request_origin:
        sev = "high" if acac else "medium"
        issues.append(MisconfigIssue(
            kind="cors", severity=sev,
            title="CORS: reflects arbitrary Origin",
            detail=f"The server echoed our test Origin ({request_origin}) in "
                   f"Access-Control-Allow-Origin"
                   + (" with credentials — any origin can read authenticated responses."
                      if acac else "."),
            confidence=0.8,
        ))
    return issues


def scan_response(url: str, status: int, headers: dict[str, str], *,
                  cors_origin: str = "", cors_headers: dict[str, str] | None = None
                  ) -> list[MisconfigIssue]:
    """Run every header-based check. `cors_headers` are from a preflight sent
    with `cors_origin`; omit to skip the CORS check."""
    issues = check_security_headers(url, status, headers)
    if cors_headers is not None and cors_origin:
        issues.extend(check_cors(url, cors_origin, cors_headers))
    return issues


__all__ = [
    "MisconfigIssue", "check_security_headers", "check_cors", "scan_response",
]
