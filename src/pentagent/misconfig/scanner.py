"""Misconfiguration scanner — fetches headers and produces graph findings.

Runs the pure analyzers against live responses. Network I/O is isolated behind
an injectable `fetch` callable so the orchestrator step is unit-testable with a
fake. Default fetch uses the `httpx` library (already a dependency).

This complements OPTIC rather than duplicating it: it works in standalone mode
(no proxy), giving the ARTEX graph its own header/CORS findings. When OPTIC is
the traffic source, OPTIC's passive checks cover the same ground, so this step
can be disabled.
"""
from __future__ import annotations

from typing import Callable

from urllib.parse import urlparse

from ..logging_setup import get_logger
from ..memory import Finding, Severity
from .checks import scan_response
from .takeover import check_takeover

logger = get_logger(__name__)

# fetch(method, url, headers) -> (status_code, response_headers, body)
FetchFn = Callable[[str, str, dict], "tuple[int, dict, str]"]

_TEST_ORIGIN = "https://evil.example.com"


def _httpx_fetch(method: str, url: str, headers: dict) -> tuple[int, dict, str]:
    import httpx
    with httpx.Client(follow_redirects=True, timeout=10.0, verify=False) as c:
        r = c.request(method, url, headers=headers or {})
        body = "" if method == "HEAD" else r.text[:8000]
        return r.status_code, {k: v for k, v in r.headers.items()}, body


def _sev(word: str) -> Severity:
    try:
        return Severity(word)
    except ValueError:
        return Severity.info


class MisconfigScanner:
    def __init__(self, *, fetch: FetchFn | None = None, check_cors: bool = True,
                 auth_headers: list[tuple[str, str]] | None = None) -> None:
        self.fetch = fetch or _httpx_fetch
        self.check_cors = check_cors
        self.auth_headers = dict(auth_headers or [])

    def scan_webapp(self, *, base_url: str, webapp_id: int) -> list[Finding]:
        """Fetch `base_url`, run the header + CORS checks, return findings
        bound to `webapp_id`. Never raises — network errors yield no findings."""
        try:
            status, headers, body = self.fetch("GET", base_url, dict(self.auth_headers))
        except Exception as e:
            logger.debug(f"misconfig fetch failed for {base_url}: {e}")
            return []
        cors_headers: dict | None = None
        if self.check_cors:
            try:
                _, cors_headers, _ = self.fetch(
                    "GET", base_url, {**self.auth_headers, "Origin": _TEST_ORIGIN})
            except Exception as e:
                logger.debug(f"misconfig CORS probe failed for {base_url}: {e}")
                cors_headers = None
        issues = scan_response(base_url, status, headers,
                               cors_origin=_TEST_ORIGIN, cors_headers=cors_headers)
        findings: list[Finding] = []
        for i in issues:
            findings.append(Finding(
                kind=i.kind, severity=_sev(i.severity),
                entity_type="WebApp", entity_id=int(webapp_id),
                title=i.title, description=i.detail,
                source_tool="misconfig", confidence=i.confidence,
                template_id=i.title,   # keep one finding per distinct issue
            ))
        # Subdomain takeover: the dangling-resource error page is visible in the
        # body even without a CNAME lookup.
        host = urlparse(base_url).hostname or ""
        tk = check_takeover(host, body=body)
        if tk is not None:
            findings.append(Finding(
                kind="subdomain-takeover", severity=_sev(tk.severity),
                entity_type="WebApp", entity_id=int(webapp_id),
                title=f"Possible subdomain takeover ({tk.service})",
                description=tk.reason, source_tool="misconfig",
                confidence=tk.confidence, template_id=tk.service,
            ))
        return findings


__all__ = ["MisconfigScanner", "FetchFn"]
