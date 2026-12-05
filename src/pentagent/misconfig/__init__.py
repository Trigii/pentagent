"""HTTP misconfiguration checks: security headers, CORS, subdomain takeover.

Pure analyzers (:mod:`checks`, :mod:`takeover`) plus a thin orchestrator step
(:mod:`scanner`) that fetches headers over HTTP and commits findings.
"""
from __future__ import annotations

from .checks import MisconfigIssue, check_cors, check_security_headers, scan_response
from .takeover import SIGNATURES, TakeoverFinding, TakeoverSignature, check_takeover

__all__ = [
    "MisconfigIssue",
    "check_cors",
    "check_security_headers",
    "scan_response",
    "SIGNATURES",
    "TakeoverFinding",
    "TakeoverSignature",
    "check_takeover",
]
