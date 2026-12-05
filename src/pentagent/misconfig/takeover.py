"""Subdomain-takeover detection.

A dangling DNS record (usually a CNAME) pointing at a de-provisioned SaaS
resource can be claimed by an attacker. We match the resolved CNAME and/or the
HTTP response body against a small fingerprint database of known-vulnerable
services. Pure functions — the caller supplies the CNAME and body.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass
class TakeoverSignature:
    service: str
    cname_contains: tuple[str, ...]
    body_contains: tuple[str, ...]
    severity: str = "high"


# A compact, high-signal subset (based on the public can-i-take-over-xyz set).
SIGNATURES: list[TakeoverSignature] = [
    TakeoverSignature("GitHub Pages", ("github.io",), ("There isn't a GitHub Pages site here",)),
    TakeoverSignature("AWS/S3", ("s3.amazonaws.com", "s3-website"), ("NoSuchBucket",)),
    TakeoverSignature("Heroku", ("herokuapp.com", "herokudns.com"),
                      ("No such app", "herokucdn.com/error-pages/no-such-app.html")),
    TakeoverSignature("Amazon CloudFront", ("cloudfront.net",), ("Bad request",), severity="medium"),
    TakeoverSignature("Shopify", ("myshopify.com",), ("Sorry, this shop is currently unavailable",)),
    TakeoverSignature("Fastly", ("fastly.net",), ("Fastly error: unknown domain",)),
    TakeoverSignature("Azure", ("azurewebsites.net", "cloudapp.azure.com", "trafficmanager.net"),
                      ("404 Web Site not found",)),
    TakeoverSignature("Pantheon", ("pantheonsite.io",), ("The gods are wise, but do not know of the site",)),
    TakeoverSignature("Tumblr", ("domains.tumblr.com",), ("Whatever you were looking for doesn't currently exist",)),
    TakeoverSignature("Zendesk", ("zendesk.com",), ("Help Center Closed",)),
    TakeoverSignature("Bitbucket", ("bitbucket.io",), ("Repository not found",)),
]


@dataclass
class TakeoverFinding:
    hostname: str
    service: str
    severity: str
    reason: str
    confidence: float


def check_takeover(hostname: str, *, cname: str = "", body: str = "") -> TakeoverFinding | None:
    """Return a takeover finding if the host's CNAME points at a known service
    and (when a body is given) the body shows that service's unclaimed-resource
    fingerprint. CNAME match alone is a lower-confidence lead."""
    cn = (cname or "").lower()
    bd = body or ""
    for sig in SIGNATURES:
        cname_hit = any(c in cn for c in sig.cname_contains)
        body_hit = any(b in bd for b in sig.body_contains)
        if body_hit and (cname_hit or not cname):
            return TakeoverFinding(
                hostname=hostname, service=sig.service, severity=sig.severity,
                reason=f"{sig.service} unclaimed-resource fingerprint in response"
                       + (f" (CNAME → {cname})" if cname_hit else ""),
                confidence=0.85 if cname_hit else 0.7,
            )
        if cname_hit and not bd:
            return TakeoverFinding(
                hostname=hostname, service=sig.service, severity="medium",
                reason=f"CNAME points at {sig.service} ({cname}); verify the resource is claimed",
                confidence=0.5,
            )
    return None


__all__ = ["TakeoverSignature", "TakeoverFinding", "SIGNATURES", "check_takeover"]
