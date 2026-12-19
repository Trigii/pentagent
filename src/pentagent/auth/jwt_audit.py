"""Static audit of JSON Web Tokens seen in traffic.

Authenticated scans thread a bearer token through every request, and captured
traffic is littered with JWTs — each one is a small, self-describing artifact
whose *header and payload are only base64url, not encrypted*. That makes a
cheap, offline audit worthwhile: decode the token (never verifying the
signature — we have no key and send nothing) and flag the classic weaknesses
an attacker would reach for.

What it flags:
  - ``alg: none`` — the signature is not checked, so the token can be forged.
  - symmetric ``HS*`` — forgeable if the signing secret is weak or leaked
    (crackable offline, e.g. hashcat -m 16500); also the RS→HS key-confusion
    class when an asymmetric deployment accepts an HS token.
  - ``jku`` / ``x5u`` header — the verifier fetches a key from a URL in the
    token: SSRF and signature bypass via an attacker-hosted key.
  - ``kid`` header — often concatenated into a path or SQL query (injection).
  - missing ``exp`` (never expires) / already-expired / excessive lifetime.
  - sensitive data or privileged claims carried in the (public) payload.

Pure and dependency-light: decoding is hand-rolled base64url + json, so the
module needs no PyJWT and does no I/O. :func:`audit_text` scans an arbitrary
blob (a header line, a request/response, an OPTIC flow) for tokens.
"""
from __future__ import annotations

import base64
import json
import re
import time
from dataclasses import dataclass

# A JWS/JWT: three base64url segments; header and payload both start "eyJ"
# (the base64 of '{"'). The signature segment may be empty (alg=none).
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")

# Claim names that should never travel in a (public) JWT payload.
_SENSITIVE_CLAIMS = {
    "password", "passwd", "pwd", "secret", "client_secret", "api_key", "apikey",
    "ssn", "credit_card", "card", "cvv", "private_key",
}
# Values / claim names that mark a privileged token (useful for escalation).
_PRIVILEGED_HINTS = ("admin", "superuser", "root", "sudo")

_MAX_REASONABLE_LIFETIME_S = 365 * 24 * 3600  # 1 year


@dataclass
class JwtIssue:
    kind: str                 # e.g. "jwt-alg-none"
    severity: str             # info|low|medium|high|critical
    title: str
    detail: str = ""
    confidence: float = 0.7


def _b64url_decode(segment: str) -> bytes:
    pad = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + pad)


def decode_jwt(token: str) -> tuple[dict, dict] | None:
    """Return ``(header, payload)`` for a JWS, or ``None`` if it isn't one.

    Does not verify the signature (we hold no key and send nothing); this is a
    static read of the two public segments.
    """
    if not isinstance(token, str) or token.count(".") < 2:
        return None
    parts = token.split(".")
    try:
        header = json.loads(_b64url_decode(parts[0]))
        payload = json.loads(_b64url_decode(parts[1]))
    except Exception:
        return None
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return None
    return header, payload


def find_jwts(text: str) -> list[str]:
    """Every distinct JWT-looking token in ``text`` (dedup, order-preserving)."""
    seen: set[str] = set()
    out: list[str] = []
    for m in _JWT_RE.finditer(text or ""):
        tok = m.group(0)
        if tok not in seen:
            seen.add(tok)
            out.append(tok)
    return out


def _claim_issues(payload: dict) -> list[JwtIssue]:
    issues: list[JwtIssue] = []
    keys_lower = {str(k).lower() for k in payload}
    hit = sorted(keys_lower & _SENSITIVE_CLAIMS)
    if hit:
        issues.append(JwtIssue(
            "jwt-sensitive-claim", "medium",
            "Sensitive data in JWT payload",
            f"The payload carries sensitive claim(s) {', '.join(hit)} — the JWT "
            "payload is only base64-encoded, not encrypted, so anyone who sees "
            "the token reads them.",
            confidence=0.8,
        ))
    # privileged token (context for escalation, not a vuln on its own)
    blob = json.dumps(payload, default=str).lower()
    if any(h in blob for h in _PRIVILEGED_HINTS):
        issues.append(JwtIssue(
            "jwt-privileged", "info",
            "Privileged JWT observed",
            "The token's claims suggest an admin/privileged role — a prime "
            "target for forgery or replay if any signing weakness exists.",
            confidence=0.5,
        ))
    return issues


def audit_jwt(token: str, *, now: float | None = None) -> list[JwtIssue]:
    """Decode and statically audit one token. Empty list if it isn't a JWT."""
    decoded = decode_jwt(token)
    if decoded is None:
        return []
    header, payload = decoded
    now = time.time() if now is None else now
    alg = str(header.get("alg", "")).strip()
    alg_l = alg.lower()
    issues: list[JwtIssue] = []

    # --- algorithm ---
    if alg_l in ("none", ""):
        issues.append(JwtIssue(
            "jwt-alg-none", "critical", "JWT alg=none (unsigned)",
            "The token declares no signature algorithm; a verifier that honours "
            "it accepts forged tokens with arbitrary claims.",
            confidence=0.9,
        ))
    elif alg_l.startswith("hs"):
        issues.append(JwtIssue(
            "jwt-symmetric-hmac", "medium", f"Symmetric JWT signature ({alg})",
            "HMAC signing means one shared secret both signs and verifies. A "
            "weak or leaked secret lets an attacker mint valid tokens; the "
            "signature is crackable offline (e.g. hashcat -m 16500). Also test "
            "the RS→HS key-confusion bypass.",
            confidence=0.6,
        ))
    elif alg_l.startswith(("rs", "es", "ps")):
        issues.append(JwtIssue(
            "jwt-key-confusion", "low", f"Asymmetric JWT ({alg}) — test key confusion",
            "Asymmetric signing is sound, but verifiers that also accept HS* "
            "with the public key as the HMAC secret are forgeable (alg key "
            "confusion). Worth one probe.",
            confidence=0.4,
        ))

    # --- header key-source fields ---
    if header.get("jku") or header.get("x5u"):
        issues.append(JwtIssue(
            "jwt-remote-key", "high", "JWT header references a remote key (jku/x5u)",
            "The verifier fetches the signing key from a URL in the token. An "
            "attacker who can steer that URL (SSRF) or host a key bypasses the "
            "signature entirely.",
            confidence=0.7,
        ))
    if "kid" in header:
        issues.append(JwtIssue(
            "jwt-kid", "low", "JWT 'kid' header present",
            f"kid={header.get('kid')!r}. kid values are frequently used to look "
            "up a key by path or DB row — test for path traversal, SQLi and "
            "command injection in kid.",
            confidence=0.4,
        ))

    # --- expiry ---
    exp = payload.get("exp")
    if exp is None:
        issues.append(JwtIssue(
            "jwt-no-exp", "medium", "JWT has no expiry (exp)",
            "The token never expires; a captured or leaked token is valid "
            "indefinitely.",
            confidence=0.7,
        ))
    else:
        try:
            exp_f = float(exp)
            if exp_f < now:
                issues.append(JwtIssue(
                    "jwt-expired", "info", "JWT is expired",
                    "Captured token is past its exp; still useful to study the "
                    "claim structure for forgery.",
                    confidence=0.6,
                ))
            else:
                iat = payload.get("iat")
                base = float(iat) if isinstance(iat, (int, float)) else now
                if exp_f - base > _MAX_REASONABLE_LIFETIME_S:
                    issues.append(JwtIssue(
                        "jwt-long-lifetime", "low", "JWT has an excessive lifetime",
                        "The token is valid for over a year — a leaked token has "
                        "a very long abuse window.",
                        confidence=0.6,
                    ))
        except (TypeError, ValueError):
            pass

    issues.extend(_claim_issues(payload))
    return issues


def audit_text(text: str, *, now: float | None = None) -> list[tuple[str, list[JwtIssue]]]:
    """Find every JWT in ``text`` and audit each. Returns ``[(token, issues)]``
    for tokens that produced at least one issue."""
    out: list[tuple[str, list[JwtIssue]]] = []
    for tok in find_jwts(text):
        issues = audit_jwt(tok, now=now)
        if issues:
            out.append((tok, issues))
    return out


def jwt_findings(text: str, *, entity_type: str = "WebApp", entity_id: int,
                 now: float | None = None):
    """Audit every JWT in ``text`` and return knowledge-graph ``Finding``s
    bound to an entity. Imported lazily so the audit core stays dependency-free.

    One finding per (token, issue-kind); ``template_id`` dedups a repeated
    issue across re-scans of the same entity.
    """
    from ..memory import Finding, Severity

    def _sev(word: str) -> Severity:
        try:
            return Severity(word)
        except ValueError:
            return Severity.info

    findings = []
    for idx, (_tok, issues) in enumerate(audit_text(text, now=now)):
        for i in issues:
            findings.append(Finding(
                kind=i.kind, severity=_sev(i.severity),
                entity_type=entity_type, entity_id=int(entity_id),
                title=i.title, description=i.detail,
                source_tool="jwt-audit", confidence=i.confidence,
                template_id=i.kind,
            ))
    return findings


__all__ = [
    "JwtIssue",
    "decode_jwt",
    "find_jwts",
    "audit_jwt",
    "audit_text",
    "jwt_findings",
]
