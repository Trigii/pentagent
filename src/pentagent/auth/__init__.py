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
]
