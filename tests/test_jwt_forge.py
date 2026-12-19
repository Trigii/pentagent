"""JWT forgery — verification-bypass PoC generation."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json

from pentagent.auth import (
    forge_alg_none,
    forge_hs_secret,
    forge_key_confusion,
    forge_variants,
    looks_authorized,
    sign_hs,
    swap_bearer,
)
from pentagent.auth.jwt_audit import decode_jwt


def _b64(obj) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")


def _jwt(header, payload, sig="origsig") -> str:
    return f"{_b64(header)}.{_b64(payload)}.{sig}"


def _hs_verify(token: str, secret: str, alg=hashlib.sha256) -> bool:
    """Independent HS verifier to prove a forged token really validates."""
    parts = token.split(".")
    if len(parts) != 3:
        return False
    signing_input = f"{parts[0]}.{parts[1]}".encode()
    expected = base64.urlsafe_b64encode(
        hmac.new(secret.encode(), signing_input, alg).digest()
    ).decode().rstrip("=")
    return hmac.compare_digest(expected, parts[2])


# --------------------------------------------------------------- alg=none
def test_forge_alg_none_strips_signature_and_sets_alg():
    tok = _jwt({"alg": "HS256"}, {"sub": "u", "role": "user"})
    forged = forge_alg_none(tok, claims={"role": "admin"})
    assert forged.endswith(".")                     # empty signature
    h, p = decode_jwt(forged)
    assert h["alg"] == "none" and p["role"] == "admin"


def test_forge_alg_none_rejects_non_jwt():
    assert forge_alg_none("not-a-jwt") is None


# --------------------------------------------------------------- HS secret
def test_forge_hs_secret_produces_valid_signature():
    tok = _jwt({"alg": "HS256"}, {"sub": "u"})
    forged = forge_hs_secret(tok, "secret", claims={"admin": True})
    assert _hs_verify(forged, "secret")            # a real HS verifier accepts it
    _h, p = decode_jwt(forged)
    assert p["admin"] is True


def test_sign_hs_roundtrips():
    tok = sign_hs({"typ": "JWT"}, {"sub": "x"}, "k3y", alg="HS256")
    assert _hs_verify(tok, "k3y")


# --------------------------------------------------------------- key confusion
def test_key_confusion_signs_with_public_key_as_secret():
    pem = "-----BEGIN PUBLIC KEY-----\nMFkwEw...fake...\n-----END PUBLIC KEY-----\n"
    tok = _jwt({"alg": "RS256"}, {"sub": "u"})
    forged = forge_key_confusion(tok, pem, claims={"role": "admin"})
    # Verifiable as HS256 with the PEM text as the HMAC key.
    assert _hs_verify(forged, pem)
    h, _p = decode_jwt(forged)
    assert h["alg"] == "HS256"


# --------------------------------------------------------------- variants
def test_forge_variants_covers_classes():
    tok = _jwt({"alg": "RS256"}, {"sub": "u"})
    variants = dict(forge_variants(tok, public_key_pem="PUBKEY", secrets=("secret",),
                                   claims={"role": "admin"}))
    assert "alg-none" in variants
    assert "hs-secret:secret" in variants
    assert "rs-to-hs-key-confusion" in variants
    # claims applied across variants
    for tok_v in variants.values():
        _h, p = decode_jwt(tok_v)
        assert p["role"] == "admin"


def test_forge_variants_empty_secret_label():
    tok = _jwt({"alg": "HS256"}, {"sub": "u"})
    labels = {lbl for lbl, _ in forge_variants(tok, secrets=("",))}
    assert "hs-secret:<empty>" in labels


# --------------------------------------------------------------- swap + judge
def test_swap_bearer_replaces_token():
    raw = "GET /me HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer OLD.tok.en\r\n\r\n"
    out = swap_bearer(raw, "NEW.tok.en")
    assert "Bearer NEW.tok.en" in out and "OLD.tok.en" not in out


def test_swap_bearer_noop_without_header():
    raw = "GET / HTTP/1.1\r\nHost: x\r\n\r\n"
    assert swap_bearer(raw, "NEW") == raw


def test_looks_authorized_heuristic():
    assert looks_authorized(200, "welcome back")
    assert not looks_authorized(401, "")
    assert not looks_authorized(200, "Invalid token: signature verification failed")
