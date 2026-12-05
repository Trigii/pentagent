"""Redaction of authentication secrets from audit payloads.

The audit log is the project's receipt trail — but a receipt should prove
*what* was done without leaking the live credentials that did it. When a run
scans as a logged-in user (``auth:`` profile), the bearer token / session
cookie / API key is threaded into tool argv as ``-H "Authorization: Bearer …"``
flags, into ``--cookie`` values, into arjun's ``--headers`` blob, and into
param dicts. Persisting those verbatim turns ``audit.jsonl`` into a secret
store.

``redact_secrets`` walks any JSON-serialisable payload and replaces the *value*
portion of sensitive HTTP headers (and secret-bearing param keys) with a
placeholder, while preserving everything that makes the receipt useful: the
header name, the auth scheme (``Bearer`` / ``Basic`` / …), the flag structure,
and the surrounding argv. It is deliberately conservative — it never drops a
field, only masks a value — so audit semantics and the hash chain are
unchanged in shape.
"""
from __future__ import annotations

from typing import Any

REDACTED = "[REDACTED]"

# HTTP header names whose values are credentials.
_SENSITIVE_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "api-key",
        "apikey",
        "x-auth-token",
        "x-auth",
        "auth-token",
        "x-amz-security-token",
        "x-csrf-token",
        "x-xsrf-token",
        "authentication",
        "x-access-token",
        "access-token",
    }
)

# Auth schemes worth preserving as a hint (the token after them is the secret).
_AUTH_SCHEMES = frozenset({"bearer", "basic", "digest", "negotiate", "token", "apikey"})

# argv flags whose following value is a full "Name: Value" header line.
_HEADER_LINE_FLAGS = frozenset({"-H", "--header", "-header", "--headers", "-headers"})

# argv flags whose following value is a bare secret (cookie string / token).
_BARE_SECRET_FLAGS = frozenset({"-b", "--cookie", "--cookies"})

# Param-dict keys that hold a bare secret value.
_SECRET_KEYS = frozenset(
    {
        "cookie",
        "cookies",
        "bearer",
        "token",
        "access_token",
        "api_key",
        "apikey",
        "password",
        "passwd",
        "secret",
        "authorization",
        "auth",
    }
)


def _redact_header_line(line: str) -> str:
    """Mask the value of a ``Name: Value`` header line if Name is sensitive.

    Non-sensitive headers and strings that are not header lines are returned
    unchanged. For ``Authorization`` the auth scheme is kept as a hint.
    """
    name, sep, value = line.partition(":")
    if not sep or name.strip().lower() not in _SENSITIVE_HEADERS:
        return line
    val = value.strip()
    if not val:
        return line
    first, _, _rest = val.partition(" ")
    if first.lower() in _AUTH_SCHEMES and _rest:
        return f"{name}: {first} {REDACTED}"
    return f"{name}: {REDACTED}"


def _redact_header_blob(blob: str) -> str:
    """Redact sensitive lines inside a multi-header blob (arjun ``--headers``).

    Handles both a literal backslash-n separator (as arjun receives it) and a
    real newline.
    """
    for sep in ("\\n", "\n"):
        if sep in blob:
            return sep.join(_redact_header_line(part) for part in blob.split(sep))
    return _redact_header_line(blob)


def _redact_list(items: list[Any]) -> list[Any]:
    out: list[Any] = []
    i = 0
    n = len(items)
    while i < n:
        el = items[i]
        if isinstance(el, str) and i + 1 < n and isinstance(items[i + 1], str):
            if el in _HEADER_LINE_FLAGS:
                out.append(el)
                out.append(_redact_header_blob(items[i + 1]))
                i += 2
                continue
            if el in _BARE_SECRET_FLAGS:
                out.append(el)
                out.append(REDACTED)
                i += 2
                continue
        out.append(redact_secrets(el))
        i += 1
    return out


def redact_secrets(obj: Any) -> Any:
    """Return a redacted copy of ``obj`` (dict / list / str / scalar).

    Structure is preserved; only credential *values* are masked.
    """
    if isinstance(obj, dict):
        out: dict[Any, Any] = {}
        for k, v in obj.items():
            key = str(k).lower()
            if key in _SECRET_KEYS and isinstance(v, str) and v:
                out[k] = REDACTED
            elif key == "headers" and isinstance(v, dict):
                out[k] = {
                    hk: (REDACTED if str(hk).lower() in _SENSITIVE_HEADERS and isinstance(hv, str) and hv else redact_secrets(hv))
                    for hk, hv in v.items()
                }
            else:
                out[k] = redact_secrets(v)
        return out
    if isinstance(obj, list):
        return _redact_list(obj)
    if isinstance(obj, str):
        return _redact_header_line(obj)
    return obj


__all__ = ["redact_secrets", "REDACTED"]
