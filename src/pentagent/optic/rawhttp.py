"""Minimal raw-HTTP request parsing for the OPTIC PoC sender.

OPTIC's ``add_poc`` / ``get_poc`` hand back a *raw* HTTP request string
(request line, headers, blank line, optional body) with the
``X-Optic-PoC`` correlation header already injected. The sender replays
that request verbatim through OPTIC's proxy — so all we need here is
enough parsing to (a) recover the method, host and path to rebuild a URL
and re-check scope, and (b) split headers from body so an HTTP client can
send it.

We deliberately keep this tiny and dependency-free: it is not a general
HTTP parser, it just has to round-trip the well-formed requests OPTIC
emits. The body is preserved byte-for-byte; headers keep their original
order and casing so the request the target sees matches the PoC.
"""
from __future__ import annotations

from dataclasses import dataclass, field


class RawHttpError(ValueError):
    """Raised when a raw HTTP request string cannot be parsed."""


@dataclass
class RawRequest:
    method: str
    target: str                       # the request-target from the request line
    http_version: str = "HTTP/1.1"
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: str = ""

    # -- convenience accessors ------------------------------------------
    def header(self, name: str) -> str | None:
        """Case-insensitive first-match header lookup."""
        low = name.lower()
        for k, v in self.headers:
            if k.lower() == low:
                return v
        return None

    def host(self) -> str | None:
        """Host without any port, lowercased."""
        h = self.header("host")
        if not h:
            # request-target may be absolute-form (proxy style): http://host/..
            if "://" in self.target:
                rest = self.target.split("://", 1)[1]
                h = rest.split("/", 1)[0]
        if not h:
            return None
        return h.split(":", 1)[0].strip().lower()

    def path(self) -> str:
        """Origin-form path from the request-target."""
        t = self.target
        if "://" in t:
            rest = t.split("://", 1)[1]
            slash = rest.find("/")
            return rest[slash:] if slash >= 0 else "/"
        return t or "/"

    def url(self, *, default_scheme: str = "https") -> str:
        """Rebuild an absolute URL. Honours an absolute-form request-target;
        otherwise composes ``<scheme>://<host><path>`` using the Host header.
        The Host header keeps any explicit port."""
        if "://" in self.target:
            return self.target
        host_hdr = self.header("host") or (self.host() or "")
        if not host_hdr:
            raise RawHttpError("cannot build URL: no request-target scheme and no Host header")
        return f"{default_scheme}://{host_hdr}{self.path()}"


def parse_request(raw: str) -> RawRequest:
    """Parse a raw HTTP/1.x request string into a :class:`RawRequest`.

    Accepts both CRLF and LF line endings. The header section ends at the
    first blank line; everything after it is the body (verbatim).
    """
    if not raw or not raw.strip():
        raise RawHttpError("empty request")
    normalized = raw.replace("\r\n", "\n")
    # Split headers from body at the first blank line.
    if "\n\n" in normalized:
        head, body = normalized.split("\n\n", 1)
    else:
        head, body = normalized, ""
    lines = head.split("\n")
    request_line = lines[0].strip()
    parts = request_line.split()
    if len(parts) < 2:
        raise RawHttpError(f"malformed request line: {request_line!r}")
    method = parts[0].upper()
    target = parts[1]
    version = parts[2] if len(parts) >= 3 else "HTTP/1.1"
    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        if not line.strip():
            continue
        if ":" not in line:
            raise RawHttpError(f"malformed header line: {line!r}")
        name, _, value = line.partition(":")
        headers.append((name.strip(), value.strip()))
    return RawRequest(
        method=method,
        target=target,
        http_version=version,
        headers=headers,
        body=body,
    )


__all__ = ["RawRequest", "RawHttpError", "parse_request"]
