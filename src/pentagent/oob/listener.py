"""Out-of-band interaction listener — confirm *blind* vulnerabilities.

Some of the highest-impact classes are blind: a blind SSRF, a blind XXE, a
command injection with no output on the page. Nothing comes back in the HTTP
response, so an in-band evaluator can never confirm them. The classic answer is
an out-of-band (OOB) interaction server — a "collaborator" / "canary" — that
the target is coerced into contacting; the contact itself is the proof.

This is that server, local and dependency-free (``http.server`` in a daemon
thread). The flow:

1. :meth:`OOBListener.new_canary` mints a unique token and returns the
   callback **host** (``<token>.<base_host>``), **URL** and bare token to embed
   in a payload — an SSRF ``url=`` parameter, an XXE external entity, a shell
   ``curl``.
2. The payload is sent as usual (through OPTIC as a marked PoC under the
   sender's guardrails). If the target is vulnerable it fetches the canary.
3. The listener records the hit, keyed by the token (read from the Host
   header's leading label or the first path segment, so DNS-only setups and
   path-only callbacks both correlate). :meth:`wait` / :meth:`interactions`
   confirm the specific probe that fired.

Binding to loopback only catches a target that can reach this host directly
(same box, SSRF-to-localhost, a tunnelled lab). For a remote target the same
object binds to a routable interface or sits behind a public forwarder — the
correlation logic is identical. No payload is sent here; this only *listens*.
"""
from __future__ import annotations

import secrets
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from ..logging_setup import get_logger

logger = get_logger(__name__)

_TOKEN_ALPHABET_LEN = 10  # hex chars → 40 bits, plenty to avoid collisions


@dataclass
class Interaction:
    token: str
    kind: str                       # "http"
    method: str
    path: str
    host: str
    remote: str
    headers: dict[str, str] = field(default_factory=dict)
    ts: float = field(default_factory=time.time)


def _token_from(host_header: str, path: str) -> str | None:
    """Extract a canary token from the Host header's leading label or the
    first path segment. Returns ``None`` when neither looks like a token."""
    # Host: <token>.oob.example  → leading label
    host = (host_header or "").split(":", 1)[0].strip().lower()
    if host:
        label = host.split(".", 1)[0]
        if label.isalnum() and len(label) >= _TOKEN_ALPHABET_LEN:
            return label
    # /<token>/... or /<token>
    seg = (path or "").lstrip("/").split("/", 1)[0].split("?", 1)[0].strip().lower()
    if seg.isalnum() and len(seg) >= _TOKEN_ALPHABET_LEN:
        return seg
    return None


class OOBListener:
    """A threaded HTTP canary server with token-keyed interaction correlation."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0, base_host: str | None = None) -> None:
        self.host = host
        self.port = port
        # The domain suffix canary hostnames hang off. For a local listener the
        # token is usually delivered in the path, but base_host lets callers
        # mint <token>.<base_host> for DNS/Host-based correlation too.
        self.base_host = base_host or host
        self._interactions: list[Interaction] = []
        self._lock = threading.Lock()
        self._event = threading.Event()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    # -- lifecycle ------------------------------------------------------
    def start(self) -> "OOBListener":
        if self._server is not None:
            return self
        listener = self

        class _Handler(BaseHTTPRequestHandler):
            def _record(self, method: str) -> None:
                token = _token_from(self.headers.get("Host", ""), self.path)
                listener._add(Interaction(
                    token=token or "",
                    kind="http",
                    method=method,
                    path=self.path,
                    host=self.headers.get("Host", ""),
                    remote=self.client_address[0] if self.client_address else "",
                    headers={k: v for k, v in self.headers.items()},
                ))
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"ok")

            def do_GET(self):   # noqa: N802
                self._record("GET")

            def do_POST(self):  # noqa: N802
                self._record("POST")

            def log_message(self, *args):  # silence stderr access log
                return

        self._server = ThreadingHTTPServer((self.host, self.port), _Handler)
        self.port = self._server.server_address[1]  # resolve an ephemeral port
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        logger.info("OOB listener on http://%s:%s", self.host, self.port)
        return self

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None

    def __enter__(self) -> "OOBListener":
        return self.start()

    def __exit__(self, *exc) -> None:
        self.stop()

    # -- canaries -------------------------------------------------------
    def new_canary(self) -> dict[str, str]:
        """Mint a unique canary. Returns ``token``, ``host`` (``<token>.<base>``),
        and ``url`` (a path-based callback at this listener)."""
        token = secrets.token_hex(_TOKEN_ALPHABET_LEN // 2 + 2)
        host = f"{token}.{self.base_host}"
        url = f"http://{self.host}:{self.port}/{token}"
        return {"token": token, "host": host, "url": url}

    # -- correlation ----------------------------------------------------
    def _add(self, it: Interaction) -> None:
        with self._lock:
            self._interactions.append(it)
        self._event.set()

    def interactions(self, token: str | None = None) -> list[Interaction]:
        with self._lock:
            if token is None:
                return list(self._interactions)
            return [i for i in self._interactions if i.token == token]

    def confirmed(self, token: str) -> bool:
        return bool(self.interactions(token))

    def wait(self, token: str, timeout: float = 5.0) -> bool:
        """Block up to ``timeout`` seconds for an interaction with ``token``.

        Returns True as soon as one is recorded. Useful right after sending a
        blind payload: a hit confirms the vulnerability.
        """
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.confirmed(token):
                return True
            self._event.wait(timeout=min(0.2, max(0.0, deadline - time.time())))
            self._event.clear()
        return self.confirmed(token)


__all__ = ["OOBListener", "Interaction"]
