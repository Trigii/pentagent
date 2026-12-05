"""The PoC sender — ARTEX's one new capability at the OPTIC boundary.

OPTIC crafts PoCs but, by design, never sends traffic itself: it leaves the
replay to a human. ARTEX's sender is that replay, automated. For each PoC it
reads the ready-to-send request from ``get_poc`` and replays it **through the
OPTIC proxy**, keeping the ``X-Optic-PoC`` marker, so OPTIC captures the
response, strips the marker before the target sees it, and correlates the
result back to the PoC as its ``result_flow_id``. The agent never opens its
own connection to the target — every outbound request is a PoC first and a
request second, which is what makes DB1 a store of *receipts*.

Autonomy here is bounded, not unconditional. Every send passes, in order:

1. **Kill switch** — a single file whose presence halts all sending. Queued
   PoCs stay in OPTIC's store for review.
2. **Run budget** — a hard ceiling on requests per run; the blast radius is
   bounded no matter what the planner proposes.
3. **Scope re-check** — defence in depth. OPTIC already refuses out-of-scope
   PoCs at ``add_poc``; the sender re-checks the destination host against the
   same :class:`~pentagent.safety.scope.ScopeGuard` (in aggressive mode,
   since sending is an active action) before a packet leaves.
4. **Marker guarantee** — a request missing the ``X-Optic-PoC`` header is
   refused, because an unmarked request would not be correlated and would
   leave no receipt. No receipt, no send.
5. **Auto-send policy** — in ``safe`` policy only idempotent, read-style
   methods (GET/HEAD/OPTIONS) auto-send and state-changing PoCs are left
   queued; in ``full`` policy everything in scope auto-sends (the operator
   opted into full autonomy up front). Either way scope, budget, rate and
   kill switch still apply.
6. **Rate limit + concurrency** — the per-host/global token bucket plus a
   concurrency cap keep the sender from resembling a denial of service.

The actual byte-sending is injected (``http_send``) so the safety logic is
unit-testable without a live proxy; the default implementation uses httpx
with the OPTIC proxy configured.
"""
from __future__ import annotations

import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Literal

from ..logging_setup import get_logger
from ..safety.scope import ScopeGuard, ScopeViolation
from ..safety.ratelimit import RateLimiter
from .client import OpticClient
from .rawhttp import RawRequest, parse_request

logger = get_logger(__name__)

MARKER_HEADER = "X-Optic-PoC"
IDEMPOTENT_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

AutoSendPolicy = Literal["safe", "full"]


# --------------------------------------------------------------------------
# Outcomes
# --------------------------------------------------------------------------
class SenderHalted(RuntimeError):
    """Sending is halted for the whole run (kill switch or budget)."""


@dataclass
class SendResult:
    poc_id: int
    sent: bool
    host: str | None = None
    url: str | None = None
    method: str | None = None
    status_code: int | None = None
    skipped_reason: str | None = None   # set when sent is False but not an error


# Signature of the injectable byte-sender. Returns (status_code, response_text).
HttpSend = Callable[[str, str, list[tuple[str, str]], str, str | None], "tuple[int, str]"]


def _default_http_send(proxy_url: str | None, timeout_s: float, verify_tls: bool) -> HttpSend:
    """Build an httpx-backed sender that routes through the OPTIC proxy.

    Imported lazily so importing this module never requires a live network
    stack. All headers (including the marker) are sent verbatim."""
    def _send(method: str, url: str, headers: list[tuple[str, str]], body: str,
              host: str | None) -> tuple[int, str]:
        import httpx
        client_kwargs: dict[str, Any] = {"timeout": timeout_s, "verify": verify_tls,
                                         "follow_redirects": False}
        if proxy_url:
            client_kwargs["proxy"] = proxy_url
        with httpx.Client(**client_kwargs) as client:
            resp = client.request(
                method, url,
                headers=headers,
                content=body.encode() if body else None,
            )
            return resp.status_code, resp.text
    return _send


# --------------------------------------------------------------------------
# Sender
# --------------------------------------------------------------------------
class PocSender:
    def __init__(
        self,
        *,
        client: OpticClient,
        scope_guard: ScopeGuard,
        rate_limiter: RateLimiter,
        proxy_url: str | None = None,
        default_scheme: str = "https",
        auto_send: AutoSendPolicy = "safe",
        max_requests: int = 500,
        max_concurrency: int = 4,
        kill_switch_path: str | Path | None = None,
        timeout_s: float = 20.0,
        verify_tls: bool = False,
        http_send: HttpSend | None = None,
        audit: Any | None = None,
    ) -> None:
        self.client = client
        self.scope_guard = scope_guard
        self.rate_limiter = rate_limiter
        self.proxy_url = proxy_url
        self.default_scheme = default_scheme
        self.auto_send: AutoSendPolicy = auto_send
        self.max_requests = int(max_requests)
        self.kill_switch_path = Path(kill_switch_path) if kill_switch_path else None
        self.audit = audit
        self._http_send: HttpSend = http_send or _default_http_send(
            proxy_url, timeout_s, verify_tls
        )
        self._sema = threading.BoundedSemaphore(max(1, int(max_concurrency)))
        self._count_lock = threading.Lock()
        self._sent_count = 0
        self._halted = False

    # -- state ----------------------------------------------------------
    @property
    def sent_count(self) -> int:
        return self._sent_count

    def kill_switch_engaged(self) -> bool:
        if self._halted:
            return True
        return bool(self.kill_switch_path and self.kill_switch_path.exists())

    def halt(self) -> None:
        """Stop the sender for the rest of the run (in-process kill switch)."""
        self._halted = True
        self._audit("sender_halted", {"sent_count": self._sent_count})

    def _audit(self, event: str, payload: dict[str, Any]) -> None:
        if self.audit is not None:
            try:
                self.audit.log(event, payload)
            except Exception:  # audit must never break the sender
                logger.debug("audit log failed", exc_info=True)

    def _auto_sendable(self, method: str) -> bool:
        if self.auto_send == "full":
            return True
        return method.upper() in IDEMPOTENT_METHODS

    # -- core -----------------------------------------------------------
    def send(self, poc_id: int) -> SendResult:
        """Replay one PoC through the proxy, enforcing every guardrail.

        Raises :class:`SenderHalted` when the whole run must stop (kill
        switch or budget exhausted) so the caller can break its loop. For a
        single PoC that is merely out of scope or policy-gated, returns a
        ``SendResult(sent=False, skipped_reason=...)`` instead of raising.
        """
        if self.kill_switch_engaged():
            self._audit("send_refused", {"poc_id": poc_id, "reason": "kill_switch"})
            raise SenderHalted("kill switch engaged")
        with self._count_lock:
            if self._sent_count >= self.max_requests:
                self._audit("send_refused", {"poc_id": poc_id, "reason": "budget",
                                             "max_requests": self.max_requests})
                raise SenderHalted(f"run request budget exhausted ({self.max_requests})")

        poc = self.client.get_poc(poc_id)
        raw = poc.get("ready_to_send_request") or ""
        if not raw.strip():
            return SendResult(poc_id=poc_id, sent=False,
                              skipped_reason="poc has no ready_to_send_request")

        req: RawRequest = parse_request(raw)
        host = req.host()
        url = req.url(default_scheme=self.default_scheme)
        method = req.method

        # Marker guarantee — no receipt, no send.
        if req.header(MARKER_HEADER) is None:
            self._audit("send_refused", {"poc_id": poc_id, "reason": "no_marker"})
            return SendResult(poc_id=poc_id, sent=False, host=host, url=url, method=method,
                              skipped_reason=f"missing {MARKER_HEADER} correlation marker header")

        # Scope re-check (defence in depth; sending is an active action).
        try:
            self.scope_guard.check(host or url, aggressive=True)
        except ScopeViolation as exc:
            self._audit("send_refused", {"poc_id": poc_id, "reason": "scope",
                                         "host": host, "detail": str(exc)})
            return SendResult(poc_id=poc_id, sent=False, host=host, url=url, method=method,
                              skipped_reason=f"scope: {exc}")

        # Auto-send policy.
        if not self._auto_sendable(method):
            self._audit("send_gated", {"poc_id": poc_id, "reason": "policy",
                                       "method": method, "policy": self.auto_send})
            return SendResult(poc_id=poc_id, sent=False, host=host, url=url, method=method,
                              skipped_reason=f"{method} gated under '{self.auto_send}' auto-send policy")

        # Rate limit + concurrency cap, then send.
        self.rate_limiter.acquire(host or "_global")
        with self._sema:
            status_code, _text = self._http_send(method, url, req.headers, req.body, host)
        with self._count_lock:
            self._sent_count += 1
            sent_so_far = self._sent_count

        self._audit("poc_sent", {
            "poc_id": poc_id, "host": host, "url": url, "method": method,
            "status_code": status_code, "sent_count": sent_so_far,
            "via_proxy": bool(self.proxy_url),
        })
        logger.info(
            f"[bold]optic-send[/bold] poc #{poc_id} {method} {url} "
            f"→ {status_code} (#{sent_so_far}/{self.max_requests})"
        )
        return SendResult(poc_id=poc_id, sent=True, host=host, url=url, method=method,
                          status_code=status_code)

    def read_result(self, poc_id: int) -> dict[str, Any] | None:
        """Re-read a PoC after sending to fetch OPTIC's correlated result.
        Returns the ``result`` block (``result_flow_id`` + response) once
        OPTIC has captured the replayed flow, else ``None``."""
        poc = self.client.get_poc(poc_id)
        return poc.get("result")


__all__ = [
    "PocSender", "SendResult", "SenderHalted", "AutoSendPolicy",
    "MARKER_HEADER", "IDEMPOTENT_METHODS",
]
