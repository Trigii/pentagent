"""Typed client for OPTIC's MCP tool surface.

OPTIC (the user's passive-analysis proxy, https://github.com/Trigii) exposes
its store over an MCP server — read tools (``list_flows``, ``get_flow``,
``search_traffic``, ``sitemap``, ``attack_surface``), analysis tools
(``run_correlation``, ``triage_summary``, ``list_findings``, ``get_finding``,
``reanalyze``), record tools (``add_finding``, ``update_finding``), the PoC
loop (``add_poc``, ``list_pocs``, ``get_poc``, ``update_poc``) and scope /
output (``get_scope``, ``set_scope``, ``export_report``).

ARTEX drives that surface to build its receipt-keeping loop: every HTTP
action is crafted as a PoC (``add_poc``), replayed through the proxy by the
:class:`~pentagent.optic.sender.PocSender`, and read back (``get_poc``) once
OPTIC has correlated the response — so DB1 (OPTIC's store) holds a receipt
for everything the agent did.

**Transport-agnostic.** This client knows OPTIC's tool *semantics*, not how
bytes reach the server. It delegates the actual call to a ``Transport`` — an
object with ``call_tool(name, arguments) -> str`` returning OPTIC's textual
result (OPTIC returns JSON strings for structured tools). Concrete MCP
transports live in :mod:`pentagent.optic.transport` and need the optional
``mcp`` dependency; unit tests inject a fake transport. This keeps the
client — and everything built on it — testable without a live server.
"""
from __future__ import annotations

import json as _json
from typing import Any, Protocol, runtime_checkable

from ..logging_setup import get_logger

logger = get_logger(__name__)


@runtime_checkable
class Transport(Protocol):
    """Anything that can invoke an OPTIC MCP tool and return its text result."""

    def call_tool(self, name: str, arguments: dict[str, Any]) -> str: ...


class OpticError(RuntimeError):
    """An OPTIC tool call failed, or returned an error payload."""


def _maybe_json(text: str) -> Any:
    """OPTIC returns JSON for structured tools and plain prose for a few
    (e.g. ``list_pocs``). Parse JSON when it is JSON; otherwise hand back
    the raw string so callers can still use it."""
    text = (text or "").strip()
    if not text:
        return None
    if text[0] in "{[":
        try:
            return _json.loads(text)
        except ValueError:
            return text
    return text


class OpticClient:
    """Thin, typed wrapper over OPTIC's MCP tools.

    Each method maps to one OPTIC tool, passing only the arguments OPTIC
    declares. Structured results are JSON-decoded; prose results are
    returned as strings. Errors OPTIC reports as a leading ``"error"`` /
    not-found string are surfaced as :class:`OpticError` only where the
    caller asked for a structured result and got a bare error string.
    """

    def __init__(self, transport: Transport) -> None:
        self._t = transport

    # -- low-level ------------------------------------------------------
    def call(self, name: str, **arguments: Any) -> Any:
        raw = self._t.call_tool(name, {k: v for k, v in arguments.items() if v is not None})
        return _maybe_json(raw)

    # -- status / recon -------------------------------------------------
    def status(self) -> Any:
        return self.call("optic_status")

    def list_flows(self, host: str | None = None, method: str | None = None,
                   path_contains: str | None = None, status: int | None = None,
                   in_scope_only: bool | None = None, since_id: int | None = None,
                   limit: int | None = None) -> Any:
        # Returns OPTIC's prose listing (one `#<id> …` line per flow).
        return self.call(
            "list_flows", host=host, method=method, path_contains=path_contains,
            status=status, in_scope_only=in_scope_only, since_id=since_id, limit=limit,
        )

    def get_flow(self, flow_id: int, max_body_chars: int | None = None) -> Any:
        # Returns OPTIC's prose rendering (REQUEST / RESPONSE sections).
        return self.call("get_flow", flow_id=flow_id, max_body_chars=max_body_chars)

    def diff_flows(self, flow_id_a: int, flow_id_b: int) -> Any:
        return self.call("diff_flows", flow_id_a=flow_id_a, flow_id_b=flow_id_b)

    def search_traffic(self, query: str, limit: int | None = None) -> Any:
        return self.call("search_traffic", query=query, limit=limit)

    def sitemap(self, host: str | None = None) -> Any:
        return self.call("sitemap", host=host)

    def attack_surface(self, host: str | None = None) -> Any:
        return self.call("attack_surface", host=host)

    # -- analysis -------------------------------------------------------
    def run_correlation(self) -> Any:
        return self.call("run_correlation")

    def triage_summary(self) -> Any:
        return self.call("triage_summary")

    def list_findings(self, min_severity: str | None = None, host: str | None = None,
                      status: str | None = None, source: str | None = None,
                      since_id: int | None = None, in_scope_only: bool | None = None,
                      limit: int | None = None) -> Any:
        return self.call(
            "list_findings", min_severity=min_severity, host=host, status=status,
            source=source, since_id=since_id, in_scope_only=in_scope_only, limit=limit,
        )

    def get_finding(self, finding_id: int) -> Any:
        return self.call("get_finding", finding_id=finding_id)

    def reanalyze(self) -> Any:
        return self.call("reanalyze")

    # -- record ---------------------------------------------------------
    def add_finding(self, **kwargs: Any) -> Any:
        return self.call("add_finding", **kwargs)

    def update_finding(self, finding_id: int, **kwargs: Any) -> Any:
        return self.call("update_finding", finding_id=finding_id, **kwargs)

    # -- PoC loop (the receipt path) ------------------------------------
    def add_poc(self, base_flow_id: int, title: str, technique: str, request: str,
                rationale: str = "", what_to_look_for: str = "") -> dict[str, Any]:
        """Craft a PoC from a captured flow. Returns the created PoC dict,
        including ``ready_to_send_request`` (raw HTTP with the correlation
        marker) and the new PoC id. Raises :class:`OpticError` if OPTIC
        refused (flow not found / out of scope)."""
        res = self.call(
            "add_poc", base_flow_id=base_flow_id, title=title, technique=technique,
            request=request, rationale=rationale, what_to_look_for=what_to_look_for,
        )
        if not isinstance(res, dict) or "created_poc" not in res:
            raise OpticError(f"add_poc failed: {res!r}")
        return res

    def list_pocs(self, base_flow_id: int | None = None, status: str | None = None,
                  host: str | None = None) -> Any:
        return self.call("list_pocs", base_flow_id=base_flow_id, status=status, host=host)

    def get_poc(self, poc_id: int) -> dict[str, Any]:
        res = self.call("get_poc", poc_id=poc_id)
        if not isinstance(res, dict):
            raise OpticError(f"get_poc #{poc_id} failed: {res!r}")
        return res

    def update_poc(self, poc_id: int, status: str | None = None, notes: str | None = None) -> Any:
        return self.call("update_poc", poc_id=poc_id, status=status, notes=notes)

    # -- scope / output -------------------------------------------------
    def get_scope(self) -> Any:
        return self.call("get_scope")

    def set_scope(self, **kwargs: Any) -> Any:
        return self.call("set_scope", **kwargs)

    def export_report(self, fmt: str = "markdown") -> Any:
        # OPTIC names the arg `format`; keep ARTEX's call site clean.
        return self.call("export_report", format=fmt)


__all__ = ["OpticClient", "Transport", "OpticError"]
