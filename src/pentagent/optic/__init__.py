"""OPTIC integration — ARTEX's receipt-keeping substrate.

This package lets pentagent drive the user's OPTIC proxy as its evidence
store (DB1) and route every HTTP action through it as a marked PoC, so each
action leaves a correlated receipt. The pieces:

- :class:`~pentagent.optic.client.OpticClient` — typed wrapper over OPTIC's
  MCP tool surface (flows, findings, PoC loop, scope, report).
- :class:`~pentagent.optic.sender.PocSender` — replays crafted PoCs through
  the OPTIC proxy with the ``X-Optic-PoC`` marker, under scope / budget /
  rate / kill-switch guardrails.
- :mod:`~pentagent.optic.transport` — stdio / streamable-HTTP MCP transports
  (needs the optional ``mcp`` dependency).
- :mod:`~pentagent.optic.rawhttp` — minimal raw-HTTP request parsing.

The client and sender are transport-agnostic and fully unit-testable with a
fake transport; only :mod:`transport` needs a live OPTIC server.
"""
from __future__ import annotations

from .client import OpticClient, OpticError, Transport
from .evidence import BoundEvidence, EvidenceBinder, split_flow_sections
from .managed import ManagedOptic, ManagedOpticError, connect_managed
from .rawhttp import RawRequest, RawHttpError, parse_request
from .sender import (
    PocSender,
    SendResult,
    SenderHalted,
    AutoSendPolicy,
    MARKER_HEADER,
    IDEMPOTENT_METHODS,
)

__all__ = [
    "OpticClient",
    "OpticError",
    "Transport",
    "EvidenceBinder",
    "BoundEvidence",
    "split_flow_sections",
    "ManagedOptic",
    "ManagedOpticError",
    "connect_managed",
    "PocSender",
    "SendResult",
    "SenderHalted",
    "AutoSendPolicy",
    "MARKER_HEADER",
    "IDEMPOTENT_METHODS",
    "RawRequest",
    "RawHttpError",
    "parse_request",
]
