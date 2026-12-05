"""Analyst agent: distils OPTIC's raw evidence (DB1) into the curated,
token-bounded knowledge tier (DB2 = pentagent's KnowledgeStore) that the
controller reads each iteration."""
from __future__ import annotations

from .analyst import Analyst, AnalystResult

__all__ = ["Analyst", "AnalystResult"]
