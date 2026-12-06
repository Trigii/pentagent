"""Retrieval-augmented knowledge base for the planner.

A small, offline, dependency-free retriever over the project's own pentesting
know-how (the editable skills library) plus any operator-supplied reference
docs. It uses BM25 ranking — no embeddings service, no API key, no vector DB —
so retrieval is deterministic, explainable, and runs anywhere the CLI does.

The planner can be handed a :class:`KnowledgeBase` to augment its system prompt
with the snippets most relevant to the actions it is currently ranking.
"""
from __future__ import annotations

from .kb import Chunk, KnowledgeBase, chunk_markdown
from .bm25 import BM25Index, tokenize

__all__ = ["Chunk", "KnowledgeBase", "chunk_markdown", "BM25Index", "tokenize"]
