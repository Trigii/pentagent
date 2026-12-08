"""Knowledge base: chunk markdown, index with BM25, retrieve by query.

Sources are the project's skills library (editable playbooks) and any operator
reference directories. Docs are chunked at markdown headings so a retrieved
snippet is a coherent, self-contained section with a traceable source.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from ..logging_setup import get_logger
from .bm25 import BM25Index

logger = get_logger(__name__)

_HEADING_RE = re.compile(r"^(#{1,6})\s+(.*)$")
_MIN_CHUNK_CHARS = 40


@dataclass(frozen=True)
class Chunk:
    source: str   # where it came from, e.g. "skill:web-exploitation" or a path
    heading: str  # the section heading (or "" for the doc preamble)
    text: str     # the section body, heading included

    @property
    def title(self) -> str:
        return self.heading or self.source


def chunk_markdown(source: str, markdown: str) -> list[Chunk]:
    """Split markdown into heading-anchored chunks.

    Text before the first heading becomes a preamble chunk. Each ``#..######``
    heading starts a new chunk that runs until the next heading of the same or
    higher level.
    """
    lines = markdown.splitlines()
    chunks: list[Chunk] = []
    cur_heading = ""
    cur_lines: list[str] = []

    def flush() -> None:
        body = "\n".join(cur_lines).strip()
        if cur_heading:
            body = f"{cur_heading}\n{body}".strip()
        if len(body) >= _MIN_CHUNK_CHARS:
            chunks.append(Chunk(source=source, heading=cur_heading.lstrip("# ").strip(), text=body))

    for line in lines:
        m = _HEADING_RE.match(line)
        if m:
            flush()
            cur_heading = line.strip()
            cur_lines = []
        else:
            cur_lines.append(line)
    flush()
    return chunks


class KnowledgeBase:
    """A BM25-backed retriever over a set of :class:`Chunk`."""

    def __init__(self) -> None:
        self._chunks: list[Chunk] = []
        self._index = BM25Index()

    # -- building -------------------------------------------------------
    def add_chunk(self, chunk: Chunk) -> None:
        self._chunks.append(chunk)
        self._index.add(_tok_source(chunk))

    def add_markdown(self, source: str, markdown: str) -> int:
        n = 0
        for c in chunk_markdown(source, markdown):
            self.add_chunk(c)
            n += 1
        return n

    def add_dir(self, directory: str | Path, *, pattern: str = "*.md") -> int:
        directory = Path(directory)
        n = 0
        if not directory.is_dir():
            return 0
        for p in sorted(directory.rglob(pattern)):
            try:
                n += self.add_markdown(str(p), p.read_text(encoding="utf-8", errors="replace"))
            except OSError:
                logger.debug("kb: could not read %s", p)
        return n

    def add_skill_library(self, library) -> int:
        """Index every skill + agent body from a SkillLibrary."""
        n = 0
        for s in list(library.skills()) + list(library.agents()):
            n += self.add_markdown(f"{s.kind}:{s.name}", s.body)
        return n

    # -- retrieval ------------------------------------------------------
    def retrieve(self, query: str, k: int = 5) -> list[tuple[Chunk, float]]:
        return [(self._chunks[i], s) for i, s in self._index.search(query, k=k)]

    def context_for(self, query: str, *, k: int = 4, max_chars: int = 3000) -> str:
        """Render the top-k chunks as a prompt-ready block, char-budgeted."""
        out: list[str] = []
        used = 0
        for chunk, _score in self.retrieve(query, k=k):
            piece = f"[{chunk.source}] {chunk.text}".strip()
            if used + len(piece) > max_chars and out:
                break
            out.append(piece)
            used += len(piece)
        return "\n\n".join(out)

    def __len__(self) -> int:
        return len(self._chunks)

    @property
    def chunks(self) -> list[Chunk]:
        return list(self._chunks)

    # -- construction helpers ------------------------------------------
    @classmethod
    def default(cls, *, extra_dirs: list[str | Path] | None = None) -> "KnowledgeBase":
        """Build a KB from the packaged skills library plus any extra dirs."""
        from ..skills import load_default_library

        kb = cls()
        kb.add_skill_library(load_default_library())
        for d in extra_dirs or []:
            kb.add_dir(d)
        return kb


def _tok_source(chunk: Chunk) -> list[str]:
    from .bm25 import tokenize

    # Weight the heading by repeating it, so a section whose title matches the
    # query ranks above one that merely mentions the term in passing.
    return tokenize(chunk.heading) * 3 + tokenize(chunk.text)


__all__ = ["Chunk", "KnowledgeBase", "chunk_markdown"]
