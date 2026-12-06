"""A compact, pure-Python Okapi BM25 index.

No third-party dependencies: suitable for a few hundred to a few thousand short
documents (our skills library + operator reference docs), which is well within
what a linear scan handles instantly. Scores are the standard BM25 with
``k1=1.5`` and ``b=0.75``.
"""
from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, field

_TOKEN_RE = re.compile(r"[a-z0-9]+(?:[-_][a-z0-9]+)*")


def tokenize(text: str) -> list[str]:
    """Lowercase word/identifier tokens (keeps hyphenated terms like ``x-frame``)."""
    return _TOKEN_RE.findall(text.lower())


@dataclass
class BM25Index:
    k1: float = 1.5
    b: float = 0.75
    _docs: list[list[str]] = field(default_factory=list)
    _doc_len: list[int] = field(default_factory=list)
    _tf: list[Counter] = field(default_factory=list)
    _df: Counter = field(default_factory=Counter)
    _avgdl: float = 0.0

    def add(self, tokens: list[str]) -> int:
        """Add a tokenised document; returns its index."""
        self._docs.append(tokens)
        self._doc_len.append(len(tokens))
        tf = Counter(tokens)
        self._tf.append(tf)
        for term in tf:
            self._df[term] += 1
        self._avgdl = sum(self._doc_len) / len(self._doc_len)
        return len(self._docs) - 1

    def _idf(self, term: str) -> float:
        n = len(self._docs)
        df = self._df.get(term, 0)
        # BM25 idf with +1 smoothing so it is always positive.
        return math.log(1 + (n - df + 0.5) / (df + 0.5))

    def score(self, query_tokens: list[str], doc_idx: int) -> float:
        if not self._docs:
            return 0.0
        tf = self._tf[doc_idx]
        dl = self._doc_len[doc_idx] or 1
        score = 0.0
        for term in query_tokens:
            f = tf.get(term, 0)
            if not f:
                continue
            idf = self._idf(term)
            denom = f + self.k1 * (1 - self.b + self.b * dl / (self._avgdl or 1))
            score += idf * (f * (self.k1 + 1)) / denom
        return score

    def search(self, query: str, k: int = 5) -> list[tuple[int, float]]:
        """Return up to ``k`` ``(doc_idx, score)`` pairs, best first, score > 0."""
        q = tokenize(query)
        scored = [(i, self.score(q, i)) for i in range(len(self._docs))]
        scored = [(i, s) for i, s in scored if s > 0.0]
        scored.sort(key=lambda t: t[1], reverse=True)
        return scored[:k]

    def __len__(self) -> int:
        return len(self._docs)


__all__ = ["BM25Index", "tokenize"]
