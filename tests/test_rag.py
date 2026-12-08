"""RAG knowledge base: chunking, BM25 retrieval, planner augmentation."""
from __future__ import annotations

from pentagent.rag import BM25Index, Chunk, KnowledgeBase, chunk_markdown, tokenize


def test_tokenize_keeps_hyphenated_terms():
    assert tokenize("Missing X-Frame-Options header!") == ["missing", "x-frame-options", "header"]


def test_chunk_markdown_splits_on_headings():
    md = "# Title\npreamble text that is long enough to keep around\n" \
         "## SQL injection\nTry a quote and look for an error in the response.\n" \
         "## XSS\nReflect a marker into the page and confirm it executes."
    chunks = chunk_markdown("doc", md)
    headings = {c.heading for c in chunks}
    assert "SQL injection" in headings and "XSS" in headings
    sqli = next(c for c in chunks if c.heading == "SQL injection")
    assert sqli.source == "doc"
    assert "quote" in sqli.text


def test_chunk_markdown_drops_tiny_sections():
    chunks = chunk_markdown("doc", "## x\nhi")  # below _MIN_CHUNK_CHARS
    assert chunks == []


def test_bm25_ranks_relevant_doc_first():
    idx = BM25Index()
    idx.add(tokenize("sql injection union select database error based"))
    idx.add(tokenize("cross site scripting reflected payload script tag"))
    idx.add(tokenize("server side request forgery metadata internal"))
    hits = idx.search("sql injection error", k=3)
    assert hits and hits[0][0] == 0
    assert hits[0][1] > 0


def test_bm25_empty_query_or_index():
    assert BM25Index().search("anything") == []
    idx = BM25Index()
    idx.add(tokenize("hello world"))
    assert idx.search("zzz-not-present") == []


def _kb():
    kb = KnowledgeBase()
    kb.add_markdown("skill:web", "## SQL injection\nSend a single quote; look for a database error.\n"
                                 "## Open redirect\nShow Location points to attacker host.")
    kb.add_markdown("skill:recon", "## Subdomain enumeration\nUse subfinder and amass to find hosts.")
    return kb


def test_kb_retrieve_returns_relevant_chunk():
    kb = _kb()
    hits = kb.retrieve("database error sql quote", k=2)
    assert hits
    assert hits[0][0].heading == "SQL injection"


def test_kb_heading_weighting_beats_passing_mention():
    kb = KnowledgeBase()
    kb.add_markdown("a", "## SSRF basics\nServer side request forgery against the metadata endpoint.")
    kb.add_markdown("b", "## Logging\nWe once mentioned ssrf in passing but this is about log files and rotation.")
    hits = kb.retrieve("ssrf", k=2)
    assert hits[0][0].source == "a"


def test_kb_context_for_is_char_budgeted():
    kb = _kb()
    ctx = kb.context_for("sql injection", k=3, max_chars=60)
    assert ctx and len(ctx) <= 200  # at least one chunk, budget roughly honoured
    assert "[skill:web]" in ctx


def test_kb_add_dir(tmp_path):
    (tmp_path / "a.md").write_text("## Note\nThis is a reference note about JWT none-algorithm attacks.")
    (tmp_path / "ignore.txt").write_text("not markdown")
    kb = KnowledgeBase()
    n = kb.add_dir(tmp_path)
    assert n == 1
    assert kb.retrieve("jwt none algorithm", k=1)


def test_kb_default_indexes_skill_library():
    kb = KnowledgeBase.default()
    assert len(kb) > 0
    # the packaged web-exploitation playbook should be retrievable
    hits = kb.retrieve("sql injection payload", k=5)
    assert hits


def test_planner_system_prompt_injects_kb_when_set():
    from pentagent.strategy.planner import LLMPlanner

    kb = _kb()
    planner = LLMPlanner(llm=None, kb=kb)
    prompt = planner._system_prompt(None, query="sql injection database error")
    assert "RELEVANT KNOWLEDGE" in prompt
    assert "SQL injection" in prompt


def test_planner_system_prompt_unchanged_without_kb():
    from pentagent.strategy.planner import LLMPlanner
    from pentagent.prompts.templates import SYSTEM_PROMPT

    planner = LLMPlanner(llm=None)
    assert planner._system_prompt(None) == SYSTEM_PROMPT
