"""LLM failover chain: FailoverClient + config chain_for + build_client."""
from __future__ import annotations

import pytest

from pentagent.config import LLMConfig, LLMProviderConfig
from pentagent.llm import FailoverClient, LLMError, build_client, is_content_policy_refusal
from pentagent.llm.base import LLMMessage, LLMResponse


class _Stub:
    def __init__(self, name, *, fail=None):
        self.provider = name
        self.model = f"{name}-1"
        self._fail = fail  # None, or an Exception to raise
        self.calls = 0

    def chat(self, messages, *, temperature=0.2, max_tokens=None, expect_json=False):
        self.calls += 1
        if self._fail is not None:
            raise self._fail
        return LLMResponse(text="ok", model=self.model, provider=self.provider)


def test_first_member_answers_and_shortcircuits():
    a, b = _Stub("a"), _Stub("b")
    fc = FailoverClient([a, b])
    resp = fc.chat([LLMMessage("user", "hi")])
    assert resp.provider == "a"
    assert a.calls == 1 and b.calls == 0


def test_fails_over_to_next_on_error():
    a = _Stub("a", fail=LLMError("boom"))
    b = _Stub("b")
    fc = FailoverClient([a, b])
    resp = fc.chat([LLMMessage("user", "hi")])
    assert resp.provider == "b"
    assert a.calls == 1 and b.calls == 1
    # identity updates to the member that answered
    assert fc.provider == "b" and fc.model == "b-1"


def test_fails_over_on_content_policy_refusal():
    a = _Stub("a", fail=Exception("Error code: 400 cyber_policy: declined"))
    b = _Stub("b")
    resp = FailoverClient([a, b]).chat([LLMMessage("user", "hi")])
    assert resp.provider == "b"


def test_all_fail_raises_aggregate():
    a = _Stub("a", fail=LLMError("x"))
    b = _Stub("b", fail=LLMError("y"))
    fc = FailoverClient([a, b])
    with pytest.raises(LLMError) as ei:
        fc.chat([LLMMessage("user", "hi")])
    assert "all LLM providers failed" in str(ei.value)


def test_empty_chain_rejected():
    with pytest.raises(LLMError):
        FailoverClient([])


def test_is_content_policy_refusal():
    assert is_content_policy_refusal(Exception("blocked by content_filter"))
    assert is_content_policy_refusal(Exception("OpenAI cyber_policy"))
    assert not is_content_policy_refusal(Exception("connection reset"))


# --------------------------------------------------------------- config
def _cfg(**kw):
    providers = {
        "anthropic": LLMProviderConfig(model="claude", api_key_env="ANTHROPIC_API_KEY"),
        "openai": LLMProviderConfig(model="gpt", api_key_env="OPENAI_API_KEY"),
        "local": LLMProviderConfig(model="llama", base_url="http://127.0.0.1:11434/v1"),
    }
    return LLMConfig(providers=providers, **kw)


def test_chain_for_single_when_no_fallback():
    cfg = _cfg(default="anthropic")
    assert cfg.chain_for("planner") == ["anthropic"]


def test_chain_for_dedupes_and_filters_unknown():
    cfg = _cfg(default="anthropic", fallback=["openai", "anthropic", "ghost"])
    # primary anthropic, then openai; duplicate anthropic and unknown ghost dropped
    assert cfg.chain_for("planner") == ["anthropic", "openai"]


def test_chain_for_per_role_overrides_default():
    cfg = _cfg(default="anthropic", fallback=["openai"],
               fallbacks={"analyst": ["local"]})
    assert cfg.chain_for("analyst") == ["anthropic", "local"]
    assert cfg.chain_for("planner") == ["anthropic", "openai"]


def test_build_client_returns_failover_when_keys_present(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "x")
    monkeypatch.setenv("OPENAI_API_KEY", "y")
    cfg = _cfg(default="anthropic", fallback=["local"])  # local needs no key
    client = build_client("planner", cfg)
    assert isinstance(client, FailoverClient)
    assert [m.provider for m in client.members] == ["anthropic", "local"]


def test_build_client_skips_unbuildable_members(monkeypatch):
    # No OPENAI key → openai member can't build; chain degrades to just local.
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    cfg = _cfg(default="local", fallback=["openai"])
    client = build_client("planner", cfg)
    # only local built → single client, not a FailoverClient
    assert not isinstance(client, FailoverClient)
    assert client.provider == "local"
