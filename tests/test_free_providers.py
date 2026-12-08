"""DeepSeek and other OpenAI-compatible free/low-cost providers.

Covers preset resolution, config.model now being optional (preset default
fills it), the build_client factory routing to OpenAICompatClient, graceful
chain degradation when a key is missing, and the robust chat() JSON fallback.
No network calls — the OpenAI SDK constructs without contacting the server,
and chat() is exercised with a fake injected client.
"""
from __future__ import annotations

import pytest

from pentagent.config import LLMConfig, LLMProviderConfig
from pentagent.llm import (
    FailoverClient,
    LLMError,
    PROVIDER_PRESETS,
    build_client,
    is_openai_compatible,
)
from pentagent.llm.base import LLMMessage
from pentagent.llm.openai_compat import OpenAICompatClient


def _cfg(providers: dict, **kw) -> LLMConfig:
    return LLMConfig(providers=providers, **kw)


# --------------------------------------------------------------- presets
def test_deepseek_is_a_known_preset():
    assert is_openai_compatible("deepseek")
    p = PROVIDER_PRESETS["deepseek"]
    assert p.base_url == "https://api.deepseek.com"
    assert p.api_key_env == "DEEPSEEK_API_KEY"
    assert p.default_model == "deepseek-chat"


def test_generic_openai_compat_name_is_recognised():
    assert is_openai_compatible("openai_compat")
    assert not is_openai_compatible("anthropic")
    assert not is_openai_compatible("totally-unknown")


def test_preset_fills_model_and_base_url(monkeypatch):
    monkeypatch.setenv("DEEPSEEK_API_KEY", "sk-test")
    client = OpenAICompatClient("deepseek", LLMProviderConfig())  # empty body
    assert client.provider == "deepseek"
    assert client.model == "deepseek-chat"
    assert str(client._client.base_url).startswith("https://api.deepseek.com")


def test_config_model_override_wins(monkeypatch):
    monkeypatch.setenv("DEEPSEEK_API_KEY", "sk-test")
    client = OpenAICompatClient("deepseek", LLMProviderConfig(model="deepseek-reasoner"))
    assert client.model == "deepseek-reasoner"


def test_missing_key_raises_llmerror(monkeypatch):
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    with pytest.raises(LLMError):
        OpenAICompatClient("deepseek", LLMProviderConfig())


def test_generic_compat_requires_base_url(monkeypatch):
    monkeypatch.setenv("MY_KEY", "x")
    with pytest.raises(LLMError):
        OpenAICompatClient("openai_compat", LLMProviderConfig(model="m", api_key_env="MY_KEY"))


def test_generic_compat_with_full_config(monkeypatch):
    monkeypatch.setenv("MY_KEY", "x")
    client = OpenAICompatClient(
        "openai_compat",
        LLMProviderConfig(model="m", api_key_env="MY_KEY", base_url="https://api.example.com/v1"),
    )
    assert client.provider == "openai_compat" and client.model == "m"


# --------------------------------------------------------------- factory
def test_build_client_routes_to_deepseek(monkeypatch):
    monkeypatch.setenv("DEEPSEEK_API_KEY", "sk-test")
    cfg = _cfg({"deepseek": LLMProviderConfig()}, default="deepseek")
    client = build_client("planner", cfg)
    assert client.provider == "deepseek"


def test_deepseek_as_failover_after_anthropic(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "a")
    monkeypatch.setenv("DEEPSEEK_API_KEY", "d")
    cfg = _cfg(
        {
            "anthropic": LLMProviderConfig(model="claude", api_key_env="ANTHROPIC_API_KEY"),
            "deepseek": LLMProviderConfig(),
        },
        default="anthropic",
        fallback=["deepseek"],
    )
    client = build_client("planner", cfg)
    assert isinstance(client, FailoverClient)
    assert [m.provider for m in client.members] == ["anthropic", "deepseek"]


def test_chain_degrades_when_deepseek_key_missing(monkeypatch):
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    cfg = _cfg(
        {
            "local": LLMProviderConfig(model="llama", base_url="http://127.0.0.1:11434/v1"),
            "deepseek": LLMProviderConfig(),
        },
        default="local",
        fallback=["deepseek"],
    )
    client = build_client("planner", cfg)
    # deepseek couldn't build (no key) → single local client, not a chain
    assert not isinstance(client, FailoverClient)
    assert client.provider == "local"


# --------------------------------------------------------------- chat()
class _FakeCompletions:
    def __init__(self, calls):
        self._calls = calls

    def create(self, **kwargs):
        self._calls.append(kwargs)
        if "response_format" in kwargs and len(self._calls) == 1:
            raise RuntimeError("response_format not supported here")

        class _Msg:
            content = '{"ok": true}'

        class _Choice:
            message = _Msg()

        class _Resp:
            choices = [_Choice()]
            usage = type("U", (), {"prompt_tokens": 3, "completion_tokens": 5})()

        return _Resp()


def _fake_client(monkeypatch):
    monkeypatch.setenv("DEEPSEEK_API_KEY", "sk-test")
    client = OpenAICompatClient("deepseek", LLMProviderConfig())
    calls: list[dict] = []
    client._client = type("C", (), {"chat": type("Ch", (), {"completions": _FakeCompletions(calls)})()})()
    return client, calls


def test_chat_json_fallback_retries_without_response_format(monkeypatch):
    client, calls = _fake_client(monkeypatch)
    resp = client.chat([LLMMessage("user", "hi")], expect_json=True)
    assert resp.json() == {"ok": True}
    # first attempt used response_format and failed; retry dropped it and added a nudge
    assert "response_format" in calls[0]
    assert "response_format" not in calls[1]
    assert calls[1]["messages"][-1]["content"].startswith("Respond with valid JSON only")
    assert resp.provider == "deepseek" and resp.output_tokens == 5
