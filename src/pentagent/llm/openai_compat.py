"""OpenAI-compatible providers — DeepSeek and other drop-in chat suites.

Many capable low-cost or free model suites speak the exact OpenAI
``chat.completions`` protocol at a different ``base_url``: DeepSeek, OpenRouter
(an aggregator with a whole catalogue of ``:free`` models), Groq, Together,
Fireworks, Mistral and xAI. Rather than a bespoke client class per vendor,
this is one client plus a small preset registry that fills in the base URL,
the conventional API-key environment variable, and a sensible default model —
so a provider entry in config can be as little as the preset name with an
empty body, and the agent can run its LLM-driven planning/analysis on a free
model instead of only Anthropic or OpenAI.

A preset only supplies defaults; every field (``base_url``, ``api_key_env``,
``model``) can still be overridden per provider in config, and the generic
``openai_compat`` name takes a fully hand-specified endpoint with no preset.
The client is deliberately the robust variant: when a provider does not
implement ``response_format={"type":"json_object"}`` it retries with a plain
prompt nudge, so JSON-expecting callers keep working across vendors.
"""
from __future__ import annotations

import os
from dataclasses import dataclass

from ..config import LLMProviderConfig
from .base import LLMError, LLMMessage, LLMResponse, _api_key


@dataclass(frozen=True)
class ProviderPreset:
    """Defaults for one OpenAI-compatible vendor."""

    label: str
    base_url: str
    api_key_env: str
    default_model: str
    note: str = ""


# Known OpenAI-compatible suites. Models are chosen as a good free/low-cost
# default; override `model` in config to pick another. These are endpoints and
# env-var conventions, not secrets.
PROVIDER_PRESETS: dict[str, ProviderPreset] = {
    "deepseek": ProviderPreset(
        "deepseek", "https://api.deepseek.com", "DEEPSEEK_API_KEY",
        "deepseek-chat",
        "very low cost; use deepseek-reasoner for harder planning",
    ),
    "openrouter": ProviderPreset(
        "openrouter", "https://openrouter.ai/api/v1", "OPENROUTER_API_KEY",
        "deepseek/deepseek-chat",
        "aggregator; many models are free (try '…:free' model ids)",
    ),
    "groq": ProviderPreset(
        "groq", "https://api.groq.com/openai/v1", "GROQ_API_KEY",
        "llama-3.3-70b-versatile",
        "generous free tier, extremely fast",
    ),
    "together": ProviderPreset(
        "together", "https://api.together.xyz/v1", "TOGETHER_API_KEY",
        "meta-llama/Llama-3.3-70B-Instruct-Turbo-Free",
        "has free '…-Free' model ids",
    ),
    "fireworks": ProviderPreset(
        "fireworks", "https://api.fireworks.ai/inference/v1", "FIREWORKS_API_KEY",
        "accounts/fireworks/models/llama-v3p3-70b-instruct",
    ),
    "mistral": ProviderPreset(
        "mistral", "https://api.mistral.ai/v1", "MISTRAL_API_KEY",
        "mistral-small-latest",
        "mistral-small is free-tier friendly",
    ),
    "xai": ProviderPreset(
        "xai", "https://api.x.ai/v1", "XAI_API_KEY", "grok-2-latest",
    ),
}


def is_openai_compatible(provider_name: str) -> bool:
    """Whether a provider name is served by :class:`OpenAICompatClient`."""
    return provider_name == "openai_compat" or provider_name in PROVIDER_PRESETS


class OpenAICompatClient:
    """A chat.completions client for any OpenAI-compatible endpoint.

    Resolution order for each setting: explicit config value, then the named
    preset's default. ``provider`` is set to the configured name (e.g.
    ``"deepseek"``) so logs and the failover chain identify the real backend.
    """

    def __init__(self, provider_name: str, cfg: LLMProviderConfig) -> None:
        try:
            from openai import OpenAI
        except ImportError as e:  # pragma: no cover
            raise LLMError("openai package not installed; pip install openai") from e

        preset = PROVIDER_PRESETS.get(provider_name)
        base_url = cfg.base_url or (preset.base_url if preset else None)
        if not base_url:
            raise LLMError(
                f"provider {provider_name!r} needs a base_url "
                "(no preset for it, and none configured)"
            )
        api_key_env = cfg.api_key_env or (preset.api_key_env if preset else None)
        model = cfg.model or (preset.default_model if preset else "")
        if not model:
            raise LLMError(f"provider {provider_name!r} needs a model (none configured, no preset default)")

        api_key = _api_key(api_key_env)
        if not api_key:
            # Surfaced as LLMError so build_client skips this member and the
            # failover chain degrades gracefully instead of crashing.
            raise LLMError(
                f"API key for provider {provider_name!r} not in env var {api_key_env!r}"
            )

        self.provider = provider_name
        self.model = model
        self._client = OpenAI(api_key=api_key, base_url=base_url)
        self._max_tokens = cfg.max_tokens

    def chat(
        self,
        messages: list[LLMMessage],
        *,
        temperature: float = 0.2,
        max_tokens: int | None = None,
        expect_json: bool = False,
    ) -> LLMResponse:
        payload_messages = [{"role": m.role, "content": m.content} for m in messages]
        kwargs: dict = {
            "model": self.model,
            "messages": payload_messages,
            "temperature": temperature,
            "max_tokens": max_tokens or self._max_tokens,
        }
        if expect_json:
            # Not every OpenAI-compatible vendor implements response_format;
            # try it, and on any error retry with a plain JSON-only nudge.
            try:
                resp = self._client.chat.completions.create(
                    **kwargs, response_format={"type": "json_object"}
                )
            except Exception:
                nudged = payload_messages + [
                    {"role": "user", "content": "Respond with valid JSON only, no prose."}
                ]
                resp = self._client.chat.completions.create(
                    **{**kwargs, "messages": nudged}
                )
        else:
            resp = self._client.chat.completions.create(**kwargs)

        choice = resp.choices[0]
        text = choice.message.content or ""
        usage = getattr(resp, "usage", None)
        return LLMResponse(
            text=text,
            model=self.model,
            provider=self.provider,
            input_tokens=getattr(usage, "prompt_tokens", 0) if usage else 0,
            output_tokens=getattr(usage, "completion_tokens", 0) if usage else 0,
            raw=resp,
        )


__all__ = ["OpenAICompatClient", "ProviderPreset", "PROVIDER_PRESETS", "is_openai_compatible"]
