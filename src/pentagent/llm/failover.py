"""Ordered multi-provider LLM client with failover.

ARTEX rotates an ordered chain of LLM profiles and fails over to the next when
one errors or refuses on content-policy grounds (e.g. OpenAI's offensive-
security `cyber_policy`). pentagent routed a single provider per role; this adds
the same resilience as an opt-in chain.

:class:`FailoverClient` wraps an ordered list of :class:`LLMClient` members and
tries them in turn: the first that answers wins; any member that raises (a
transport error, a rate-limit, or a provider content/safety refusal) is skipped
and the next is tried. If every member fails, the last error is raised.
"""
from __future__ import annotations

from .base import LLMClient, LLMError, LLMMessage, LLMResponse
from ..logging_setup import get_logger

logger = get_logger(__name__)

# Provider content/safety refusal markers (mirrors ARTEX). A refusal from one
# model is a good reason to try a different one.
_REFUSAL_MARKERS = (
    "cyber_policy",             # OpenAI offensive-security refusal
    "content_policy_violation", # OpenAI moderation refusal
    "invalid_prompt",           # OpenAI flagged-prompt refusal
    "content_filter",           # Azure OpenAI content filter
    "responsibleaipolicy",      # Azure
    "safety",                   # generic (Gemini safety_settings etc.)
)


def is_content_policy_refusal(err: Exception) -> bool:
    """Whether an error looks like a provider content/safety refusal."""
    msg = str(err).lower()
    return any(marker in msg for marker in _REFUSAL_MARKERS)


class FailoverClient:
    """An :class:`LLMClient` that fails over across an ordered chain."""

    def __init__(self, members: list[LLMClient]) -> None:
        if not members:
            raise LLMError("FailoverClient needs at least one member")
        self._members = list(members)
        # Advertise the primary member's identity; `chat` updates these to the
        # member that actually answered.
        self.provider = members[0].provider
        self.model = members[0].model

    @property
    def members(self) -> list[LLMClient]:
        return list(self._members)

    def chat(
        self,
        messages: list[LLMMessage],
        *,
        temperature: float = 0.2,
        max_tokens: int | None = None,
        expect_json: bool = False,
    ) -> LLMResponse:
        errors: list[str] = []
        last_exc: Exception | None = None
        for i, member in enumerate(self._members):
            try:
                resp = member.chat(
                    messages,
                    temperature=temperature,
                    max_tokens=max_tokens,
                    expect_json=expect_json,
                )
                if i > 0:
                    logger.info(
                        f"[yellow]llm failover[/yellow] answered by member #{i} "
                        f"({member.provider}/{member.model}) after {i} failure(s)"
                    )
                self.provider = member.provider
                self.model = member.model
                return resp
            except Exception as e:  # noqa: BLE001 — any member failure → try next
                kind = "refusal" if is_content_policy_refusal(e) else "error"
                logger.warning(
                    f"[yellow]llm member #{i} ({member.provider}/{member.model}) "
                    f"{kind}: {str(e)[:160]}[/yellow]"
                )
                errors.append(f"{member.provider}/{member.model}: {e}")
                last_exc = e
        raise LLMError(
            "all LLM providers failed:\n  " + "\n  ".join(errors)
        ) from last_exc


__all__ = ["FailoverClient", "is_content_policy_refusal"]
