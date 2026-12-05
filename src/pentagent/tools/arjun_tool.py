"""arjun wrapper — HTTP parameter discovery.

Finds hidden query/body parameters an endpoint accepts — the raw material for
parameter-level vulnerability testing. Active but low-impact (it sends benign
requests), so it's enum-grade, not exploitation.

Params:
  - url: str (required)
  - method: str   — GET|POST (default GET)
  - flags: list[str]
"""
from __future__ import annotations

from typing import Any

from .base import Tool, ToolSpec
from .registry import register_tool


@register_tool
class ArjunTool(Tool):
    spec = ToolSpec(
        name="arjun",
        binary="arjun",
        supports_modes=("safe", "aggressive"),
        category="param-discovery",
    )

    def build_argv(self, params: dict[str, Any]) -> list[str]:
        url = params.get("url") or params.get("target")
        if not url:
            raise ValueError("arjun requires `url`")
        argv = ["-u", str(url), "-oJ", "/dev/stdout", "--disable-redirects"]
        method = str(params.get("method", "GET")).upper()
        if method in ("GET", "POST", "JSON", "XML"):
            argv.extend(["-m", method])
        if wordlist := params.get("wordlist"):
            argv.extend(["-w", str(wordlist)])
        if chunk := params.get("chunk"):
            argv.extend(["-c", str(int(chunk))])
        if delay := params.get("delay"):
            argv.extend(["-d", str(delay)])
        if params.get("stable"):
            argv.append("--stable")
        argv.extend(params.get("flags") or [])
        return argv

    def targets(self, params: dict[str, Any]) -> list[str]:
        u = params.get("url") or params.get("target")
        return [u] if u else []
