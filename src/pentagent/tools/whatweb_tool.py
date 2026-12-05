"""whatweb wrapper — web technology fingerprinting.

Params:
  - url: str (required)
  - aggression: int  — whatweb -a level 1..4 (default 1 = passive/stealthy)
  - flags: list[str]
"""
from __future__ import annotations

from typing import Any

from .base import Tool, ToolSpec
from .registry import register_tool


@register_tool
class WhatwebTool(Tool):
    spec = ToolSpec(
        name="whatweb",
        binary="whatweb",
        supports_modes=("safe", "aggressive"),
        category="web-fingerprint",
    )

    def build_argv(self, params: dict[str, Any]) -> list[str]:
        url = params.get("url") or params.get("target")
        if not url:
            raise ValueError("whatweb requires `url`")
        argv = [
            "--log-json=-",            # JSON to stdout
            "--no-errors",
            "-a", str(int(params.get("aggression", 1))),
        ]
        argv.extend(params.get("flags") or [])
        argv.append(str(url))
        return argv

    def targets(self, params: dict[str, Any]) -> list[str]:
        u = params.get("url") or params.get("target")
        return [u] if u else []
