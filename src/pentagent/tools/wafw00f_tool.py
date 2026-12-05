"""wafw00f wrapper — detect and fingerprint a Web Application Firewall.

Knowing the WAF changes payload strategy and the meaning of 403s, so this
runs early in enumeration.

Params:
  - url: str (required)
  - flags: list[str]
"""
from __future__ import annotations

from typing import Any

from .base import Tool, ToolSpec
from .registry import register_tool


@register_tool
class Wafw00fTool(Tool):
    spec = ToolSpec(
        name="wafw00f",
        binary="wafw00f",
        supports_modes=("safe", "aggressive"),
        category="web-fingerprint",
    )

    def build_argv(self, params: dict[str, Any]) -> list[str]:
        url = params.get("url") or params.get("target")
        if not url:
            raise ValueError("wafw00f requires `url`")
        argv = ["-a", "-o", "-", "-f", "json"]   # test all, JSON to stdout
        argv.extend(params.get("flags") or [])
        argv.append(str(url))
        return argv

    def targets(self, params: dict[str, Any]) -> list[str]:
        u = params.get("url") or params.get("target")
        return [u] if u else []
