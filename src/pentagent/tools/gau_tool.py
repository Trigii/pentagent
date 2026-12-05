"""gau (getallurls) wrapper — known URLs from AlienVault OTX, Wayback, CommonCrawl.

Passive, like waybackurls, but aggregates more sources. One URL per line.

Params:
  - domain: str (required)
  - flags:  list[str]
"""
from __future__ import annotations

from typing import Any

from .base import Tool, ToolSpec
from .registry import register_tool


@register_tool
class GauTool(Tool):
    spec = ToolSpec(
        name="gau",
        binary="gau",
        supports_modes=("safe", "aggressive"),
        category="recon-passive",
    )

    def build_argv(self, params: dict[str, Any]) -> list[str]:
        domain = params.get("domain") or params.get("target")
        if not domain:
            raise ValueError("gau requires `domain`")
        argv = ["--threads", str(int(params.get("threads", 5)))]
        if params.get("subs", True):
            argv.append("--subs")
        argv.extend(params.get("flags") or [])
        argv.append(str(domain))
        return argv

    def targets(self, params: dict[str, Any]) -> list[str]:
        d = params.get("domain") or params.get("target")
        return [d] if d else []
