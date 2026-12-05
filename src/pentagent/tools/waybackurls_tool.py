"""waybackurls wrapper — historical URLs for a domain from the Wayback Machine.

Passive: it queries a public archive, not the target. One URL per line on
stdout.

Params:
  - domain: str (required)
  - flags:  list[str]
"""
from __future__ import annotations

from typing import Any

from .base import Tool, ToolSpec
from .registry import register_tool


@register_tool
class WaybackurlsTool(Tool):
    spec = ToolSpec(
        name="waybackurls",
        binary="waybackurls",
        supports_modes=("safe", "aggressive"),
        requires_target_in_scope=True,
        category="recon-passive",
    )

    def build_argv(self, params: dict[str, Any]) -> list[str]:
        domain = params.get("domain") or params.get("target")
        if not domain:
            raise ValueError("waybackurls requires `domain`")
        argv: list[str] = []
        if params.get("no_subs"):
            argv.append("-no-subs")
        argv.extend(params.get("flags") or [])
        argv.append(str(domain))
        return argv

    def targets(self, params: dict[str, Any]) -> list[str]:
        d = params.get("domain") or params.get("target")
        return [d] if d else []
