"""dnsx wrapper — resolve hostnames, keep the live ones.

Params:
  - hosts: list[str] | str (required) — hostnames to resolve
  - flags: list[str]
"""
from __future__ import annotations

from typing import Any

from .base import Tool, ToolSpec
from .registry import register_tool


@register_tool
class DnsxTool(Tool):
    spec = ToolSpec(
        name="dnsx",
        binary="dnsx",
        supports_modes=("safe", "aggressive"),
        category="recon-passive",
    )

    def build_argv(self, params: dict[str, Any]) -> list[str]:
        hosts = params.get("hosts") or params.get("host") or params.get("domain")
        if isinstance(hosts, str):
            hosts = [hosts]
        if not hosts:
            raise ValueError("dnsx requires `hosts`")
        argv = ["-silent", "-a", "-resp", "-json"]
        argv.extend(params.get("flags") or [])
        # dnsx reads targets from stdin; the executor passes argv only, so use -d
        # for a single domain and fall back to repeated -d entries otherwise.
        for h in hosts:
            argv.extend(["-d", str(h)])
        return argv

    def targets(self, params: dict[str, Any]) -> list[str]:
        hosts = params.get("hosts") or params.get("host") or params.get("domain")
        if isinstance(hosts, str):
            return [hosts]
        return list(hosts or [])
