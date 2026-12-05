"""naabu wrapper — fast SYN/CONNECT port sweep (projectdiscovery).

A quick port sweep to feed nmap targeted service detection — cheaper than a
full nmap when you only need "which ports are open".

Params:
  - host: str (required) — host or IP
  - ports: str           — e.g. "top-1000" or "80,443,8080" (default top-1000)
  - flags: list[str]
"""
from __future__ import annotations

from typing import Any

from .base import Tool, ToolSpec
from .registry import register_tool


@register_tool
class NaabuTool(Tool):
    spec = ToolSpec(
        name="naabu",
        binary="naabu",
        supports_modes=("safe", "aggressive"),
        category="port-scan",
    )

    def build_argv(self, params: dict[str, Any]) -> list[str]:
        host = params.get("host") or params.get("target") or params.get("ip")
        if not host:
            raise ValueError("naabu requires `host`")
        argv = ["-silent", "-json", "-host", str(host)]
        ports = params.get("ports")
        if ports in (None, "", "top-1000"):
            argv.extend(["-top-ports", "1000"])
        elif ports == "full":
            argv.append("-p-")
        else:
            argv.extend(["-p", str(ports)])
        if rate := params.get("rate"):
            argv.extend(["-rate", str(int(rate))])
        argv.extend(params.get("flags") or [])
        return argv

    def targets(self, params: dict[str, Any]) -> list[str]:
        h = params.get("host") or params.get("target") or params.get("ip")
        return [h] if h else []
