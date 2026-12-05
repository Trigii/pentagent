"""testssl.sh wrapper — TLS/SSL configuration and vulnerability audit.

Params:
  - url: str (required) — host[:port] or URL
  - flags: list[str]
  - severity: str — minimum severity to emit (default LOW)
"""
from __future__ import annotations

from typing import Any

from .base import Tool, ToolSpec
from .registry import register_tool


@register_tool
class TestsslTool(Tool):
    spec = ToolSpec(
        name="testssl",
        binary="testssl.sh",
        supports_modes=("safe", "aggressive"),
        category="tls-audit",
    )

    def build_argv(self, params: dict[str, Any]) -> list[str]:
        url = params.get("url") or params.get("target") or params.get("host")
        if not url:
            raise ValueError("testssl requires `url`")
        argv = [
            "--jsonfile-pretty", "-",     # JSON to stdout
            "--warnings", "batch",
            "--severity", str(params.get("severity", "LOW")),
            "--quiet",
        ]
        if params.get("fast", True):
            argv.append("--fast")
        argv.extend(params.get("flags") or [])
        argv.append(str(url))
        return argv

    def targets(self, params: dict[str, Any]) -> list[str]:
        u = params.get("url") or params.get("target") or params.get("host")
        return [u] if u else []
