"""jscrawl — a JS-rendering crawler (headless Chromium via Playwright/Node).

Renders single-page apps and JS-built navigation that katana/ffuf miss, and
captures the XHR/fetch endpoints a page actually calls. Runs the bundled
``scripts/js_crawl.js`` under Node; `binary` is ``node`` so the executor's
PATH check and argv assembly work unchanged.

Params:
  - url: str (required)
  - depth: int         — crawl depth (default 2)
  - max_pages: int     — page cap (default 40)
  - timeout_ms: int    — per-page nav timeout (default 15000)
  - headers: list[str] — "Name: Value" entries (auth adds these)
  - flags: list[str]
"""
from __future__ import annotations

from importlib.resources import files
from typing import Any

from .base import Tool, ToolSpec
from .registry import register_tool


def _script_path() -> str:
    return str(files("pentagent.tools").joinpath("scripts", "js_crawl.js"))


@register_tool
class JsCrawlTool(Tool):
    spec = ToolSpec(
        name="jscrawl",
        binary="node",
        supports_modes=("safe", "aggressive"),
        category="web-crawl",
    )

    def build_argv(self, params: dict[str, Any]) -> list[str]:
        url = params.get("url") or params.get("target")
        if not url:
            raise ValueError("jscrawl requires `url`")
        argv = [
            _script_path(), str(url),
            "--depth", str(int(params.get("depth", 2))),
            "--max-pages", str(int(params.get("max_pages", 40))),
            "--timeout", str(int(params.get("timeout_ms", 15000))),
        ]
        for h in params.get("headers") or []:
            argv.extend(["--header", str(h)])
        argv.extend(params.get("flags") or [])
        return argv

    def targets(self, params: dict[str, Any]) -> list[str]:
        u = params.get("url") or params.get("target")
        return [u] if u else []
