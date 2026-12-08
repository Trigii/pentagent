"""dalfox wrapper — dedicated XSS scanning.

dalfox actively probes a URL/parameter for reflected, stored and DOM XSS and
reports a verified PoC when one triggers. Active injection, so it is gated on
aggressive mode (like sqlmap). Prefer running it against a specific endpoint +
parameter once recon/arjun has found a reflection worth testing.

Params:
  - url: str (required)       — target URL (may include the parameter to test)
  - method: str               — GET|POST (default GET)
  - data: str                 — POST body for method=POST
  - cookie: str               — session cookie
  - headers: list[str]        — extra "Name: Value" headers (auth injects these)
  - param: str                — restrict testing to this parameter
  - blind: str                — blind-XSS callback URL (-b)
  - worker: int               — concurrent workers (default 10)
  - delay: int                — ms delay between requests
  - flags: list[str]
"""
from __future__ import annotations

from typing import Any

from .base import Mode, Tool, ToolSpec
from .registry import register_tool


@register_tool
class DalfoxTool(Tool):
    spec = ToolSpec(
        name="dalfox",
        binary="dalfox",
        supports_modes=("aggressive",),
        category="exploitation",
    )

    def build_argv(self, params: dict[str, Any]) -> list[str]:
        url = params.get("url") or params.get("target")
        if not url:
            raise ValueError("dalfox requires `url`")
        # `url` mode scans a single URL; machine-readable output on stdout.
        argv: list[str] = ["url", str(url), "--format", "jsonl", "--silence", "--no-color"]
        method = str(params.get("method", "GET")).upper()
        if method and method != "GET":
            argv.extend(["-X", method])
        if data := params.get("data"):
            argv.extend(["-d", str(data)])
        if cookie := params.get("cookie"):
            argv.extend(["-C", str(cookie)])
        for h in params.get("headers") or []:
            argv.extend(["-H", str(h)])
        if param := params.get("param"):
            argv.extend(["-p", str(param)])
        if blind := params.get("blind"):
            argv.extend(["-b", str(blind)])
        if worker := params.get("worker"):
            argv.extend(["-w", str(int(worker))])
        if delay := params.get("delay"):
            argv.extend(["--delay", str(int(delay))])
        argv.extend(params.get("flags") or [])
        return argv

    def targets(self, params: dict[str, Any]) -> list[str]:
        u = params.get("url") or params.get("target")
        return [u] if u else []

    def mode_required(self, params: dict[str, Any]) -> Mode:
        return "aggressive"
