"""hydra wrapper — online credential (login) brute-forcing.

Aggressive and noisy: always gated on aggressive mode and explicit per-target
opt-in (like sqlmap). Throttle hard; only run against a login surface that
scope authorizes.

Params:
  - target: str (required)   — host or IP
  - service: str (required)  — e.g. ssh, ftp, http-post-form, http-get
  - userlist / username: str
  - passlist / password: str
  - form: str                — for http-*-form modules
  - port: int
  - tasks: int               — parallel tasks (default 4, keep low)
  - flags: list[str]
"""
from __future__ import annotations

from typing import Any

from .base import Mode, Tool, ToolSpec
from .registry import register_tool


@register_tool
class HydraTool(Tool):
    spec = ToolSpec(
        name="hydra",
        binary="hydra",
        supports_modes=("aggressive",),
        category="exploitation",
    )

    def build_argv(self, params: dict[str, Any]) -> list[str]:
        target = params.get("target") or params.get("host")
        service = params.get("service")
        if not target or not service:
            raise ValueError("hydra requires `target` and `service`")
        argv: list[str] = []
        if user := params.get("username"):
            argv.extend(["-l", str(user)])
        elif ulist := params.get("userlist"):
            argv.extend(["-L", str(ulist)])
        if pw := params.get("password"):
            argv.extend(["-p", str(pw)])
        elif plist := params.get("passlist"):
            argv.extend(["-P", str(plist)])
        argv.extend(["-t", str(int(params.get("tasks", 4)))])
        if port := params.get("port"):
            argv.extend(["-s", str(int(port))])
        argv.append("-f")   # stop on first valid pair
        argv.extend(params.get("flags") or [])
        argv.append(str(target))
        argv.append(str(service))
        if form := params.get("form"):
            argv.append(str(form))
        return argv

    def targets(self, params: dict[str, Any]) -> list[str]:
        t = params.get("target") or params.get("host")
        return [t] if t else []

    def mode_required(self, params: dict[str, Any]) -> Mode:
        return "aggressive"
