"""metasploit wrapper — run one Framework module non-interactively.

Drives ``msfconsole`` in batch mode (``-q -n -x "<commands>"``) so a single
exploit/auxiliary module runs end-to-end and exits, no interactive console.
Highly aggressive: always gated on aggressive mode and per-target opt-in, like
sqlmap and hydra. Only point it at hosts scope authorizes.

Params:
  - module: str (required)  — e.g. "auxiliary/scanner/http/title" or
                              "exploit/multi/http/..."
  - target / rhosts / host: str (required) — RHOSTS
  - rport: int
  - options: dict[str, str]  — extra module options (set KEY VALUE)
  - payload: str             — PAYLOAD for exploit modules
  - lhost / lport            — handler for a reverse payload
  - action: "run" | "check" | "exploit"  — default "run" ("check" is safest)
  - flags: list[str]         — extra msfconsole flags
"""
from __future__ import annotations

from typing import Any
from urllib.parse import urlparse

from .base import Mode, Tool, ToolSpec
from .registry import register_tool


def _rhost(value: str) -> str:
    """RHOSTS wants a bare host/IP; accept a URL and strip it down."""
    v = str(value)
    if "://" in v:
        return urlparse(v).hostname or v
    return v.split("/", 1)[0].split(":", 1)[0]


@register_tool
class MetasploitTool(Tool):
    spec = ToolSpec(
        name="metasploit",
        binary="msfconsole",
        supports_modes=("aggressive",),
        category="exploitation",
    )

    def build_argv(self, params: dict[str, Any]) -> list[str]:
        module = params.get("module")
        target = params.get("rhosts") or params.get("target") or params.get("host")
        if not module or not target:
            raise ValueError("metasploit requires `module` and a target (`rhosts`/`target`/`host`)")

        cmds: list[str] = [f"use {module}"]
        cmds.append(f"set RHOSTS {_rhost(target)}")
        if rport := params.get("rport"):
            cmds.append(f"set RPORT {int(rport)}")
        if payload := params.get("payload"):
            cmds.append(f"set PAYLOAD {payload}")
        if lhost := params.get("lhost"):
            cmds.append(f"set LHOST {lhost}")
        if lport := params.get("lport"):
            cmds.append(f"set LPORT {int(lport)}")
        for k, v in (params.get("options") or {}).items():
            cmds.append(f"set {k} {v}")

        action = str(params.get("action", "run")).lower()
        # Non-interactive: -z keeps the session in the background instead of
        # dropping into an interactive prompt.
        if action == "check":
            cmds.append("check")
        elif action in ("exploit", "run"):
            cmds.append("run -z")
        else:
            cmds.append(f"{action} -z")
        cmds.append("exit -y")

        argv = ["-q", "-n"]
        argv.extend(params.get("flags") or [])
        argv.extend(["-x", "; ".join(cmds)])
        return argv

    def targets(self, params: dict[str, Any]) -> list[str]:
        t = params.get("rhosts") or params.get("target") or params.get("host")
        return [_rhost(t)] if t else []

    def mode_required(self, params: dict[str, Any]) -> Mode:
        return "aggressive"
