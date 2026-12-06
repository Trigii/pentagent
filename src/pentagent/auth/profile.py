"""Authenticated-scanning profile.

Turns the `auth:` config into a set of HTTP headers and knows how to attach
them to each tool's invocation (as the flags that tool uses) and to raw PoC
requests sent through OPTIC. So the same credentials drive httpx, nuclei, ffuf,
gobuster, katana, arjun and sqlmap *and* the active/post exploitation probes —
the whole run acts as a logged-in user.

Secrets resolve from env vars (``*_env``) in preference to literals so tokens
needn't live in the config file.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field

from ..logging_setup import get_logger

logger = get_logger(__name__)

# Tools that take per-header flags as `-H "Name: Value"`.
_DASH_H_TOOLS = {"httpx", "nuclei", "ffuf", "gobuster", "katana", "sqlmap", "dalfox"}


@dataclass
class AuthProfile:
    headers: dict[str, str] = field(default_factory=dict)
    cookie: str = ""
    bearer: str = ""

    # -- construction ---------------------------------------------------
    @classmethod
    def from_config(cls, cfg) -> "AuthProfile":
        if cfg is None:
            return cls()
        cookie = cfg.cookie or ""
        if getattr(cfg, "cookie_env", None):
            cookie = os.environ.get(cfg.cookie_env, cookie)
        bearer = cfg.bearer or ""
        if getattr(cfg, "bearer_env", None):
            bearer = os.environ.get(cfg.bearer_env, bearer)
        return cls(headers=dict(cfg.headers or {}), cookie=cookie, bearer=bearer)

    # -- derived --------------------------------------------------------
    @property
    def active(self) -> bool:
        return bool(self.headers or self.cookie or self.bearer)

    def header_pairs(self) -> list[tuple[str, str]]:
        """All auth headers as (name, value) pairs, deduped by name (later
        wins), Authorization and Cookie included."""
        pairs: dict[str, str] = {}
        for k, v in self.headers.items():
            pairs[str(k)] = str(v)
        if self.bearer and not any(k.lower() == "authorization" for k in pairs):
            pairs["Authorization"] = f"Bearer {self.bearer}"
        if self.cookie and not any(k.lower() == "cookie" for k in pairs):
            pairs["Cookie"] = self.cookie
        return list(pairs.items())

    def header_lines(self) -> list[str]:
        return [f"{k}: {v}" for k, v in self.header_pairs()]

    # -- application ----------------------------------------------------
    def apply(self, tool: str, params: dict) -> dict:
        """Return a copy of `params` with auth attached in the shape `tool`
        expects. Unknown / auth-irrelevant tools are returned unchanged."""
        if not self.active:
            return params
        pairs = self.header_pairs()
        if not pairs:
            return params
        out = dict(params)

        if tool in _DASH_H_TOOLS:
            flags = list(out.get("flags") or [])
            cookie_val = next((v for k, v in pairs if k.lower() == "cookie"), "")
            for k, v in pairs:
                # sqlmap has a dedicated --cookie; use it and skip -H Cookie.
                if tool == "sqlmap" and k.lower() == "cookie":
                    continue
                flags.extend(["-H", f"{k}: {v}"])
            out["flags"] = flags
            if tool == "sqlmap" and cookie_val and not out.get("cookie"):
                out["cookie"] = cookie_val
        elif tool == "jscrawl":
            hdrs = list(out.get("headers") or [])
            hdrs.extend(f"{k}: {v}" for k, v in pairs)
            out["headers"] = hdrs
        elif tool == "arjun":
            # arjun takes a single --headers blob, newline-separated.
            flags = list(out.get("flags") or [])
            blob = "\\n".join(f"{k}: {v}" for k, v in pairs)
            flags.extend(["--headers", blob])
            out["flags"] = flags
        # else: tool doesn't speak HTTP auth (nmap, subfinder, dnsx, ...) — leave it.
        return out


__all__ = ["AuthProfile"]
