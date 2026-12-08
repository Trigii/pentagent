"""hydra wrapper — online credential (login) brute-forcing.

Aggressive and noisy: always gated on aggressive mode and explicit per-target
opt-in (like sqlmap). Throttle hard; only run against a login surface that
scope authorizes.

Two ways to drive it:

**Raw mode** (any hydra service) — you supply the pieces hydra wants:
  - target: str (required)   — host or IP
  - service: str (required)  — e.g. ssh, ftp, http-get
  - userlist / username, passlist / password, form, port, tasks, flags

**Web-form mode** (HTTP login forms) — you supply a URL and the field names,
and the tool builds hydra's fiddly ``path:body:condition`` form spec, picks
``http(s)-{post,get}-form`` from the URL scheme, and derives host + port:
  - url: str (required)      — the login URL, e.g. https://host/login
  - user_field: str          — form field for the username (default "username")
  - pass_field: str          — form field for the password (default "password")
  - fail: str                — failure marker text (response contains → login failed)
  - success: str             — success marker text (use instead of `fail`)
  - condition: str           — raw hydra condition, overrides fail/success
  - extra: dict[str,str]      — static extra form fields (CSRF token, etc.)
  - method: "POST" | "GET"    — default POST
  - plus userlist/username, passlist/password, port, tasks, flags

Web-form mode is selected when `url` is present; otherwise raw mode applies.
"""
from __future__ import annotations

from typing import Any
from urllib.parse import urlparse

from .base import Mode, Tool, ToolSpec
from .registry import register_tool

#: hydra form spec uses ':' as the segment separator; a literal ':' inside a
#: segment must be escaped as '\:'.
def _esc(value: str) -> str:
    return str(value).replace("\\", "\\\\").replace(":", "\\:")


@register_tool
class HydraTool(Tool):
    spec = ToolSpec(
        name="hydra",
        binary="hydra",
        supports_modes=("aggressive",),
        category="exploitation",
    )

    # ------------------------------------------------------------------ #
    def build_argv(self, params: dict[str, Any]) -> list[str]:
        if params.get("url"):
            target, service, port, form = self._web_form(params)
        else:
            target = params.get("target") or params.get("host")
            service = params.get("service")
            port = params.get("port")
            form = params.get("form")
            if not target or not service:
                raise ValueError("hydra requires `target` and `service` (or `url` for web-form mode)")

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
        if port:
            argv.extend(["-s", str(int(port))])
        argv.append("-f")   # stop on first valid pair
        argv.extend(params.get("flags") or [])
        argv.append(str(target))
        argv.append(str(service))
        if form:
            argv.append(str(form))
        return argv

    # ------------------------------------------------------------------ #
    def _web_form(self, params: dict[str, Any]) -> tuple[str, str, int | None, str]:
        """Build (target, service, port, form_spec) for an HTTP login form."""
        url = str(params["url"])
        parsed = urlparse(url if "://" in url else f"http://{url}")
        host = parsed.hostname
        if not host:
            raise ValueError(f"hydra web-form: could not parse host from url {url!r}")
        https = parsed.scheme == "https"
        method = str(params.get("method", "POST")).upper()
        verb = "get" if method == "GET" else "post"
        service = f"{'https' if https else 'http'}-{verb}-form"

        port = params.get("port")
        if port is None and parsed.port:
            port = parsed.port

        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        user_field = str(params.get("user_field", "username"))
        pass_field = str(params.get("pass_field", "password"))
        body_pairs = [f"{user_field}=^USER^", f"{pass_field}=^PASS^"]
        for k, v in (params.get("extra") or {}).items():
            body_pairs.append(f"{k}={v}")
        body = "&".join(body_pairs)

        condition = params.get("condition")
        if not condition:
            if params.get("success"):
                condition = f"S={params['success']}"
            elif params.get("fail"):
                condition = f"F={params['fail']}"
            else:
                raise ValueError(
                    "hydra web-form needs a `fail`, `success`, or raw `condition` "
                    "marker so it can tell a failed login from a successful one"
                )

        form_spec = ":".join((_esc(path), _esc(body), _esc(condition)))
        return host, service, port, form_spec

    # ------------------------------------------------------------------ #
    def targets(self, params: dict[str, Any]) -> list[str]:
        if url := params.get("url"):
            host = urlparse(url if "://" in str(url) else f"http://{url}").hostname
            return [host] if host else []
        t = params.get("target") or params.get("host")
        return [t] if t else []

    def mode_required(self, params: dict[str, Any]) -> Mode:
        return "aggressive"
