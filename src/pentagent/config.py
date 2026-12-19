"""Configuration loading and validation.

The config is the user-editable YAML; `Settings` is the validated Pydantic
view that the rest of the code consumes. No other module should read YAML
directly — always go through `Settings.load()`.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, field_validator


class LLMProviderConfig(BaseModel):
    # Optional so a preset-backed provider (e.g. deepseek) can be declared with
    # just its name and inherit the preset's default model; explicit configs
    # still set it. Clients raise if no model can be resolved.
    model: str = ""
    api_key_env: str | None = None
    base_url: str | None = None
    max_tokens: int = 4096


class LLMConfig(BaseModel):
    default: str = "anthropic"
    providers: dict[str, LLMProviderConfig]
    routing: dict[str, str] = Field(default_factory=dict)
    # Optional ordered failover chains of provider names tried after the
    # primary. `fallbacks` is per-role; `fallback` is the default for roles
    # without their own. Empty → single-provider behaviour (unchanged).
    fallbacks: dict[str, list[str]] = Field(default_factory=dict)
    fallback: list[str] = Field(default_factory=list)

    def provider_for(self, role: str) -> LLMProviderConfig:
        name = self.routing.get(role, self.default)
        if name not in self.providers:
            raise KeyError(f"LLM provider {name!r} is not configured")
        return self.providers[name]

    def provider_name_for(self, role: str) -> str:
        return self.routing.get(role, self.default)

    def chain_for(self, role: str) -> list[str]:
        """Ordered provider names for a role: primary first, then its fallback
        chain, de-duplicated and limited to providers that are configured."""
        chain = [self.provider_name_for(role)]
        chain.extend(self.fallbacks.get(role, self.fallback))
        seen: set[str] = set()
        out: list[str] = []
        for name in chain:
            if name in self.providers and name not in seen:
                seen.add(name)
                out.append(name)
        return out


class ToolConfig(BaseModel):
    enabled: bool = True
    default_flags: list[str] = Field(default_factory=list)
    timeout_seconds: int = 300
    extras: dict[str, Any] = Field(default_factory=dict)

    # Allow unknown tool-specific keys to survive validation
    model_config = {"extra": "allow"}


class SessionConfig(BaseModel):
    max_iterations: int = 50
    wallclock_minutes: int = 60
    max_cost_usd: float = 5.0
    mode: Literal["safe", "aggressive", "ctf"] = "safe"
    # How many signature-distinct actions to run in parallel per iteration.
    # 1 restores the previous serial behavior. 4 is a good default on
    # modern laptops where subprocess I/O dominates. Higher values help
    # only if the target and network can sustain them.
    parallel_actions: int = 4
    # Let the LLM planner end the run when it judges the graph complete
    # enough to report (ARCHITECTURE §4 "done"). Checked at most once every
    # `llm_done_every` iterations to bound extra LLM calls. No-op without an
    # LLM planner.
    llm_done_check: bool = True
    llm_done_every: int = 3


class SafetyConfig(BaseModel):
    per_host_rate_limit_rps: int = 20
    global_rate_limit_rps: int = 100
    deny_private_ranges_unless_explicit: bool = True
    require_authorization_flag: bool = True


class OutputConfig(BaseModel):
    dir: str = "./runs"
    report_format: list[str] = Field(default_factory=lambda: ["markdown", "json"])


class CVEEnrichmentConfig(BaseModel):
    """Post-commit CVE correlation via NVD. Optional and offline-safe —
    a run with no internet simply produces no CVE findings.

    Defaults are conservative: enabled by default so users get obvious
    wins (detected Apache/Nginx versions → matching CVEs), but with a
    short 6-second HTTP timeout and a min CVSS filter so low-severity
    advisories don't drown the report.
    """
    enabled: bool = True
    timeout_s: float = 6.0
    min_cvss: float = 4.0
    api_key_env: str | None = None     # "NVD_API_KEY" if you have one


class EnrichmentConfig(BaseModel):
    cve: CVEEnrichmentConfig = CVEEnrichmentConfig()


class OpticSendConfig(BaseModel):
    """Guardrails for the PoC sender that replays requests through OPTIC.

    ``auto_send`` governs the human gate:
      - ``safe``: only idempotent, read-style methods (GET/HEAD/OPTIONS)
        auto-send; state-changing PoCs are left queued in OPTIC for review.
      - ``full``: every in-scope PoC auto-sends — full autonomy, still
        bounded by scope, rate, concurrency, the run budget and the kill
        switch. The operator opts into this up front.
    """
    auto_send: Literal["safe", "full"] = "safe"
    proxy_url: str | None = "http://127.0.0.1:8080"
    default_scheme: Literal["http", "https"] = "https"
    max_requests: int = 500
    max_concurrency: int = 4
    requests_per_second: int = 10
    timeout_s: float = 20.0
    verify_tls: bool = False
    # A file whose presence halts all sending for the run. Relative paths
    # resolve against the session dir.
    kill_switch_file: str = "STOP"


class ManagedOpticConfig(BaseModel):
    """Embedded/managed OPTIC: let pentagent spawn and supervise the OPTIC
    proxy (and, over HTTP transport, the MCP server) as child processes, then
    auto-connect the existing MCP client. One switch brings up capture +
    correlation + the PoC path; the evidence boundary is unchanged (OPTIC stays
    a separate, vendored process — pentagent only starts and stops it).

    OPTIC is **not** merged in: ``optic_path`` points at a vendored checkout
    (git submodule or a pinned clone) and the commands below launch it from
    there. Commands are full argv and support ``{proxy_host}``, ``{proxy_port}``,
    ``{mcp_host}``, ``{mcp_port}`` placeholders. They are left empty by default
    so nothing spawns until the operator wires their OPTIC install — set them in
    config (see the managed-OPTIC section of the README) or derive them with
    :meth:`pentagent.optic.managed.ManagedOptic.from_settings`.
    """
    enabled: bool = False
    optic_path: str | None = None            # vendored OPTIC checkout dir (cwd for the commands)
    python: str | None = None                # interpreter to run OPTIC (default: OPTIC venv or current)
    proxy_command: list[str] = Field(default_factory=list)
    mcp_command: list[str] = Field(default_factory=list)   # http transport only
    proxy_host: str = "127.0.0.1"
    proxy_port: int = 8080
    mcp_host: str = "127.0.0.1"
    mcp_port: int = 8765
    env: dict[str, str] = Field(default_factory=dict)      # extra env for the children
    startup_timeout_s: float = 30.0
    shutdown_timeout_s: float = 5.0


class OpticConfig(BaseModel):
    """OPTIC integration. Disabled by default so pentagent runs standalone
    exactly as before; enable it to route HTTP actions through OPTIC and
    keep receipts in its store (DB1)."""
    enabled: bool = False
    transport: Literal["http", "stdio"] = "http"
    mcp_url: str = "http://127.0.0.1:8765/mcp"
    stdio_command: str = "optic"
    stdio_args: list[str] = Field(default_factory=lambda: ["mcp"])
    managed: ManagedOpticConfig = ManagedOpticConfig()
    send: OpticSendConfig = OpticSendConfig()


class AuthConfig(BaseModel):
    """Credentials for authenticated scanning. Everything here is attached to
    the requests tools make and the PoCs sent through OPTIC, so the agent tests
    the application as a logged-in user.

    Prefer env vars for secrets: set ``bearer_env`` / ``cookie_env`` to the name
    of an environment variable rather than putting the token in the file.
    """
    headers: dict[str, str] = Field(default_factory=dict)   # literal extra headers
    cookie: str = ""                                          # raw Cookie header value
    cookie_env: str | None = None                            # env var holding the cookie
    bearer: str = ""                                          # Authorization: Bearer <token>
    bearer_env: str | None = None                            # env var holding the bearer token


class MisconfigConfig(BaseModel):
    """Standalone HTTP-misconfiguration scanning (security headers + CORS).
    Complements OPTIC; disable it when OPTIC is the traffic source, since
    OPTIC's passive checks cover the same ground."""
    enabled: bool = True
    cors: bool = True


class RagConfig(BaseModel):
    """Retrieval-augmented planning. When enabled, the planner's system prompt
    is augmented with BM25-retrieved snippets from the skills library and any
    `sources` directories. Off by default (unchanged planner behaviour)."""
    enabled: bool = False
    top_k: int = 4
    sources: list[str] = Field(default_factory=list)  # extra reference dirs of *.md


class ExploitConfig(BaseModel):
    """Active, per-endpoint exploitation (the OPTIC PoC mini-loop).

    ``enabled`` turns active exploitation on/off wholesale — off leaves recon,
    passive misconfig and nuclei running but sends no crafted probes.
    ``classes`` overrides the vuln-class sweep (default: the built-in set);
    set it to a subset to narrow what is probed. ``allow_oob`` gates
    out-of-band probes (those confirmed by an external callback, e.g. the SSRF
    OOB canary): set it ``false`` for programs that exclude blind/OOB testing —
    no OOB traffic is then emitted."""
    enabled: bool = True
    classes: list[str] | None = None
    allow_oob: bool = True


class Settings(BaseModel):
    session: SessionConfig = SessionConfig()
    llm: LLMConfig
    tools: dict[str, ToolConfig] = Field(default_factory=dict)
    safety: SafetyConfig = SafetyConfig()
    output: OutputConfig = OutputConfig()
    enrichment: EnrichmentConfig = EnrichmentConfig()
    optic: OpticConfig = OpticConfig()
    misconfig: MisconfigConfig = MisconfigConfig()
    auth: AuthConfig = AuthConfig()
    rag: RagConfig = RagConfig()
    exploit: ExploitConfig = ExploitConfig()

    @field_validator("tools", mode="before")
    @classmethod
    def _coerce_tools(cls, v: Any) -> Any:
        # Each tool section in YAML is a plain dict; push unknown keys into
        # `extras` so custom tool options survive round-tripping.
        if not isinstance(v, dict):
            return v
        coerced: dict[str, dict[str, Any]] = {}
        known = set(ToolConfig.model_fields.keys())
        for name, section in v.items():
            if not isinstance(section, dict):
                coerced[name] = section
                continue
            out: dict[str, Any] = {}
            extras: dict[str, Any] = {}
            for k, val in section.items():
                (out if k in known else extras)[k] = val
            if extras:
                out["extras"] = {**out.get("extras", {}), **extras}
            coerced[name] = out
        return coerced

    @classmethod
    def load(cls, path: str | Path) -> "Settings":
        raw = yaml.safe_load(Path(path).read_text())
        return cls.model_validate(raw)

    def tool(self, name: str) -> ToolConfig:
        """Return the tool config or a default-disabled one."""
        return self.tools.get(name, ToolConfig(enabled=False))
