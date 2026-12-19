"""Typer-based CLI.

Usage:
    pentagent run \\
        --config ./config/config.yaml \\
        --scope ./config/scope.yaml \\
        --target https://api.example.com \\
        --i-have-authorization

    pentagent report \\
        --session ./runs/2026-04-18-abc123

    pentagent verify-audit --session ./runs/...

    pentagent list-tools
"""
from __future__ import annotations

import datetime as dt
import secrets
import sys
from pathlib import Path

import typer
from rich.console import Console

from .config import Settings
from .llm import build_client
from .logging_setup import configure_logging, get_logger
from .orchestrator import Orchestrator
from .reporting import Reporter
from .safety import AuditLog, Scope
from .tools import default_registry


# ---------------------------------------------------------------------------
# Scan profiles — mutate a Settings object in-place to widen or narrow the
# scope of automation. Keeps user config as the baseline and layers changes
# on top so a single YAML can serve every scan depth.
# ---------------------------------------------------------------------------
def _apply_profile(settings: Settings, name: str) -> str:
    """Return a human description of the applied profile."""
    name = name.lower()
    tools = settings.tools
    def t(tool_name):
        # Ensure a tool section exists we can mutate
        if tool_name not in tools:
            from .config import ToolConfig
            tools[tool_name] = ToolConfig()
        return tools[tool_name]

    if name == "fast":
        # 20-min triage designed to actually *find things*: shallow but
        # productive. Earlier iterations of this profile disabled every
        # content-discovery tool, which left the agent looping on nuclei
        # variants with nothing new to do. We now keep ffuf + a one-deep
        # katana crawl so the graph grows past httpx's initial tech-detect.
        settings.session.wallclock_minutes = min(settings.session.wallclock_minutes, 20)
        settings.session.max_iterations = min(settings.session.max_iterations, 25)
        settings.session.parallel_actions = max(settings.session.parallel_actions, 4)
        # nmap: top-100 TCP only, aggressive timing — finishes in ~30s per host
        t("nmap").default_flags = ["-sV", "-Pn", "--top-ports", "100", "-T4"]
        # ffuf: small wordlist, one pass, moderate RPS
        ffuf = t("ffuf")
        ffuf.enabled = True
        ffuf.extras.setdefault(
            "wordlist", "/usr/share/seclists/Discovery/Web-Content/common.txt"
        )
        ffuf.extras["requests_per_second"] = max(int(ffuf.extras.get("requests_per_second", 30)), 30)
        # katana: minimal crawl — just the landing page + inline JS
        katana = t("katana")
        katana.enabled = True
        katana.extras["depth"] = 1
        # gobuster/nikto: skip (redundant in a triage budget)
        t("gobuster").enabled = False
        t("nikto").enabled = False
        # nuclei: info through medium (dos/intrusive/fuzz excluded always)
        nuclei = t("nuclei")
        nuclei.enabled = True
        nuclei.extras["severity"] = "info,low,medium"
        nuclei.extras["rate_limit"] = max(int(nuclei.extras.get("rate_limit", 50)), 50)
        nuclei.extras.setdefault("exclude_tags", ["dos", "intrusive", "fuzz"])
        return (
            "fast: httpx + subfinder + nmap top-100 + ffuf common + katana d=1 "
            "+ nuclei info/low/medium (20m/25 iter, parallel=4)"
        )

    if name == "standard":
        # Leave the user's YAML as-is — it's the reference profile.
        return "standard: as configured in YAML"

    if name == "deep":
        # Multi-hour thorough pass: full-port nmap on hosts with open 443,
        # bigger wordlists, katana depth 3, nuclei through medium (and high
        # when session.mode == aggressive AND the scope opts in).
        settings.session.wallclock_minutes = max(settings.session.wallclock_minutes, 180)
        settings.session.max_iterations = max(settings.session.max_iterations, 100)
        t("nmap").default_flags = ["-sV", "-Pn", "-p-", "-T3", "--min-rate", "500"]
        ffuf = t("ffuf")
        ffuf.enabled = True
        ffuf.extras.setdefault(
            "wordlist_big", "/usr/share/seclists/Discovery/Web-Content/raft-large-directories.txt"
        )
        ffuf.extras["requests_per_second"] = max(int(ffuf.extras.get("requests_per_second", 10)), 15)
        t("katana").enabled = True
        t("katana").extras["depth"] = 3
        t("gobuster").enabled = True
        nuclei = t("nuclei")
        nuclei.enabled = True
        # "medium" is the highest we'll run in safe mode — keep dos/intrusive
        # exclusions on to stay inside UA's rules.
        if settings.session.mode == "aggressive":
            nuclei.extras["severity"] = "info,low,medium,high"
        else:
            nuclei.extras["severity"] = "info,low,medium"
        nuclei.extras.setdefault(
            "exclude_tags", ["dos", "intrusive", "fuzz", "rce", "sqli"]
        )
        return (
            "deep: full-port nmap + raft-large wordlists + katana d=3 + "
            "nuclei through medium (180m/100 iter)"
        )

    raise typer.BadParameter(f"unknown profile {name!r}; expected fast|standard|deep")


# ---------------------------------------------------------------------------
# CTF / lab posture — unlocks aggressive-class tools without per-target opt-in,
# relaxes RFC1918 scope guard (HTB/THM live in 10.10.x.x), bumps rate limits,
# and tells httpx to probe common non-default web ports. This is deliberately
# a separate gear above --profile; it applies on top of any profile.
# ---------------------------------------------------------------------------
def _apply_ctf_posture(settings: Settings) -> str:
    tools = settings.tools
    def t(tool_name):
        if tool_name not in tools:
            from .config import ToolConfig
            tools[tool_name] = ToolConfig()
        return tools[tool_name]

    settings.session.mode = "ctf"
    # Rate limits loosened — lab boxes aren't production
    settings.safety.per_host_rate_limit_rps = max(settings.safety.per_host_rate_limit_rps, 100)
    settings.safety.global_rate_limit_rps = max(settings.safety.global_rate_limit_rps, 500)
    # HTB/THM live in private ranges
    settings.safety.deny_private_ranges_unless_explicit = False
    # Wider nuclei sweep; drop the safe-mode exclusions except the truly
    # destructive ones (dos could brick a shared lab)
    nuclei = t("nuclei")
    nuclei.enabled = True
    nuclei.extras["severity"] = "info,low,medium,high,critical"
    nuclei.extras["exclude_tags"] = ["dos"]
    nuclei.extras["rate_limit"] = max(int(nuclei.extras.get("rate_limit", 50)), 150)
    # httpx: probe common non-default ports — lab webapps are often on 8080/8443
    t("httpx").extras["include_common_ports"] = True
    # sqlmap: on. Heuristic bypasses per-target opt-in in ctf mode (see heuristics.py)
    t("sqlmap").enabled = True
    # ffuf: bigger wordlist, more rps
    ffuf = t("ffuf")
    ffuf.enabled = True
    ffuf.extras.setdefault(
        "wordlist", "/usr/share/seclists/Discovery/Web-Content/raft-small-directories.txt"
    )
    ffuf.extras["requests_per_second"] = max(int(ffuf.extras.get("requests_per_second", 50)), 50)
    # gobuster fallback still on
    t("gobuster").enabled = True
    # katana: depth 2, happy to parse JS
    katana = t("katana")
    katana.enabled = True
    katana.extras["depth"] = max(int(katana.extras.get("depth", 2)), 2)
    return (
        "ctf: mode=ctf, private ranges allowed, aggressive tools unlocked, "
        "httpx probes common ports, sqlmap auto-opt-in"
    )


app = typer.Typer(no_args_is_help=True, help="Authorized pentesting agent.")
console = Console()
logger = get_logger(__name__)


_BANNER = """\
──────────────────────────────────────────────────────────────────────────────
 pentagent — AI-assisted penetration testing agent
 AUTHORIZED USE ONLY. You are responsible for ensuring written permission
 to test every host listed in your scope file. Unauthorized testing is
 illegal in most jurisdictions and explicitly out of scope for this tool.
──────────────────────────────────────────────────────────────────────────────
"""


def _load(settings_path: Path, scope_path: Path) -> tuple[Settings, Scope]:
    if not settings_path.exists():
        raise typer.BadParameter(f"config not found: {settings_path}")
    if not scope_path.exists():
        raise typer.BadParameter(f"scope file not found: {scope_path}")
    return Settings.load(settings_path), Scope.load(scope_path)


# Tools the zero-config `auto` command turns on. Core, broadly-safe set; a
# missing binary is skipped at runtime, so enabling one you lack is harmless.
_AUTO_TOOLS = {
    "subfinder": {"enabled": True}, "httpx": {"enabled": True},
    "nmap": {"enabled": True}, "ffuf": {"enabled": True},
    "gobuster": {"enabled": True}, "katana": {"enabled": True},
    "jscrawl": {"enabled": True},
    "nuclei": {"enabled": True}, "nikto": {"enabled": True},
    "waybackurls": {"enabled": True}, "gau": {"enabled": True},
    "dnsx": {"enabled": True}, "whatweb": {"enabled": True},
    "wafw00f": {"enabled": True}, "arjun": {"enabled": True},
    "testssl": {"enabled": True},
}


def _default_settings() -> Settings:
    """A sensible zero-config Settings: Anthropic+OpenAI providers (keys read
    from the usual env vars; absent → heuristics-only) and the core tool set
    enabled. Lets `pentagent auto` run with no config file."""
    return Settings.model_validate({
        "llm": {
            "default": "anthropic",
            "providers": {
                "anthropic": {"model": "claude-sonnet-5-5", "api_key_env": "ANTHROPIC_API_KEY"},
                "openai": {"model": "gpt-4o", "api_key_env": "OPENAI_API_KEY"},
            },
        },
        "tools": _AUTO_TOOLS,
    })


def _write_scope(path: Path, *, program_name: str, authorized_by: str,
                 authorization_source: str, operator: str, include: list[str],
                 exclude: list[str], aggressive_opt_in: list[str], notes: str) -> None:
    import datetime as _dt
    doc = {
        "program_name": program_name,
        "authorized_by": authorized_by,
        "authorized_on": _dt.date.today().isoformat(),
        "authorization_source": authorization_source,
        "operator": operator,
        "include": include,
        "exclude": exclude,
        "aggressive_opt_in": aggressive_opt_in,
        "notes": notes,
    }
    import yaml as _yaml
    path.write_text(_yaml.safe_dump(doc, sort_keys=False))


@app.command("init-scope")
def init_scope(
    output: Path = typer.Option("config/scope.yaml", "--output", "-o", help="where to write"),
    target: list[str] = typer.Option(..., "--target", "-t", help="in-scope target (repeatable)"),
    name: str = typer.Option("ad-hoc engagement", "--name", help="program / engagement name"),
    by: str = typer.Option(..., "--by", help="who authorized this (name/role)"),
    source: str = typer.Option(..., "--source", help="authorization source (contract, email, ticket, platform)"),
    operator: str = typer.Option("", "--operator", help="who is running the test (defaults to --by)"),
    exclude: list[str] = typer.Option([], "--exclude", help="out-of-scope target (repeatable)"),
    aggressive: list[str] = typer.Option([], "--aggressive", help="target that may receive aggressive tools"),
    notes: str = typer.Option("", "--notes"),
    force: bool = typer.Option(False, "--force", help="overwrite an existing file"),
) -> None:
    """Write a ready-to-use scope file with the required authorization metadata.

    Example:
      pentagent init-scope -t example.com -t '*.example.com' \\
        --by "Jane (AppSec)" --source "pentest SOW #42"
    """
    if output.exists() and not force:
        console.print(f"[red]{output} exists; pass --force to overwrite[/red]")
        raise typer.Exit(code=1)
    output.parent.mkdir(parents=True, exist_ok=True)
    _write_scope(
        output, program_name=name, authorized_by=by, authorization_source=source,
        operator=operator or by, include=list(target), exclude=list(exclude),
        aggressive_opt_in=list(aggressive), notes=notes,
    )
    console.print(f"[green]wrote scope[/green] → {output}")
    console.print(f"[dim]include: {', '.join(target)}[/dim]")
    console.print(f"\nRun it:\n  [cyan]pentagent run -s {output} "
                  + " ".join(f"-t {t}" for t in target) + " --i-have-authorization[/cyan]")


@app.command()
def auto(
    target: list[str] = typer.Option(..., "--target", "-t", help="Seed target (URL, host, IP)"),
    i_have_authorization: bool = typer.Option(
        False, "--i-have-authorization",
        help="You attest you have written authorization for all targets."),
    by: str = typer.Option("operator", "--by", help="who authorized this"),
    source: str = typer.Option("operator attestation", "--source", help="authorization source"),
    profile: str = typer.Option("standard", "--profile", help="fast | standard | deep"),
    ctf: bool = typer.Option(False, "--ctf", help="CTF/lab posture (own boxes / HTB / THM only)"),
    config: Path = typer.Option(None, "--config", "-c", help="optional config.yaml; defaults are used if omitted"),
    no_llm: bool = typer.Option(False, "--no-llm", help="heuristics only"),
) -> None:
    """One command, no config files: scope the targets and run.

    The simplest way to use pentagent. Builds scope and settings in memory (or
    loads --config if given), then runs the full loop. For a repeatable
    engagement, prefer `init-scope` + `run`.

      pentagent auto -t https://example.com --i-have-authorization
    """
    console.print(_BANNER, style="bold")
    configure_logging("INFO")
    if not i_have_authorization:
        console.print(
            "[bold red]refused:[/bold red] pass --i-have-authorization to attest you have "
            "written permission for every target. pentagent will not run without it.")
        raise typer.Exit(code=2)

    settings = Settings.load(config) if config and config.exists() else _default_settings()
    scope_obj = Scope(
        program_name="ad-hoc (pentagent auto)", authorized_by=by,
        authorized_on=dt.date.today().isoformat(), authorization_source=source,
        operator=by, include=list(target),
    )
    if ctf:
        console.print(f"[cyan]posture[/cyan] {_apply_ctf_posture(settings)}")
    console.print(f"[cyan]profile[/cyan] {_apply_profile(settings, profile)}")

    from .safety import ScopeGuard, ScopeViolation
    guard = ScopeGuard(scope_obj, deny_private_unless_explicit=settings.safety.deny_private_ranges_unless_explicit)
    for t in target:
        try:
            guard.check(t)
        except ScopeViolation as e:
            console.print(f"[bold red]scope rejects {t!r}:[/bold red] {e}")
            raise typer.Exit(code=3)

    stamp = dt.datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    session_dir = Path(settings.output.dir) / f"{stamp}_{secrets.token_hex(3)}"
    _drive(settings, scope_obj, list(target), session_dir, no_llm=no_llm, dry_run=False)


@app.command()
def run(
    config: Path = typer.Option("config/config.yaml", "--config", "-c"),
    scope: Path = typer.Option("config/scope.yaml", "--scope", "-s"),
    target: list[str] = typer.Option(..., "--target", "-t", help="Seed target (URL, host, IP)"),
    i_have_authorization: bool = typer.Option(
        False,
        "--i-have-authorization",
        help="You attest you have written authorization for all targets in scope.",
    ),
    mode: str = typer.Option(None, "--mode", help="Override session.mode from config (safe|aggressive|ctf)"),
    profile: str = typer.Option(
        "standard",
        "--profile",
        help="Scan depth profile: fast (20m triage) | standard (as configured) | deep (multi-hour).",
    ),
    ctf: bool = typer.Option(
        False,
        "--ctf",
        help="CTF/lab posture: unlocks aggressive tools without per-target opt-in, "
             "allows RFC1918 targets, loosens rate limits. Use only on boxes you own "
             "or a platform you are actively playing (HTB, THM, labs).",
    ),
    parallel: int = typer.Option(
        None,
        "--parallel",
        help="Actions to run concurrently per iteration (default from config, usually 4).",
    ),
    log_level: str = typer.Option("INFO", "--log-level"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Build orchestrator but do not iterate."),
    no_llm: bool = typer.Option(False, "--no-llm", help="Skip LLM planner; pure heuristics."),
    optic: bool = typer.Option(
        None, "--optic/--no-optic",
        help="Enable/disable OPTIC integration, overriding config optic.enabled. "
             "When on, HTTP actions are routed through OPTIC as marked PoCs (receipts).",
    ),
    auto_send: str = typer.Option(
        None, "--auto-send",
        help="OPTIC PoC auto-send policy: 'safe' (idempotent/read PoCs only, "
             "state-changing ones queued) | 'full' (every in-scope PoC auto-sends, "
             "still bounded by scope + rate + budget + kill switch). Overrides config.",
    ),
    resume: Path = typer.Option(
        None,
        "--resume",
        help="Resume an existing session directory: reuse its knowledge.db + "
             "audit.jsonl instead of creating a fresh session. The planner will "
             "dedupe against actions already recorded, so new work picks up where "
             "the previous run left off.",
    ),
) -> None:
    """Run the agent against one or more seed targets."""
    console.print(_BANNER, style="bold")
    configure_logging(log_level)

    if not i_have_authorization:
        console.print(
            "[bold red]refused:[/bold red] pass --i-have-authorization to attest you have "
            "written permission for every target in scope. pentagent will not run without it."
        )
        raise typer.Exit(code=2)

    settings, scope_obj = _load(config, scope)
    if mode:
        settings.session.mode = mode
    profile_desc = _apply_profile(settings, profile)
    console.print(f"[cyan]profile[/cyan] {profile_desc}")
    if ctf:
        ctf_desc = _apply_ctf_posture(settings)
        console.print(f"[cyan]posture[/cyan] {ctf_desc}")
    if parallel is not None:
        settings.session.parallel_actions = max(1, int(parallel))
    if optic is not None:
        settings.optic.enabled = optic
    if auto_send is not None:
        if auto_send not in ("safe", "full"):
            raise typer.BadParameter("--auto-send must be 'safe' or 'full'")
        settings.optic.send.auto_send = auto_send
    if settings.optic.enabled:
        console.print(
            f"[cyan]optic[/cyan] enabled · transport={settings.optic.transport} · "
            f"auto_send={settings.optic.send.auto_send}"
        )

    # Pre-flight: each seed target must pass scope
    from .safety import ScopeGuard, ScopeViolation
    guard = ScopeGuard(scope_obj, deny_private_unless_explicit=settings.safety.deny_private_ranges_unless_explicit)
    for t in target:
        try:
            guard.check(t)
        except ScopeViolation as e:
            console.print(f"[bold red]scope rejects seed target {t!r}:[/bold red] {e}")
            raise typer.Exit(code=3)

    # Session dir — either a fresh one or an existing dir being resumed
    if resume is not None:
        session_dir = resume
        if not session_dir.is_dir():
            console.print(f"[bold red]--resume: session dir not found: {session_dir}[/bold red]")
            raise typer.Exit(code=2)
        if not (session_dir / "knowledge.db").exists():
            console.print(
                f"[bold red]--resume: no knowledge.db inside {session_dir} — "
                f"can't resume what doesn't exist[/bold red]"
            )
            raise typer.Exit(code=2)
        console.print(f"[cyan]resuming session[/cyan] {session_dir}")
    else:
        stamp = dt.datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
        session_id = f"{stamp}_{secrets.token_hex(3)}"
        session_dir = Path(settings.output.dir) / session_id

    _drive(settings, scope_obj, list(target), session_dir, no_llm=no_llm, dry_run=dry_run)


def _drive(settings: Settings, scope_obj: Scope, targets: list[str], session_dir: Path,
           *, no_llm: bool, dry_run: bool) -> None:
    """Build the orchestrator, run the session, print the summary and write the
    report. Shared by `run` and `auto`."""
    planner_llm = None
    if not no_llm:
        try:
            planner_llm = build_client("planner", settings.llm)
        except Exception as e:
            console.print(f"[yellow]LLM unavailable; continuing with heuristics only ({e})[/yellow]")

    orchestrator = Orchestrator(
        settings=settings,
        scope=scope_obj,
        planner_llm=planner_llm,
        session_dir=session_dir,
        seed_targets=targets,
        parallel_actions=settings.session.parallel_actions,
    )

    if dry_run:
        console.print("[yellow]dry-run: not iterating[/yellow]")
        orchestrator.close()
        return

    try:
        summary = orchestrator.run()
    finally:
        orchestrator.close()

    # Headline summary — formatted for fast human triage
    risk = summary.get("overall_risk", "INFORMATIONAL")
    risk_colour = {
        "CRITICAL": "bold red",
        "HIGH": "red",
        "MEDIUM": "yellow",
        "LOW": "cyan",
        "INFORMATIONAL": "dim",
    }.get(risk, "dim")
    console.print()
    console.print(f"[bold green]═══ session complete ═══[/bold green]")
    console.print(f"  reason: {summary.get('reason', 'unknown')}")
    console.print(f"  last phase: {summary.get('last_phase', '?')}")
    console.print(f"  overall risk: [{risk_colour}]{risk}[/{risk_colour}]")
    sev = summary.get("severity_breakdown", {})
    if sev:
        parts = [f"{k}={v}" for k, v in sev.items() if v]
        if parts:
            console.print(f"  findings: {', '.join(parts)}")
    console.print(
        f"  graph: {summary.get('hosts', 0)} host(s), "
        f"{summary.get('endpoints', 0)} endpoint(s), "
        f"{summary.get('findings', 0)} finding(s)"
    )
    for kind, p in (summary.get("report_artifacts") or {}).items():
        console.print(f"  deterministic {kind}: [dim]{p}[/dim]")
    console.print()

    # Auto-generate report
    reporter_llm = None
    if not no_llm:
        try:
            reporter_llm = build_client("reporter", settings.llm)
        except Exception:
            pass
    from .memory import KnowledgeStore
    store = KnowledgeStore(session_dir / "knowledge.db")
    reporter = Reporter(
        store=store,
        session_dir=session_dir,
        llm=reporter_llm,
        program_name=scope_obj.program_name or "",
        authorized_by=scope_obj.authorized_by or "",
        authorized_on=scope_obj.authorized_on or "",
        operator=scope_obj.operator or "",
        seed_targets=list(targets),
        session_mode=settings.session.mode,
    )
    written = reporter.generate(formats=settings.output.report_format)
    for kind, p in written.items():
        console.print(f"[bold]report[/bold] ({kind}): {p}")
    store.close()


@app.command()
def report(
    session: Path = typer.Option(..., "--session", "-s"),
    config: Path = typer.Option("config/config.yaml", "--config", "-c"),
    scope: Path = typer.Option(None, "--scope", help="Optional scope file to stamp the report header."),
    no_llm: bool = typer.Option(False, "--no-llm"),
    formats: str = typer.Option(
        "",
        "--formats",
        help="Comma-separated output formats (markdown,json,html). Default from config.",
    ),
) -> None:
    """Re-generate the report for an existing session."""
    configure_logging("INFO")
    settings = Settings.load(config)
    llm = None
    if not no_llm:
        try:
            llm = build_client("reporter", settings.llm)
        except Exception as e:
            console.print(f"[yellow]LLM unavailable ({e})[/yellow]")
    scope_obj = Scope.load(scope) if scope else None
    from .memory import KnowledgeStore
    store = KnowledgeStore(session / "knowledge.db")
    reporter = Reporter(
        store=store,
        session_dir=session,
        llm=llm,
        program_name=(scope_obj.program_name if scope_obj else "") or "",
        authorized_by=(scope_obj.authorized_by if scope_obj else "") or "",
        authorized_on=(scope_obj.authorized_on if scope_obj else "") or "",
        operator=(scope_obj.operator if scope_obj else "") or "",
        session_mode=settings.session.mode,
    )
    fmt_list = [f.strip() for f in formats.split(",") if f.strip()] or settings.output.report_format
    written = reporter.generate(formats=fmt_list)
    for kind, p in written.items():
        console.print(f"[bold]{kind}[/bold]: {p}")
    store.close()


@app.command()
def status(
    session: Path = typer.Argument(..., help="path to a session directory"),
    html: Path = typer.Option(None, "--html", help="also write a standalone HTML dashboard to this path"),
) -> None:
    """Print a one-shot dashboard summary of a completed or in-flight session.

    Read-only: inspects knowledge.db + audit.jsonl + report artifacts and
    reports overall risk, severity breakdown, tool inventory, phase
    progression, OPTIC receipts, and elapsed time. For a continuously
    refreshing view of a live run, use `pentagent monitor`. Pass `--html` to
    also write a shareable, self-contained HTML dashboard.
    """
    from .reporting.monitor import read_snapshot, render_dashboard, render_html

    if not session.exists() or not session.is_dir():
        console.print(f"[red]session dir not found: {session}[/red]")
        raise typer.Exit(code=1)
    if not (session / "knowledge.db").exists():
        console.print(f"[red]no knowledge.db at {session / 'knowledge.db'}[/red]")
        raise typer.Exit(code=1)

    snap = read_snapshot(session, verify_audit=True)
    if html is not None:
        html.write_text(render_html(snap), encoding="utf-8")
        console.print(f"[green]wrote HTML dashboard[/green] → {html}")
    console.print()
    console.print(render_dashboard(snap))
    if not snap.artifacts:
        console.print(
            f"  [dim]no report artifacts — run `pentagent report --session {session}` to generate[/dim]"
        )
    console.print()


@app.command()
def monitor(
    session: Path = typer.Argument(..., help="path to a session directory"),
    interval: float = typer.Option(2.0, "--interval", "-n", help="refresh seconds"),
    once: bool = typer.Option(False, "--once", help="render a single frame and exit"),
) -> None:
    """Live, refreshing dashboard for a run — the ARTEX-style watch view.

    Reads the same receipts as `status` (knowledge.db + audit.jsonl + report
    artifacts) on a timer and redraws in place. Strictly read-only; safe to run
    against a session the orchestrator is still writing. Exits on its own once
    the session has ended, or on Ctrl-C.
    """
    import time as _time

    from rich.live import Live

    from .reporting.monitor import read_snapshot, render_dashboard

    if not session.exists() or not session.is_dir():
        console.print(f"[red]session dir not found: {session}[/red]")
        raise typer.Exit(code=1)

    if once:
        console.print(render_dashboard(read_snapshot(session, verify_audit=True)))
        return

    try:
        with Live(render_dashboard(read_snapshot(session)), console=console, refresh_per_second=4, screen=False) as live:
            while True:
                _time.sleep(max(0.25, interval))
                snap = read_snapshot(session)
                live.update(render_dashboard(snap))
                # Stop once the run has ended and nothing more is being written.
                if not snap.running and (snap.last_activity_s is None or snap.last_activity_s > interval * 2):
                    snap = read_snapshot(session, verify_audit=True)
                    live.update(render_dashboard(snap))
                    break
    except KeyboardInterrupt:
        console.print("[dim]monitor stopped[/dim]")


@app.command()
def coverage(
    session: Path = typer.Argument(..., help="path to a session directory"),
    as_json: bool = typer.Option(False, "--json", help="emit the coverage matrix as JSON"),
) -> None:
    """Per-asset test-coverage matrix for a session.

    Read-only: for every host, web app and endpoint in knowledge.db, shows
    which test categories have been exercised against it and which expected
    ones are still missing — the "what got tested where" view, and a cue for
    where to aim the next iteration.
    """
    from .memory import KnowledgeStore
    from .reporting.coverage import coverage_summary, per_asset_coverage, render_coverage_table

    db = session / "knowledge.db"
    if not db.exists():
        console.print(f"[red]no knowledge.db at {db}[/red]")
        raise typer.Exit(code=1)

    store = KnowledgeStore(db)
    try:
        rows = per_asset_coverage(store)
    finally:
        store.close()
    summary = coverage_summary(rows)

    if as_json:
        import json as _json
        payload = {
            "summary": summary,
            "assets": [
                {
                    "type": r.asset_type, "id": r.asset_id, "label": r.label,
                    "pct": r.pct, "tested": sorted(r.categories),
                    "missing": r.missing, "tools": sorted(r.tools),
                }
                for r in rows
            ],
        }
        console.print_json(_json.dumps(payload))
        return

    console.print()
    console.print(render_coverage_table(rows))
    console.print(
        f"\n  [bold]{summary['assets']}[/bold] assets · "
        f"[green]{summary['fully_covered']}[/green] fully covered · "
        f"[red]{summary['untested']}[/red] untested · "
        f"avg [cyan]{summary['avg_pct']}%[/cyan]\n"
    )


@app.command("verify-audit")
def verify_audit(session: Path = typer.Option(..., "--session", "-s")) -> None:
    """Verify the hash chain of a session's audit.jsonl."""
    path = session / "audit.jsonl"
    if not path.exists():
        console.print(f"[red]no audit log at {path}[/red]")
        raise typer.Exit(code=1)
    log = AuditLog(path)
    ok, n = log.verify()
    if ok:
        console.print(f"[green]audit OK — {n} records[/green]")
    else:
        console.print(f"[bold red]audit chain BROKEN at record {n}[/bold red]")
        raise typer.Exit(code=1)


@app.command("list-tools")
def list_tools() -> None:
    """List every registered tool and its category."""
    for name in default_registry.names():
        inst = default_registry.get(name)
        spec = inst.spec
        console.print(
            f"  [bold]{spec.name:<12}[/bold] binary={spec.binary:<10} "
            f"category={spec.category} modes={spec.supports_modes}"
        )


@app.command("optic-up")
def optic_up(
    config: Path = typer.Option("config/config.yaml", "--config", "-c"),
    status_only: bool = typer.Option(False, "--status", help="start, print status, then stop (no supervise loop)"),
) -> None:
    """Bring up managed OPTIC: spawn and supervise the proxy (+ MCP server over
    HTTP), then hold until Ctrl-C, tearing the children down on exit.

    Reads ``optic.managed`` from the config. Enable it and set the launch
    commands there first (the proxy_command is required; mcp_command too over
    http transport). pentagent keeps OPTIC a separate, vendored process — this
    only starts and stops it.
    """
    import time as _time

    from .optic import ManagedOptic, ManagedOpticError

    if not config.exists():
        console.print(f"[red]config not found:[/red] {config}")
        raise typer.Exit(code=2)
    settings = Settings.load(config)
    if not settings.optic.managed.enabled:
        console.print("[yellow]optic.managed.enabled is false[/yellow] — nothing to start.")
        raise typer.Exit(code=1)

    try:
        sup = ManagedOptic.from_settings(settings).start()
    except ManagedOpticError as e:
        console.print(f"[red]managed OPTIC failed to start:[/red] {e}")
        raise typer.Exit(code=1)

    for child in sup.status()["children"]:
        console.print(
            f"[green]{child['name']}[/green] pid={child['pid']} "
            f"{child['host']}:{child['port']} alive={child['alive']}"
        )
    if status_only:
        sup.stop()
        return
    console.print("[dim]managed OPTIC running — Ctrl-C to stop[/dim]")
    try:
        while True:
            _time.sleep(1.0)
            sup.check()
    except KeyboardInterrupt:
        console.print("\n[dim]stopping managed OPTIC…[/dim]")
    except Exception as e:  # a child died
        console.print(f"[red]{e}[/red]")
    finally:
        sup.stop()


@app.command("host-header")
def host_header(
    canary: str = typer.Option(None, "--canary", help="attacker host to plant (default: random *.pentagent-oob.test)"),
) -> None:
    """Print host-header injection / cache-poisoning probe header sets.

    Shows the candidate request-header sets to send (one per header, plus the
    X-Forwarded-Host bypass), each carrying a unique canary host. After sending
    through OPTIC, feed the responses to `pentagent.exploit.hostheader.detect_host_injection`:
    the canary reflected in a Location or body URL confirms injection, and a
    cacheable such response escalates to cache poisoning.
    """
    from .exploit import hostheader as _hh

    host = canary or _hh.new_host_canary()
    console.print(f"[green]host-header probes[/green] canary: [bold]{host}[/bold]\n")
    for s in _hh.host_header_payloads(host):
        for name, value in s.items():
            console.print(f"  {name}: {value}")
    console.print(
        "\n[dim]look for the canary reflected in a Location header or an absolute "
        "URL in the body; a cacheable such response = cache poisoning.[/dim]"
    )


@app.command("oob-listen")
def oob_listen(
    host: str = typer.Option("127.0.0.1", "--host", help="interface to bind"),
    port: int = typer.Option(0, "--port", help="port (0 = ephemeral)"),
    base_host: str = typer.Option(None, "--base-host", help="domain suffix for <token>.<base> canaries"),
) -> None:
    """Run the out-of-band interaction listener to confirm blind SSRF/XXE/RCE.

    Prints a sample canary to embed in a payload, then logs each callback the
    target makes (correlated by token). Ctrl-C to stop. Bind to a routable
    interface (or front it with a public forwarder) to catch a remote target.
    """
    import time as _time

    from .oob import OOBListener

    lis = OOBListener(host=host, port=port, base_host=base_host).start()
    sample = lis.new_canary()
    console.print(f"[green]OOB listener[/green] http://{lis.host}:{lis.port}")
    console.print(f"  sample canary token: [bold]{sample['token']}[/bold]")
    console.print(f"  callback URL:  {sample['url']}")
    console.print(f"  callback host: {sample['host']}")
    console.print("[dim]waiting for interactions — Ctrl-C to stop[/dim]\n")
    seen = 0
    try:
        while True:
            _time.sleep(0.5)
            hits = lis.interactions()
            for it in hits[seen:]:
                console.print(
                    f"[bold red]HIT[/bold red] token={it.token or '?'} "
                    f"{it.method} {it.path} from {it.remote} (Host: {it.host})"
                )
            seen = len(hits)
    except KeyboardInterrupt:
        console.print(f"\n[dim]stopped — {seen} interaction(s) recorded[/dim]")
    finally:
        lis.stop()


@app.command("xxe")
def xxe(
    file: str = typer.Option("file:///etc/passwd", "--file", help="file URI for the in-band read payload"),
    oob: bool = typer.Option(False, "--oob", help="also run a listener and print+await a blind OOB payload"),
    host: str = typer.Option("127.0.0.1", "--host", help="OOB listener interface"),
    port: int = typer.Option(0, "--port", help="OOB listener port (0 = ephemeral)"),
    wait: float = typer.Option(10.0, "--wait", help="seconds to wait for an OOB callback"),
    external_dtd: bool = typer.Option(False, "--external-dtd", help="use the external-DTD stage-1 form"),
) -> None:
    """Generate XXE probe payloads (in-band file read + optional blind OOB).

    Prints the XML to drop into an XML/SOAP request body. These are *probes* to
    send through OPTIC under the sender's guardrails — this command only builds
    them (and, with --oob, stands up a listener to confirm a blind callback).
    The entity-expansion / billion-laughs DoS family is excluded by policy.
    """
    from .exploit import xxe as _xxe

    inband = _xxe.xxe_file_read(file)
    console.print("[green]in-band XXE[/green] (evaluator: xxe_file)")
    console.print(f"  Content-Type: {inband.content_type}")
    console.print(f"  look for: {inband.what_to_look_for}")
    console.print(inband.body + "\n")

    if not oob:
        return

    from .oob import OOBListener

    with OOBListener(host=host, port=port) as lis:
        payload = _xxe.oob_probe(lis, external_dtd=external_dtd)
        console.print(f"[green]blind OOB XXE[/green] listener http://{lis.host}:{lis.port}")
        console.print(f"  token: [bold]{payload.token}[/bold]")
        console.print(f"  look for: {payload.what_to_look_for}")
        console.print(payload.body + "\n")
        console.print(f"[dim]waiting up to {wait:g}s for a callback…[/dim]")
        verdict = _xxe.confirm_oob(lis, payload.token, timeout=wait)
        if verdict.confirmed:
            console.print(f"[bold red]CONFIRMED[/bold red] {verdict.signal}")
        else:
            console.print(f"[yellow]no callback[/yellow] — {verdict.signal}")


@app.command("jwt")
def jwt_audit_cmd(
    token: str = typer.Argument(..., help="A JWT, or a file/blob that contains one or more."),
) -> None:
    """Statically audit JWT(s) for weak alg, remote-key headers, expiry and
    leaky claims. Read-only and offline — it decodes the public segments and
    verifies nothing, sends nothing. Pass a token directly, or a path/blob to
    scan for every JWT inside it.
    """
    from .auth.jwt_audit import audit_jwt, audit_text, decode_jwt

    # Accept a file path, otherwise treat the argument itself as text.
    blob = token
    p = Path(token)
    try:
        if p.exists() and p.is_file():
            blob = p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        pass

    _SEV_COLOUR = {"critical": "red", "high": "red", "medium": "yellow", "low": "cyan", "info": "dim"}
    results = audit_text(blob)
    # If the whole argument is itself one token, audit_text may miss a trailing
    # malformed signature; fall back to a direct audit.
    if not results and decode_jwt(blob.strip()):
        issues = audit_jwt(blob.strip())
        if issues:
            results = [(blob.strip(), issues)]

    if not results:
        console.print("[dim]no JWT issues found (not a JWT, or nothing notable).[/dim]")
        return
    for tok, issues in results:
        head = tok[:24] + "…" if len(tok) > 24 else tok
        console.print(f"\n[bold]{head}[/bold]  ({len(issues)} issue(s))")
        for i in issues:
            c = _SEV_COLOUR.get(i.severity, "white")
            console.print(f"  [{c}]{i.severity.upper():<8}[/{c}] {i.title}")
            if i.detail:
                console.print(f"           [dim]{i.detail}[/dim]")
    console.print()


@app.command("jwt-forge")
def jwt_forge_cmd(
    token: str = typer.Argument(..., help="A JWT to forge bypass variants from."),
    secret: list[str] = typer.Option(None, "--secret", help="HS secret(s) to try (repeatable)."),
    pubkey: Path = typer.Option(None, "--pubkey", help="PEM public key for RS→HS key confusion."),
    claim: list[str] = typer.Option(None, "--claim", help="Tamper a claim as key=value (repeatable)."),
) -> None:
    """Mint JWT verification-bypass variants (alg=none, weak-HMAC, RS→HS key
    confusion), optionally tampering claims. Prints the forged tokens to replay
    against the target (as an OPTIC PoC). Produces tokens only — sends nothing.
    """
    from .auth.jwt_forge import forge_variants

    claims: dict = {}
    for c in claim or []:
        if "=" in c:
            k, v = c.split("=", 1)
            # best-effort typing: true/false/int stay useful in claims
            if v.lower() in ("true", "false"):
                claims[k] = v.lower() == "true"
            elif v.lstrip("-").isdigit():
                claims[k] = int(v)
            else:
                claims[k] = v
    pem = None
    if pubkey is not None:
        if not pubkey.exists():
            console.print(f"[red]pubkey not found: {pubkey}[/red]")
            raise typer.Exit(code=1)
        pem = pubkey.read_text(encoding="utf-8")

    variants = forge_variants(token, public_key_pem=pem, secrets=tuple(secret) if secret else None,
                              claims=claims or None)
    if not variants:
        console.print("[dim]not a JWT, or nothing to forge.[/dim]")
        return
    if claims:
        console.print(f"[cyan]tampered claims:[/cyan] {claims}")
    for label, tok in variants:
        console.print(f"\n[bold]{label}[/bold]")
        console.print(f"  {tok}")
    console.print(
        f"\n[dim]{len(variants)} variant(s). Swap into Authorization: Bearer and replay "
        "through OPTIC; a 2xx/authorized response confirms the bypass.[/dim]\n"
    )


def engage_kill_switch(session_dir: Path, filename: str = "STOP") -> Path:
    """Create the sender's kill-switch file in a session dir. The running
    agent's PocSender checks for this file before every send and halts the
    moment it appears, leaving queued PoCs in OPTIC for review. Returns the
    path written."""
    session_dir = Path(session_dir)
    session_dir.mkdir(parents=True, exist_ok=True)
    ks = session_dir / filename
    ks.write_text("stop\n")
    return ks


@app.command("stop")
def stop(
    session: Path = typer.Argument(..., help="Session directory of the run to halt."),
    config: Path = typer.Option("config/config.yaml", "--config", "-c"),
) -> None:
    """Engage the kill switch for a running session: halts OPTIC PoC sending
    immediately. Queued PoCs stay in OPTIC's store for review."""
    filename = "STOP"
    if config.exists():
        try:
            filename = Settings.load(config).optic.send.kill_switch_file
        except Exception:
            pass
    ks = engage_kill_switch(session, filename)
    console.print(f"[bold red]kill switch engaged[/bold red] → {ks} (sending will halt)")


@app.command("import-openapi")
def import_openapi(
    session: Path = typer.Argument(..., help="session directory (holds knowledge.db)"),
    spec: str = typer.Argument(..., help="path to an OpenAPI/Swagger spec, or an http(s) URL"),
    base_url: str = typer.Option("", "--base-url", help="webapp base_url to attach endpoints to"),
) -> None:
    """Ingest an OpenAPI/Swagger spec into a session's knowledge graph.

    Materialises every path + method + parameter as an Endpoint ready for
    parameter-level testing. Attaches to the webapp whose base_url matches
    --base-url, else the first webapp in the store.
    """
    from .api import parse_openapi, to_observation
    from .memory import KnowledgeStore

    kdb = session / "knowledge.db"
    if not kdb.exists():
        console.print(f"[red]no knowledge.db at {kdb}[/red]")
        raise typer.Exit(code=1)

    if spec.startswith(("http://", "https://")):
        try:
            import httpx
            text = httpx.get(spec, timeout=15.0, verify=False, follow_redirects=True).text
        except Exception as e:
            console.print(f"[red]could not fetch spec: {e}[/red]")
            raise typer.Exit(code=1)
    else:
        p = Path(spec)
        if not p.exists():
            console.print(f"[red]spec file not found: {p}[/red]")
            raise typer.Exit(code=1)
        text = p.read_text()

    try:
        endpoints = parse_openapi(text)
    except Exception as e:
        console.print(f"[red]failed to parse spec: {e}[/red]")
        raise typer.Exit(code=1)
    if not endpoints:
        console.print("[yellow]no endpoints found in spec[/yellow]")
        raise typer.Exit(code=0)

    store = KnowledgeStore(kdb)
    try:
        webapps = store.webapps()
        target = None
        if base_url:
            target = next((w for w in webapps if w.base_url == base_url), None)
        target = target or (webapps[0] if webapps else None)
        if target is None or target.id is None:
            console.print("[red]no webapp in the store to attach endpoints to; "
                          "run a scan first or pass --base-url[/red]")
            raise typer.Exit(code=1)
        counts = store.commit(to_observation(endpoints, target.id))
    finally:
        store.close()
    console.print(f"[green]imported[/green] {len(endpoints)} endpoint(s) "
                  f"→ {target.base_url} ({counts['endpoints']} committed)")


@app.command()
def skills(
    show: str = typer.Option("", "--show", help="print the full text of a skill/agent by name"),
) -> None:
    """List the built-in pentesting skills and agent definitions (editable
    markdown playbooks the planner reasons with), or print one with --show."""
    from .skills import load_default_library
    lib = load_default_library()
    if show:
        s = lib.get(show) or lib.agent(show)
        if s is None:
            console.print(f"[red]no skill or agent named {show!r}[/red]")
            console.print(f"[dim]available: {', '.join(lib.names())}[/dim]")
            raise typer.Exit(code=1)
        console.print(f"[bold cyan]{s.name}[/bold cyan] ([dim]{s.kind}[/dim])\n")
        console.print(s.body)
        return
    console.print("[bold]Pentesting skills (per-phase playbooks)[/bold]")
    for s in sorted(lib.skills(), key=lambda x: x.phase):
        console.print(f"  [cyan]{s.name:<20}[/cyan] [dim]{s.phase:<7}[/dim] {s.description}")
    console.print("\n[bold]Agents (specialist roles)[/bold]")
    for a in sorted(lib.agents(), key=lambda x: x.role):
        console.print(f"  [magenta]{a.role:<14}[/magenta] {a.description}")
    console.print("\n[dim]pentagent skills --show <name> to read one in full[/dim]")


@app.command()
def kb(
    query: str = typer.Argument(None, help="query to retrieve relevant knowledge for"),
    k: int = typer.Option(5, "--k", help="number of chunks to return"),
    source: list[str] = typer.Option([], "--source", help="extra reference dir of *.md (repeatable)"),
    list_: bool = typer.Option(False, "--list", help="list indexed sources and chunk counts"),
) -> None:
    """Query the retrieval knowledge base (skills library + optional sources).

    BM25 ranking, fully offline — no API key or vector DB. Use `--source` to
    index your own reference markdown (write-ups, cheatsheets) alongside the
    built-in playbooks.
    """
    from collections import Counter

    from .rag import KnowledgeBase

    base = KnowledgeBase.default(extra_dirs=list(source))
    if list_ or not query:
        by_src: Counter[str] = Counter(c.source for c in base.chunks)
        console.print(f"[bold]knowledge base[/bold]: {len(base)} chunk(s) across {len(by_src)} source(s)")
        for src, n in by_src.most_common():
            console.print(f"  [cyan]{src}[/cyan] [dim]{n} chunk(s)[/dim]")
        if not query:
            return
    hits = base.retrieve(query, k=k)
    if not hits:
        console.print(f"[dim]no matches for {query!r}[/dim]")
        return
    console.print(f"\n[bold]top {len(hits)} for[/bold] [italic]{query}[/italic]")
    for chunk, score in hits:
        console.print(f"\n[green]{score:.2f}[/green] [cyan]{chunk.source}[/cyan] — [bold]{chunk.title}[/bold]")
        body = chunk.text if len(chunk.text) <= 500 else chunk.text[:500] + " …"
        console.print(f"[dim]{body}[/dim]")


def main() -> None:  # pragma: no cover
    try:
        app()
    except KeyboardInterrupt:
        console.print("[yellow]interrupted[/yellow]")
        sys.exit(130)


if __name__ == "__main__":  # pragma: no cover
    main()
