"""Live session monitoring — a read-only dashboard over a run's own receipts.

ARTEX's most useful surface is its live view of a running engagement. We have
the same data already: ``knowledge.db`` (the asset/finding graph), the
hash-chained ``audit.jsonl`` (every proposed/executed/rejected action, phase
transition, and OPTIC PoC receipt), and the report artifacts. This module turns
those into a single :class:`SessionSnapshot` and renders it, so a run can be
watched live (``pentagent monitor``) or summarised after the fact
(``pentagent status``) from one code path.

It is strictly read-only and tolerant of partial/in-flight writes: a snapshot
can be taken while the orchestrator is still appending.
"""
from __future__ import annotations

import json
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_SEV_ORDER = ("critical", "high", "medium", "low", "info", "informational")
_RISK_COLOUR = {
    "CRITICAL": "bold red",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW": "cyan",
    "INFORMATIONAL": "dim",
    "INFO": "dim",
}


def _sev_str(sev: Any) -> str:
    return sev.value if hasattr(sev, "value") else str(sev)


@dataclass
class SessionSnapshot:
    name: str
    running: bool = False
    overall_risk: str = "INFORMATIONAL"
    sev_counts: dict[str, int] = field(default_factory=dict)
    graph: dict[str, int] = field(default_factory=dict)
    phases: list[str] = field(default_factory=list)
    tool_counts: dict[str, int] = field(default_factory=dict)
    event_counts: dict[str, int] = field(default_factory=dict)
    top_findings: list[tuple[str, str]] = field(default_factory=list)
    artifacts: list[tuple[str, str]] = field(default_factory=list)
    seed_targets: list[str] = field(default_factory=list)
    program_name: str | None = None
    authorized_by: str | None = None
    elapsed_s: float | None = None
    last_activity_s: float | None = None  # seconds since the last audit record
    stop_reason: str | None = None
    optic_connected: bool = False
    pocs_sent: int = 0
    audit_ok: bool | None = None  # hash-chain verify result

    @property
    def risk_colour(self) -> str:
        return _RISK_COLOUR.get(self.overall_risk, "dim")


def read_snapshot(session_dir: Path, *, verify_audit: bool = False) -> SessionSnapshot:
    """Build a :class:`SessionSnapshot` from a session directory."""
    session_dir = Path(session_dir)
    snap = SessionSnapshot(name=session_dir.name)

    # --- knowledge graph ------------------------------------------------
    kdb = session_dir / "knowledge.db"
    findings: list[Any] = []
    if kdb.exists():
        from ..memory import KnowledgeStore

        store = KnowledgeStore(kdb)
        try:
            hosts = store.hosts()
            webapps = store.webapps()
            endpoints = store.endpoints()
            services = store.services()
            findings = store.findings()
        finally:
            store.close()
        snap.graph = {
            "hosts": len(hosts),
            "webapps": len(webapps),
            "endpoints": len(endpoints),
            "services": len(services),
            "findings": len(findings),
        }

    sev_counts: Counter[str] = Counter()
    for f in findings:
        sev_counts[_sev_str(f.severity)] += 1
    snap.sev_counts = dict(sev_counts)
    for s in _SEV_ORDER:
        if sev_counts.get(s, 0) > 0:
            snap.overall_risk = "INFORMATIONAL" if s in ("info", "informational") else s.upper()
            break

    if findings:
        rank = {s: i for i, s in enumerate(_SEV_ORDER)}
        top = sorted(
            findings,
            key=lambda f: (rank.get(_sev_str(f.severity), 99), -getattr(f, "confidence", 0.0)),
        )[:5]
        snap.top_findings = [(_sev_str(f.severity).upper(), f.title) for f in top]

    # --- audit timeline -------------------------------------------------
    audit_path = session_dir / "audit.jsonl"
    tool_counts: Counter[str] = Counter()
    event_counts: Counter[str] = Counter()
    start_ts = end_ts = last_ts = None
    if audit_path.exists():
        for line in audit_path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            evt = rec.get("event", "")
            # AuditLog stores the body under "payload".
            data = rec.get("payload", rec.get("data", {})) or {}
            ts = rec.get("ts")
            if ts is not None:
                last_ts = ts
            event_counts[evt] += 1
            if evt == "session_start":
                start_ts = ts
                if data.get("seed_targets"):
                    snap.seed_targets = list(data["seed_targets"])
                snap.program_name = data.get("program_name")
                snap.authorized_by = data.get("authorized_by")
            elif evt == "session_end":
                end_ts = ts
                snap.stop_reason = data.get("reason")
            elif evt == "iter_summary":
                tool = (data.get("action") or {}).get("tool", "")
                if tool:
                    tool_counts[tool] += 1
            elif evt == "phase_transition":
                to_ph = data.get("to", "")
                if to_ph and (not snap.phases or snap.phases[-1] != to_ph):
                    snap.phases.append(to_ph)
            elif evt == "optic_connected":
                snap.optic_connected = True
            elif evt == "poc_sent":
                snap.pocs_sent += 1

    snap.tool_counts = dict(tool_counts)
    snap.event_counts = dict(event_counts)
    snap.running = bool(start_ts is not None and end_ts is None)
    if start_ts is not None:
        ref = end_ts if end_ts is not None else (last_ts if last_ts is not None else time.time())
        try:
            snap.elapsed_s = float(ref) - float(start_ts)
        except (TypeError, ValueError):
            pass
    if last_ts is not None:
        try:
            snap.last_activity_s = max(0.0, time.time() - float(last_ts))
        except (TypeError, ValueError):
            pass

    # --- report artifacts ----------------------------------------------
    for kind, fname in [("markdown", "report.md"), ("json", "report.json"), ("html", "report.html")]:
        p = session_dir / fname
        if p.exists():
            snap.artifacts.append((kind, str(p)))

    if verify_audit and audit_path.exists():
        try:
            from ..safety import AuditLog

            ok, _ = AuditLog(audit_path).verify()
            snap.audit_ok = ok
        except Exception:
            snap.audit_ok = None

    return snap


def _fmt_elapsed(seconds: float | None) -> str:
    if seconds is None:
        return "—"
    m, s = divmod(int(seconds), 60)
    h, m = divmod(m, 60)
    if h:
        return f"{h}h{m:02d}m"
    if m:
        return f"{m}m{s:02d}s"
    return f"{s}s"


def render_dashboard(snap: SessionSnapshot):
    """Return a Rich renderable for ``snap`` (a Group of panels/tables)."""
    from rich.console import Group
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text

    # Header line: status + risk + timing.
    if snap.running:
        state = Text("● RUNNING", style="bold green")
    elif snap.stop_reason:
        state = Text(f"■ DONE ({snap.stop_reason})", style="dim")
    else:
        state = Text("■ IDLE", style="dim")
    header = Table.grid(expand=True)
    header.add_column(justify="left")
    header.add_column(justify="right")
    risk = Text(snap.overall_risk, style=snap.risk_colour)
    left = Text.assemble(state, "   risk: ", risk)
    timing = f"elapsed {_fmt_elapsed(snap.elapsed_s)}"
    if snap.running and snap.last_activity_s is not None:
        timing += f" · last activity {_fmt_elapsed(snap.last_activity_s)} ago"
    header.add_row(left, Text(timing, style="dim"))

    # Findings by severity.
    ft = Table.grid(padding=(0, 2))
    if snap.sev_counts:
        cells = []
        for s in _SEV_ORDER:
            n = snap.sev_counts.get(s, 0)
            if n:
                col = _RISK_COLOUR.get(s.upper(), "dim")
                cells.append(Text(f"{s}={n}", style=col))
        ft.add_row(*(cells or [Text("no findings yet", style="dim")]))
    else:
        ft.add_row(Text("no findings yet", style="dim"))

    graph_line = "  ".join(f"{k}:{v}" for k, v in snap.graph.items()) or "empty"

    body = Table.grid(padding=(0, 1))
    body.add_column(style="bold", justify="right")
    body.add_column()
    body.add_row("graph", graph_line)
    if snap.phases:
        body.add_row("phases", " → ".join(snap.phases))
    if snap.seed_targets:
        body.add_row("targets", ", ".join(snap.seed_targets))
    optic = "connected" if snap.optic_connected else "off"
    body.add_row("optic", f"{optic} · {snap.pocs_sent} PoC(s) sent")
    if snap.audit_ok is not None:
        body.add_row("audit", "[green]chain ok[/green]" if snap.audit_ok else "[red]CHAIN BROKEN[/red]")

    # Tool inventory.
    tools_tbl = Table(title="tool runs", title_style="bold", expand=False, box=None)
    tools_tbl.add_column("tool")
    tools_tbl.add_column("n", justify="right")
    for tool, n in Counter(snap.tool_counts).most_common(12):
        tools_tbl.add_row(tool, str(n))
    if not snap.tool_counts:
        tools_tbl.add_row("[dim]none yet[/dim]", "")

    # Top findings.
    find_tbl = Table(title="top findings", title_style="bold", expand=False, box=None)
    find_tbl.add_column("sev")
    find_tbl.add_column("title")
    for sev, title in snap.top_findings:
        col = _RISK_COLOUR.get(sev, "dim")
        find_tbl.add_row(Text(sev, style=col), title)
    if not snap.top_findings:
        find_tbl.add_row("[dim]—[/dim]", "[dim]no findings yet[/dim]")

    inner = Table.grid(expand=True)
    inner.add_column(ratio=1)
    inner.add_column(ratio=1)
    inner.add_row(tools_tbl, find_tbl)

    arts = ""
    if snap.artifacts:
        arts = "\n" + "  ".join(f"[dim]{k}:{p}[/dim]" for k, p in snap.artifacts)

    subtitle = snap.program_name or ""
    return Panel(
        Group(header, "", ft, "", body, "", inner, arts),
        title=f"session {snap.name}",
        subtitle=subtitle,
        border_style=snap.risk_colour if snap.overall_risk != "INFORMATIONAL" else "blue",
    )


__all__ = ["SessionSnapshot", "read_snapshot", "render_dashboard"]
