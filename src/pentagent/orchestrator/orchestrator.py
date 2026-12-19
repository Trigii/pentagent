"""The central loop: observe → plan → act → parse → update → iterate.

Keeps no state of its own — everything observable is in the KnowledgeStore
and everything recorded is in the AuditLog. That makes a session
resumable and fully reproducible from disk.

**Concurrency model.** Each iteration picks up to `parallel_actions`
signature-distinct candidates and dispatches them through a thread pool.
Subprocess tool runs are overwhelmingly I/O-bound (waiting on nmap/nuclei
to finish their own work), so threads give near-linear speedup without
touching the GIL. Safety layers are inside `Executor.run()` and are
thread-safe (AuditLog and RateLimiter both hold their own locks).

**Stall detection.** If `stall_patience` consecutive iterations commit
zero new entities AND produce no new candidates, the session ends with
`stop_reason='no_progress'` rather than burning wallclock on identical
nuclei sweeps.

**Cache handling.** Cache hits return a ToolResult with `argv=[]`; we
skip parse+commit for those so an empty stdout doesn't churn the DB or
drown the logs in `committed 0` lines.
"""
from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor, Future
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..config import Settings
from ..llm import LLMClient
from ..logging_setup import get_logger
from ..memory import Host, KnowledgeStore, Observation, WebApp
from ..parsers import parse_for
from ..safety import AuditLog, RateLimiter, Scope, ScopeGuard
from ..safety.scope import ScopeViolation
from ..strategy import Action, HeuristicPlanner, HybridPlanner, LLMPlanner
from ..strategy.phases import Phase, dominant_phase, phase_of
from ..strategy.specialists import SpecialistTeam
from ..knowledge import map_tool
from ..enrichment import CVEEnricher, enrich_webapps_and_services
from ..tools import Executor, ExecutionError, default_registry


logger = get_logger(__name__)


@dataclass
class SessionBudget:
    max_iterations: int
    wallclock_seconds: int
    max_cost_usd: float
    started_at: float = field(default_factory=time.time)
    iterations: int = 0
    spent_usd: float = 0.0

    def tick(self, n: int = 1) -> None:
        self.iterations += n

    def wall_remaining(self) -> float:
        return self.wallclock_seconds - (time.time() - self.started_at)

    def exhausted(self) -> tuple[bool, str]:
        if self.iterations >= self.max_iterations:
            return True, "max_iterations"
        if self.wall_remaining() <= 0:
            return True, "wallclock"
        if self.spent_usd >= self.max_cost_usd > 0:
            return True, "cost_cap"
        return False, ""

    def snapshot(self) -> dict:
        return {
            "iterations": self.iterations,
            "wall_remaining_s": round(self.wall_remaining(), 1),
            "spent_usd": round(self.spent_usd, 4),
            "max_iterations": self.max_iterations,
            "max_cost_usd": self.max_cost_usd,
        }


class Orchestrator:
    def __init__(
        self,
        *,
        settings: Settings,
        scope: Scope,
        planner_llm: LLMClient | None,
        session_dir: Path,
        seed_targets: list[str],
        parallel_actions: int | None = None,
        stall_patience: int = 3,
    ) -> None:
        self.settings = settings
        self.scope = scope
        self.session_dir = session_dir
        self.seed_targets = seed_targets
        self.parallel_actions = int(
            parallel_actions if parallel_actions is not None
            else getattr(settings.session, "parallel_actions", 4) or 4
        )
        self.stall_patience = int(stall_patience)

        session_dir.mkdir(parents=True, exist_ok=True)
        self.store = KnowledgeStore(session_dir / "knowledge.db")
        self.audit = AuditLog(session_dir / "audit.jsonl")
        self.rate_limiter = RateLimiter(
            per_host_rps=settings.safety.per_host_rate_limit_rps,
            global_rps=settings.safety.global_rate_limit_rps,
        )
        self.scope_guard = ScopeGuard(
            scope,
            deny_private_unless_explicit=settings.safety.deny_private_ranges_unless_explicit,
        )
        self.executor = Executor(
            registry=default_registry,
            scope_guard=self.scope_guard,
            rate_limiter=self.rate_limiter,
            audit=self.audit,
            store=self.store,
            session_mode=settings.session.mode,
        )
        heuristics = HeuristicPlanner(settings, scope)
        # Load the editable markdown skill library once and give it to the LLM
        # planner, so each phase is reasoned about with its playbook in context.
        from ..skills import load_default_library
        self.skills = load_default_library()
        # Optional retrieval-augmented planning: build a KB from the skills
        # library (+ any configured source dirs) once and hand it to the planner.
        self.kb = None
        rag_cfg = getattr(settings, "rag", None)
        if rag_cfg is not None and rag_cfg.enabled:
            try:
                from ..rag import KnowledgeBase
                self.kb = KnowledgeBase.default(extra_dirs=list(rag_cfg.sources))
                logger.info(f"[dim]RAG knowledge base: {len(self.kb)} chunk(s)[/dim]")
            except Exception as e:  # never block a run on KB build
                logger.warning(f"RAG KB disabled (build failed): {e}")
                self.kb = None
        llm_planner = (
            LLMPlanner(
                llm=planner_llm, skills=self.skills,
                kb=self.kb, kb_top_k=(rag_cfg.top_k if rag_cfg else 4),
            )
            if planner_llm else None
        )
        self.planner = HybridPlanner(heuristics=heuristics, llm_planner=llm_planner)
        self.llm_planner = llm_planner

        # The controller dispatches each iteration's batch to the specialist
        # that owns the current phase (enumerate / exploit / post-exploit).
        self.team = SpecialistTeam()

        # Authenticated scanning: one credential set, attached to every tool
        # invocation and every OPTIC probe so the run acts as a logged-in user.
        from ..auth import AuthProfile
        self.auth = AuthProfile.from_config(getattr(settings, "auth", None))
        if self.auth.active:
            logger.info(f"[cyan]auth[/cyan] authenticated scanning on "
                        f"({len(self.auth.header_pairs())} header(s))")

        # OPTIC integration (optional). When enabled, build the MCP client,
        # the PoC sender, and the analyst that distils OPTIC's evidence (DB1)
        # into this KnowledgeStore (DB2). All best-effort: a connection
        # failure logs and leaves the run working exactly as standalone.
        self.optic = None
        self.sender = None
        self.analyst = None
        self._exploiter = None
        self._postexploiter = None
        self._exploited: set[str] = set()
        self._optic_cursor = 0
        self._postexploit_cursor = 0
        if getattr(settings, "optic", None) and settings.optic.enabled:
            self._init_optic()

        self.budget = SessionBudget(
            max_iterations=settings.session.max_iterations,
            wallclock_seconds=settings.session.wallclock_minutes * 60,
            max_cost_usd=settings.session.max_cost_usd,
        )

        # CVE enrichment — one instance per session, cached on disk so
        # repeated iterations against the same tech don't burn NVD quota.
        import os
        api_key_env = settings.enrichment.cve.api_key_env
        api_key = os.environ.get(api_key_env) if api_key_env else None
        self.cve_enricher = CVEEnricher(
            cache_path=session_dir / "cve_cache.json",
            enabled=settings.enrichment.cve.enabled,
            timeout_s=settings.enrichment.cve.timeout_s,
            min_cvss=settings.enrichment.cve.min_cvss,
            api_key=api_key,
        )
        # Per-session dedup so we don't re-file the same CVE finding each iter
        self._cve_seen: set[str] = set()

        # Standalone misconfig scanner (security headers + CORS). Skipped when
        # OPTIC is wired (OPTIC's passive checks cover it) or disabled in config.
        self._misconfig = None
        self._misconfig_done: set[int] = set()
        mc = getattr(settings, "misconfig", None)
        if mc and mc.enabled and not (getattr(settings, "optic", None) and settings.optic.enabled):
            from ..misconfig.scanner import MisconfigScanner
            self._misconfig = MisconfigScanner(
                check_cors=mc.cors,
                auth_headers=self.auth.header_pairs() if self.auth.active else None,
            )

        # Tools whose binary is missing get marked dead for the rest of the
        # session. Otherwise the planner proposes them every iteration, we
        # burn a thread-pool slot to fail fast, and the log fills with
        # identical warnings. Stops the "katana failed x6" noise.
        self._dead_tools: set[str] = set()

        # Authorization banner — burned into the audit log
        self.audit.log(
            "session_start",
            {
                "program_name": scope.program_name,
                "authorized_by": scope.authorized_by,
                "authorized_on": scope.authorized_on,
                "authorization_source": scope.authorization_source,
                "operator": scope.operator,
                "seed_targets": seed_targets,
                "mode": settings.session.mode,
                "session_dir": str(session_dir),
                "parallel_actions": self.parallel_actions,
            },
        )

    # ---------------------------------------------------------------- optic
    def _init_optic(self) -> None:
        """Best-effort OPTIC wiring. Connects the MCP transport, builds the
        PoC sender and the analyst. Any failure (no server, missing `mcp`
        extra) logs and leaves optic/sender/analyst as None so the run
        continues exactly as a standalone session."""
        oc = self.settings.optic
        try:
            from ..optic import OpticClient, PocSender
            from ..optic.transport import connect
            from ..analyst import Analyst

            transport = connect(
                oc.transport, url=oc.mcp_url,
                command=oc.stdio_command, args=list(oc.stdio_args),
            )
            self._optic_transport = transport
            self.optic = OpticClient(transport)
            ks_path = self.session_dir / oc.send.kill_switch_file
            self.sender = PocSender(
                client=self.optic,
                scope_guard=self.scope_guard,
                rate_limiter=self.rate_limiter,
                proxy_url=oc.send.proxy_url,
                default_scheme=oc.send.default_scheme,
                auto_send=oc.send.auto_send,
                max_requests=oc.send.max_requests,
                max_concurrency=oc.send.max_concurrency,
                kill_switch_path=ks_path,
                timeout_s=oc.send.timeout_s,
                verify_tls=oc.send.verify_tls,
                audit=self.audit,
            )
            self.analyst = Analyst(store=self.store, optic=self.optic, audit=self.audit)
            auth_headers = self.auth.header_pairs() if self.auth.active else None
            ec = self.settings.exploit
            if ec.enabled:
                from ..exploit import ActiveExploiter
                from ..exploit.payloads import DEFAULT_CLASSES
                self._exploiter = ActiveExploiter(
                    client=self.optic, sender=self.sender, audit=self.audit,
                    default_scheme=oc.send.default_scheme, auth_headers=auth_headers,
                    classes=tuple(ec.classes) if ec.classes else DEFAULT_CLASSES,
                    allow_oob=ec.allow_oob,
                )
            else:
                self._exploiter = None
                logger.info("[yellow]active exploitation disabled[/yellow] (exploit.enabled=false)")
            from ..postexploit import PostExploiter
            self._postexploiter = PostExploiter(
                client=self.optic, sender=self.sender,
                default_scheme=oc.send.default_scheme, auth_headers=auth_headers,
            )
            self._exploited: set[str] = set()
            self.audit.log("optic_connected", {
                "transport": oc.transport, "mcp_url": oc.mcp_url,
                "auto_send": oc.send.auto_send, "proxy_url": oc.send.proxy_url,
            })
            logger.info(
                f"[bold green]OPTIC connected[/bold green] "
                f"({oc.transport}) auto_send={oc.send.auto_send}"
            )
        except Exception as e:
            logger.warning(
                f"[yellow]OPTIC enabled but unavailable; continuing standalone:[/yellow] {e}"
            )
            self.audit.log("optic_unavailable", {"error": str(e)})
            self.optic = self.sender = self.analyst = self._exploiter = None
            self._postexploiter = None

    # ---------------------------------------------------------------- close
    def close(self) -> None:
        self.store.close()
        t = getattr(self, "_optic_transport", None)
        if t is not None:
            try:
                t.close()
            except Exception:
                logger.debug("optic transport close failed", exc_info=True)

    # ------------------------------------------------------------ bootstrap
    def _bootstrap_seeds(self) -> None:
        """Seed the knowledge graph with the Hosts/WebApps implied by the
        user-supplied seed targets. Without this, a leaf subdomain with no
        subfinder hits would leave the graph empty and the planner idle.

        For each seed we also attempt DNS resolution. Resolved IPs are
        recorded for reporting regardless of scope, but the planner will
        only schedule tools on IPs that pass ScopeGuard — out-of-scope IPs
        are annotated as "observed, not probed".
        """
        from urllib.parse import urlparse
        import socket

        obs = Observation(
            source_tool="bootstrap",
            notes="seed bootstrap: Host/WebApp for every --target plus DNS-resolved IPs",
        )
        seen_host_keys: set[tuple[str, str]] = set()

        for t in self.seed_targets:
            t = t.strip()
            if not t:
                continue
            if "://" in t:
                p = urlparse(t)
                scheme = p.scheme if p.scheme in ("http", "https") else "https"
                hostname = (p.hostname or "").lower()
                port = p.port
            else:
                scheme = "https"
                hostname = t.split("/", 1)[0].split(":", 1)[0].lower()
                port = None
            if not hostname:
                continue
            base_url = f"{scheme}://{hostname}" + (
                f":{port}" if port and port not in (80, 443) else ""
            )

            # Host for the hostname itself
            key = ("", hostname)
            if key not in seen_host_keys:
                seen_host_keys.add(key)
                obs.hosts.append(Host(hostname=hostname))
                host_ph = -(len(obs.hosts))
            else:
                host_ph = -(list(seen_host_keys).index(key) + 1)

            obs.webapps.append(
                WebApp(host_id=host_ph, scheme=scheme, base_url=base_url)
            )

            # DNS resolve — best-effort
            resolved: set[str] = set()
            try:
                for info in socket.getaddrinfo(hostname, None):
                    ip = info[4][0]
                    resolved.add(ip.split("%", 1)[0])
            except (socket.gaierror, UnicodeError, OSError) as e:
                logger.debug(f"DNS resolve failed for {hostname}: {e}")

            for ip in sorted(resolved):
                k = (ip, hostname)
                if k in seen_host_keys:
                    continue
                seen_host_keys.add(k)
                try:
                    self.scope_guard.check(ip)
                    obs.hosts.append(Host(ip=ip, hostname=hostname))
                except ScopeViolation:
                    obs.hosts.append(
                        Host(ip=ip, hostname=hostname, os_guess="OOS (resolved only)")
                    )

        counts = self.store.commit(obs)
        self.audit.log(
            "bootstrap",
            {"seeds": self.seed_targets, "committed": counts},
        )
        logger.info(
            f"[bold]bootstrap[/bold] seeds → {counts['hosts']} host(s), "
            f"{counts['webapps']} webapp(s) in graph"
        )

    # ---------------------------------------------------------- passive recon
    def _passive_recon(self) -> None:
        """Pre-planner sweep: enumerate subdomains via crt.sh and DNS for
        every seed apex, and register the in-scope ones as Host rows.

        This is step 1 of the standard pentesting methodology ("passive
        information gathering"). Runs before the planner's first tick so
        the graph already carries the full apex surface when tools like
        httpx/nmap are considered. Anything out-of-scope is silently
        skipped — we don't emit `observed only` rows here because the
        seed bootstrap already covers the canonical targets.

        Entirely best-effort: crt.sh unreachable or DNS timing out is a
        no-op. Cache lives next to the session so re-runs are cheap.
        """
        from ..enrichment import passive_recon
        from urllib.parse import urlparse

        cache_dir = self.session_dir / "passive_recon_cache"

        # Collect unique apex domains from seeds (strip IPs/ports/schemes)
        import ipaddress as _ip
        apexes: list[str] = []
        seen: set[str] = set()
        for t in self.seed_targets:
            t = t.strip()
            if not t:
                continue
            host = urlparse(t).hostname if "://" in t else (
                t.split("/", 1)[0].split(":", 1)[0]
            )
            host = (host or "").lower()
            if not host or "." not in host:
                continue
            try:
                _ip.ip_address(host)
                continue  # skip bare IPs — crt.sh takes domains
            except ValueError:
                pass
            if host in seen:
                continue
            seen.add(host)
            apexes.append(host)

        if not apexes:
            return

        obs = Observation(
            source_tool="passive-recon",
            notes="crt.sh + DNS enumeration of seed apex domains",
        )
        seen_host_keys: set[tuple[str, str]] = set()
        in_scope_subs = 0
        oos_subs = 0
        total_ips = 0

        for apex in apexes:
            try:
                result = passive_recon.enumerate_domain(apex, cache_dir=cache_dir)
            except Exception as e:
                logger.debug(f"passive recon failed for {apex}: {e}")
                continue
            for sub in result.subdomains:
                in_scope = False
                try:
                    self.scope_guard.check(sub)
                    in_scope = True
                except ScopeViolation:
                    oos_subs += 1
                    continue
                if not in_scope:
                    continue
                in_scope_subs += 1
                k = ("", sub)
                if k in seen_host_keys:
                    continue
                seen_host_keys.add(k)
                obs.hosts.append(Host(hostname=sub))
                for ip in result.resolved.get(sub, []):
                    k2 = (ip, sub)
                    if k2 in seen_host_keys:
                        continue
                    seen_host_keys.add(k2)
                    try:
                        self.scope_guard.check(ip)
                        obs.hosts.append(Host(ip=ip, hostname=sub))
                        total_ips += 1
                    except ScopeViolation:
                        pass

        counts = self.store.commit(obs) if seen_host_keys else {"hosts": 0}
        self.audit.log(
            "passive_recon",
            {
                "apexes": apexes,
                "in_scope_subs": in_scope_subs,
                "oos_subs": oos_subs,
                "ips": total_ips,
                "committed": counts,
            },
        )
        logger.info(
            f"[bold]passive-recon[/bold] {len(apexes)} apex → "
            f"{in_scope_subs} in-scope sub(s), {oos_subs} OOS, "
            f"{counts.get('hosts', 0)} new host(s)"
        )

    # ---------------------------------------------------------------- loop
    def run(self) -> dict[str, Any]:
        logger.info(f"[bold green]pentagent[/bold green] starting session {self.session_dir.name}")
        logger.info(
            f"[bold]program[/bold]={self.scope.program_name} "
            f"[bold]mode[/bold]={self.settings.session.mode} "
            f"[bold]parallel[/bold]={self.parallel_actions}"
        )
        self._bootstrap_seeds()
        # Passive-recon sweep: crt.sh CT + DNS. Best-effort, offline-safe.
        try:
            self._passive_recon()
        except Exception as e:
            logger.debug(f"passive_recon swallowed: {e}")
        stop_reason = "unknown"
        stall_counter = 0
        current_phase: Phase = Phase.recon
        phase_entity_counts: dict[str, dict[str, int]] = {}
        report_artifacts: dict = {}
        try:
            while True:
                exhausted, why = self.budget.exhausted()
                if exhausted:
                    stop_reason = why
                    break

                candidates = self.planner.propose(
                    self.store, self.seed_targets, budget=self.budget.snapshot()
                )
                if not candidates:
                    stop_reason = "no_more_actions"
                    break

                # Emit a phase-transition audit record if the dominant phase
                # in the candidate pool has advanced since last iteration.
                # This is observability — it does not gate execution.
                dom = dominant_phase(candidates)
                if dom > current_phase:
                    self.audit.log(
                        "phase_transition",
                        {"from": current_phase.label, "to": dom.label,
                         "candidates": len(candidates)},
                    )
                    logger.info(
                        f"[bold cyan]phase →[/bold cyan] "
                        f"{current_phase.label} → {dom.label}"
                    )
                    current_phase = dom

                # Controller dispatch: hand this iteration to the specialist
                # that owns the current (lowest) phase, and draw the batch
                # only from its claimed actions — so work proceeds
                # specialist-by-specialist rather than mixing phases. The
                # full candidate pool still drives phase/stall accounting.
                active = self.team.active(candidates)
                dispatch_pool = active.claim(candidates) if active else candidates
                if active:
                    self.audit.log(
                        "specialist_dispatch",
                        {"specialist": active.name,
                         "phase": dominant_phase(candidates).label,
                         "claimed": len(dispatch_pool), "candidates": len(candidates)},
                    )
                    logger.info(
                        f"[bold magenta]dispatch →[/bold magenta] {active.name} "
                        f"({len(dispatch_pool)} action(s), phase={dominant_phase(candidates).label})"
                    )

                # Exploit specialist + OPTIC wired → run the active per-endpoint
                # probe loop (PoCs through OPTIC's proxy). Gated to aggressive /
                # ctf mode like sqlmap; the sender enforces scope/budget/policy.
                if (active and active.name == "exploit" and self._exploiter is not None
                        and self.settings.session.mode in ("aggressive", "ctf")):
                    self._run_active_exploit()
                    # Chain confirmed findings into impact (read-only loot
                    # collection), still on the OPTIC receipt path. Runs in the
                    # same gate so a vuln confirmed this iteration is escalated
                    # the next time the exploit specialist is dispatched.
                    self._run_post_exploit()

                # Pick a batch of signature-distinct candidates to run in
                # parallel. Planner already dedupes against the action_log;
                # this extra pass keeps sibling duplicates from sneaking in
                # AND filters out tools we've proved dead this session.
                batch: list[Action] = []
                sigs: set[str] = set()
                skipped_dead: list[str] = []
                for a in dispatch_pool:
                    if len(batch) >= self.parallel_actions:
                        break
                    if a.tool in self._dead_tools:
                        skipped_dead.append(a.tool)
                        continue
                    s = a.signature()
                    if s in sigs:
                        continue
                    sigs.add(s)
                    batch.append(a)
                if skipped_dead:
                    logger.debug(f"skipped dead tools: {sorted(set(skipped_dead))}")

                iter_start_total = len(self.store.hosts()) + len(self.store.webapps()) + \
                                   len(self.store.endpoints()) + len(self.store.findings()) + \
                                   len(self.store.services())

                counts_total = self._execute_batch(batch)
                self.budget.tick(len(batch))

                # Post-batch enrichment: match new tech fingerprints against
                # NVD. Runs once per iteration, not per tool, so one NVD
                # round-trip covers any webapp/service discoveries made in
                # this batch. Network failures are absorbed silently.
                self._run_cve_enrichment()

                # Standalone misconfig scan over newly-discovered webapps.
                self._run_misconfig()

                # Distil step (the correlate role): when OPTIC is wired, pull
                # its newly-raised evidence (DB1) into the curated store (DB2)
                # so the next planner tick sees correlated findings. Returns a
                # cursor so each pass only ingests new findings.
                self._run_analyst_distil()

                # Stall detection: compare graph totals before/after.
                iter_end_total = len(self.store.hosts()) + len(self.store.webapps()) + \
                                 len(self.store.endpoints()) + len(self.store.findings()) + \
                                 len(self.store.services())
                if iter_end_total == iter_start_total:
                    stall_counter += 1
                    logger.info(f"[dim]no new entities this iteration ({stall_counter}/{self.stall_patience})[/dim]")
                    if stall_counter >= self.stall_patience:
                        stop_reason = "no_progress"
                        break
                else:
                    stall_counter = 0

                # Let the LLM planner end the run when it judges the graph
                # complete enough to report (ARCHITECTURE §4). Checked at most
                # once every `llm_done_every` iterations to bound cost.
                if self._should_check_done():
                    done, why = self.llm_planner.is_done(self.store)
                    if done:
                        stop_reason = "llm_done"
                        self.audit.log("llm_done", {"reason": why})
                        logger.info(f"[bold green]planner done[/bold green] — {why}")
                        break

        except KeyboardInterrupt:
            stop_reason = "user_interrupt"
            logger.warning("[bold red]interrupted — shutting down cleanly[/bold red]")
        finally:
            self.audit.log(
                "session_end",
                {
                    "reason": stop_reason,
                    "budget": self.budget.snapshot(),
                    "last_phase": current_phase.label,
                },
            )
            # Final phase: report. Runs even on interrupt so partial work
            # is captured as a deliverable rather than lost. Failures are
            # logged but never abort shutdown — the knowledge DB is always
            # the source of truth and a later `pentagent report` can retry.
            report_artifacts = self._auto_report()

        summary = {
            "reason": stop_reason,
            "budget": self.budget.snapshot(),
            "findings": len(self.store.findings()),
            "endpoints": len(self.store.endpoints()),
            "hosts": len(self.store.hosts()),
            "last_phase": current_phase.label,
            "report_artifacts": {k: str(v) for k, v in (report_artifacts or {}).items()},
        }
        # Headline summary — by severity breakdown + risk
        breakdown = self._severity_breakdown()
        summary["severity_breakdown"] = breakdown
        summary["overall_risk"] = self._overall_risk_label()
        return summary

    # -------------------------------------------------------------- report
    def _auto_report(self) -> dict[str, Path]:
        """Transition to the report phase and write markdown + json + html
        to the session directory. Exceptions are swallowed so a reporting
        bug can't corrupt a completed scan."""
        try:
            from ..reporting import Reporter
        except Exception as e:
            logger.debug(f"reporter unavailable: {e}")
            return {}
        self.audit.log(
            "phase_transition",
            {"from": "exploit", "to": "report", "driver": "session_end"},
        )
        try:
            reporter = Reporter(
                store=self.store,
                session_dir=self.session_dir,
                llm=None,   # final deterministic pass; LLM polish is opt-in via `pentagent report`
                program_name=getattr(self.scope, "program_name", ""),
                authorized_by=getattr(self.scope, "authorized_by", ""),
                authorized_on=getattr(self.scope, "authorized_on", ""),
                operator=getattr(self.scope, "operator", ""),
                seed_targets=list(self.seed_targets),
                session_mode=self.settings.session.mode,
            )
            artifacts = reporter.generate(formats=["markdown", "json", "html"])
            for kind, path in artifacts.items():
                logger.info(f"[bold cyan]report[/bold cyan] {kind} → {path}")
            self.audit.log(
                "report_written",
                {k: str(v) for k, v in artifacts.items()},
            )
            artifacts.update(self._run_optic_export())
            return artifacts
        except Exception as e:
            logger.warning(f"[yellow]auto-report failed:[/yellow] {e}")
            self.audit.log("report_error", {"error": str(e)})
            return {}

    def _run_optic_export(self) -> dict[str, Path]:
        """Pull OPTIC's own report (same store, with receipts) alongside the
        pentagent report, so confirmed PoC-backed findings land in one place.
        No-op without OPTIC; never raises."""
        if self.optic is None:
            return {}
        out: dict[str, Path] = {}
        ext = {"markdown": "md", "json": "json", "sarif": "sarif"}
        for fmt in ("markdown", "json", "sarif"):
            try:
                content = self.optic.export_report(fmt)
            except Exception as e:
                logger.debug(f"optic export_report({fmt}) failed: {e}")
                continue
            if not isinstance(content, str) or not content.strip():
                continue
            path = self.session_dir / f"optic_report.{ext[fmt]}"
            try:
                path.write_text(content)
                out[f"optic_{fmt}"] = path
                logger.info(f"[bold cyan]optic report[/bold cyan] {fmt} → {path}")
            except OSError as e:
                logger.debug(f"writing optic report {fmt} failed: {e}")
        if out:
            self.audit.log("optic_report_written", {k: str(v) for k, v in out.items()})
        return out

    def _severity_breakdown(self) -> dict[str, int]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in self.store.findings():
            sev = f.severity.value if hasattr(f.severity, "value") else str(f.severity)
            counts[sev] = counts.get(sev, 0) + 1
        return counts

    def _overall_risk_label(self) -> str:
        b = self._severity_breakdown()
        for sev in ("critical", "high", "medium", "low"):
            if b.get(sev, 0) > 0:
                return sev.upper()
        return "INFORMATIONAL"

    # ---------------------------------------------------------------- batch
    def _execute_batch(self, batch: list[Action]) -> dict[str, int]:
        """Run a set of independent actions concurrently. Each is:
           execute → parse → commit (under lock, inside KnowledgeStore)."""
        if not batch:
            return {}

        # Announce the whole batch up-front so the log reads naturally.
        for a in batch:
            logger.info(
                f"[bold]iter {self.budget.iterations + 1}+[/bold] → "
                f"{a.tool} phase={a.phase().label} "
                f"priority={a.priority} reason={a.reason!r}"
            )

        totals: dict[str, int] = {}
        with ThreadPoolExecutor(max_workers=max(1, len(batch))) as pool:
            futures: list[tuple[Action, Future]] = []
            for a in batch:
                timeout = int(self.settings.tool(a.tool).timeout_seconds)
                futures.append((a, pool.submit(self._run_one, a, timeout)))

            for a, fut in futures:
                try:
                    counts = fut.result()
                except Exception as e:
                    err_msg = str(e)
                    logger.warning(f"[yellow]{a.tool} failed:[/yellow] {err_msg}")
                    self.audit.log(
                        "iter_error", {"action": {"tool": a.tool, "params": a.params}, "error": err_msg}
                    )
                    # Permanent failures: mark the tool dead so we stop
                    # re-proposing it. Anything involving missing binaries,
                    # unknown tools, or unsupported modes is never going to
                    # fix itself mid-session.
                    lowered = err_msg.lower()
                    if any(phrase in lowered for phrase in (
                        "not found in path", "unknown tool", "does not support mode",
                    )):
                        if a.tool not in self._dead_tools:
                            self._dead_tools.add(a.tool)
                            logger.info(
                                f"[dim]  {a.tool} marked dead for session "
                                f"(will not be re-proposed)[/dim]"
                            )
                            self.audit.log(
                                "tool_dead",
                                {"tool": a.tool, "reason": err_msg},
                            )
                    # Record the attempt in the action log so signature dedupe
                    # catches it too — belt-and-suspenders defense against
                    # LLM re-proposals with slightly different params.
                    try:
                        import json as _json, time as _t
                        self.store.record_action(
                            tool=a.tool,
                            params_json=_json.dumps(a.params, sort_keys=True, default=str),
                            started_at=_t.time(),
                            finished_at=_t.time(),
                            exit_code=-1,
                            cache_key=f"FAILED::{a.tool}::{a.signature()}",
                        )
                    except Exception:
                        pass
                    continue
                for k, v in counts.items():
                    totals[k] = totals.get(k, 0) + v
        return totals

    def _run_cve_enrichment(self) -> None:
        """Post-batch pass: match current tech against NVD. Findings are
        committed alongside normal observations so the report consumes them
        uniformly. Failures are soft — offline runs get zero CVEs, not an
        exception."""
        if not self.cve_enricher.enabled:
            return
        try:
            obs, self._cve_seen = enrich_webapps_and_services(
                self.store, self.cve_enricher, already_seen=self._cve_seen,
            )
        except Exception as e:
            logger.debug(f"cve enrichment pass failed: {e}")
            return
        if obs.findings:
            counts = self.store.commit(obs)
            logger.info(
                f"[cyan]  cve-enricher committed[/cyan] {counts['findings']} CVE "
                f"finding(s) across {counts['evidence']} evidence record(s)"
            )
            self.audit.log(
                "cve_enrichment",
                {
                    "committed": {
                        "findings": counts["findings"],
                        "evidence": counts["evidence"],
                    },
                    "cache_hits_total": len(self._cve_seen),
                },
            )

    def _run_misconfig(self) -> None:
        """Scan in-scope webapps for missing security headers and permissive
        CORS, committing findings to the graph. Scope-checked, deduped per
        webapp, best-effort. No-op when disabled or OPTIC is the source."""
        if self._misconfig is None:
            return
        for w in self.store.webapps():
            if w.id is None or w.id in self._misconfig_done:
                continue
            try:
                self.scope_guard.check(w.base_url)
            except ScopeViolation:
                continue
            self._misconfig_done.add(w.id)
            try:
                findings = self._misconfig.scan_webapp(base_url=w.base_url, webapp_id=w.id)
            except Exception as e:
                logger.debug(f"misconfig scan failed for {w.base_url}: {e}")
                continue
            if findings:
                self.store.commit(Observation(source_tool="misconfig", findings=findings))
                logger.info(f"[cyan]misconfig[/cyan] {len(findings)} issue(s) on {w.base_url}")

    def _run_analyst_distil(self) -> None:
        """Correlate role: distil OPTIC's raw evidence into the curated
        store. No-op (and never raises) when OPTIC is not wired."""
        if self.analyst is None:
            return
        try:
            result = self.analyst.distil(since_id=self._optic_cursor)
            self._optic_cursor = max(self._optic_cursor, result.cursor)
        except Exception as e:
            logger.debug(f"analyst distil failed: {e}")

    def _active_exploit_targets(self) -> list[dict]:
        """Build probe targets from in-scope endpoints not yet probed this
        session. One target per (host, path) with its known params/method."""
        from urllib.parse import urlparse
        webapps_by_id = {w.id: w for w in self.store.webapps() if w.id is not None}
        targets: list[dict] = []
        for e in self.store.endpoints():
            w = webapps_by_id.get(e.webapp_id)
            if not w:
                continue
            host = (urlparse(w.base_url).hostname or "").lower()
            if not host:
                continue
            try:
                self.scope_guard.check(host, aggressive=True)
            except ScopeViolation:
                continue
            key = f"{host}{e.path}"
            if key in self._exploited:
                continue
            self._exploited.add(key)
            targets.append({"host": host, "path": e.path, "method": e.method,
                            "params": list(e.params or [])})
        return targets

    def _run_active_exploit(self) -> None:
        """Run the active exploiter over newly-seen in-scope endpoints. All
        sending is guard-railed inside the sender; on a halt the exploiter is
        disabled for the rest of the run. Never raises."""
        if self._exploiter is None:
            return
        targets = self._active_exploit_targets()
        if not targets:
            return
        logger.info(f"[bold red]active-exploit[/bold red] probing {len(targets)} endpoint(s)")
        try:
            report = self._exploiter.run(targets)
        except Exception as e:
            logger.debug(f"active exploit failed: {e}")
            return
        if report.confirmed:
            logger.info(
                f"[bold red]active-exploit[/bold red] confirmed {report.confirmed} "
                f"issue(s) across {report.probes_sent} probe(s)"
            )
        if report.halted:
            # Budget or kill switch tripped — stop active sending for the run.
            self._exploiter = None

    def _run_post_exploit(self) -> None:
        """Chain OPTIC's confirmed findings into impact via the registered
        post-exploit modules (read-only loot collection on the receipt path).
        Incremental via a cursor so each pass only chains new findings. All
        sending is guard-railed inside the sender; on a halt the post-exploiter
        is disabled for the rest of the run. Never raises."""
        if self._postexploiter is None:
            return
        try:
            report = self._postexploiter.run(since_id=self._postexploit_cursor)
        except Exception as e:
            logger.debug(f"post-exploit failed: {e}")
            return
        self._postexploit_cursor = max(self._postexploit_cursor, report.last_finding_id)
        if report.loot:
            logger.info(
                f"[bold red]post-exploit[/bold red] recovered {len(report.loot)} "
                f"item(s) from {report.summary()['findings_chained']} finding(s)"
            )
            self.audit.log("post_exploit", report.summary())
        if report.halted:
            self._postexploiter = None

    def _should_check_done(self) -> bool:
        """Whether to ask the LLM planner if the run is complete this
        iteration — only with an LLM planner, the flag on, and on the
        configured cadence."""
        if self.llm_planner is None:
            return False
        sess = self.settings.session
        if not getattr(sess, "llm_done_check", True):
            return False
        every = max(1, int(getattr(sess, "llm_done_every", 3)))
        return self.budget.iterations % every == 0

    def _run_one(self, action: Action, timeout: int) -> dict[str, int]:
        """Execute a single action: exec → parse → commit → return counts.
        Runs inside the thread pool; must not touch orchestrator mutable
        state directly — only the KnowledgeStore (which locks internally)."""
        params = self.auth.apply(action.tool, action.params)
        result = self.executor.run(action.tool, params, timeout=timeout)
        attack = map_tool(action.tool)
        self.audit.log(
            "iter_summary",
            {
                "action": {
                    "tool": action.tool,
                    "phase": action.phase().label,
                    "params": action.params,
                    "reason": action.reason,
                    "mitre": {
                        "tactic_id": attack["tactic_id"],
                        "tactic": attack["tactic"],
                        "techniques": list(attack["techniques"]),
                    },
                },
                "result": result.summary(),
            },
        )

        # Cache hit: executor returns argv=[] as the marker. No parsing.
        if not result.argv:
            logger.info(f"[dim]  {action.tool} cache hit — skipping parse[/dim]")
            return {}

        # Empty stdout from a successful exec is usually a signal: wrong
        # scheme, unreachable host, misconfigured VPN. Surface it.
        if result.exit_code == 0 and not result.stdout.strip():
            stderr_tail = (result.stderr or "").strip().splitlines()[-3:]
            logger.warning(
                f"[yellow]{action.tool} produced no stdout[/yellow] "
                f"(exit=0, duration={result.duration_s:.1f}s). "
                f"stderr tail: {stderr_tail!r}"
            )

        try:
            obs = parse_for(action.tool, result, action.parser_context)
        except Exception as e:
            logger.warning(f"parse failed for {action.tool}: {e}")
            obs = Observation(source_tool=action.tool, raw_excerpt=result.stdout[:2000])

        counts = self.store.commit(obs)
        logger.info(
            f"[green]  {action.tool} committed[/green] {counts}  "
            f"(excerpt_len={len(obs.raw_excerpt or '')})"
        )
        return counts
