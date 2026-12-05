"""The analyst agent — distils raw evidence (DB1) into curated knowledge (DB2).

In the ARTEX design the evidence store (DB1) grows without bound: every
captured flow, every receipt, every tool dump. Re-reading it each planning
iteration would make token cost climb with the engagement. The analyst is
the fix: it reads the raw store, correlates across it, and writes only the
important, de-duplicated conclusions into a small *curated* tier (DB2) that
the controller consults each iteration.

Here DB1 is OPTIC's store (flows + passive/correlation findings, reached over
MCP) and DB2 is pentagent's own typed :class:`KnowledgeStore` — reused as the
curated tier. This module pulls OPTIC's findings across the MCP boundary,
resolves each to a WebApp/Endpoint entity in the graph, attaches its evidence,
and upserts a :class:`~pentagent.memory.models.Finding`. The store's natural-key
upsert makes re-distillation idempotent, so the curated tier stays deduped as
raw evidence piles up.

It runs with or without an LLM. Deterministically it maps OPTIC's structured
findings into the graph; given an LLM it can additionally summarise and raise
cross-flow anomalies (left to a later increment — the mapping below is the
deterministic floor). The OPTIC-specific parsing is isolated and unit-tested
against a fake client, so no live server is needed to exercise it.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from ..logging_setup import get_logger
from ..memory import Endpoint, Evidence, Finding, Host, KnowledgeStore, Observation, Severity, WebApp
from ..optic import OpticClient

logger = get_logger(__name__)

# OPTIC stores confidence as a word; map to pentagent's 0–1 float.
_CONFIDENCE = {"tentative": 0.4, "firm": 0.7, "certain": 0.95}
_VALID_SEVERITIES = {s.value for s in Severity}

# Leading "[<id>] " token of each list_findings prose line.
_ID_LINE = re.compile(r"^\[(\d+)\]")


@dataclass
class AnalystResult:
    findings_ingested: int = 0
    committed: dict[str, int] = field(default_factory=dict)
    cursor: int = 0                      # highest OPTIC finding id seen
    titles: list[str] = field(default_factory=list)

    def summary(self) -> dict[str, Any]:
        return {
            "findings_ingested": self.findings_ingested,
            "committed": self.committed,
            "cursor": self.cursor,
        }


class Analyst:
    def __init__(
        self,
        *,
        store: KnowledgeStore,
        optic: OpticClient,
        default_scheme: str = "https",
        min_severity: str = "info",
        run_correlation: bool = True,
        audit: Any | None = None,
    ) -> None:
        self.store = store
        self.optic = optic
        self.default_scheme = default_scheme
        self.min_severity = min_severity
        self.run_correlation = run_correlation
        self.audit = audit

    # -- public ---------------------------------------------------------
    def distil(self, *, since_id: int = 0) -> AnalystResult:
        """Pull OPTIC findings newer than ``since_id`` into the curated store.

        Returns an :class:`AnalystResult` whose ``cursor`` should be fed back
        as ``since_id`` next time so each pass only ingests new findings."""
        if self.run_correlation:
            try:
                self.optic.run_correlation()
            except Exception as e:  # correlation is best-effort
                logger.debug(f"run_correlation failed: {e}")

        ids = self._finding_ids(since_id=since_id)
        result = AnalystResult(cursor=since_id)
        if not ids:
            logger.debug("analyst: no new OPTIC findings to distil")
            return result

        hosts: list[Host] = []
        webapps: list[WebApp] = []
        endpoints: list[Endpoint] = []
        evidence: list[Evidence] = []
        # Deferred finding specs: (entity_ref_fn, evidence_idx, Finding-kwargs)
        pending: list[tuple[str, int, int, dict[str, Any]]] = []

        host_idx: dict[str, int] = {}
        webapp_idx: dict[str, int] = {}
        endpoint_idx: dict[tuple[str, str], int] = {}

        for fid in ids:
            try:
                f = self.optic.get_finding(fid)
            except Exception as e:
                logger.debug(f"get_finding #{fid} failed: {e}")
                continue
            if not isinstance(f, dict):
                continue
            host = (f.get("host") or "").strip().lower()
            if not host:
                continue
            path = f.get("path") or "/"
            sev = (f.get("severity") or "info").lower()
            if sev not in _VALID_SEVERITIES:
                sev = "info"

            # -- resolve/queue Host + WebApp (placeholder ids) -----------
            if host not in host_idx:
                hosts.append(Host(hostname=host))
                host_idx[host] = len(hosts) - 1
            host_ph = -(host_idx[host] + 1)

            base_url = f"{self.default_scheme}://{host}"
            if base_url not in webapp_idx:
                webapps.append(WebApp(host_id=host_ph, scheme=self.default_scheme, base_url=base_url))
                webapp_idx[base_url] = len(webapps) - 1
            webapp_ph = -(webapp_idx[base_url] + 1)

            # Bind to an Endpoint when the finding names a path.
            entity_type = "WebApp"
            ep_ph = None
            if path and path != "/":
                ek = (base_url, path)
                if ek not in endpoint_idx:
                    endpoints.append(Endpoint(webapp_id=webapp_ph, path=path))
                    endpoint_idx[ek] = len(endpoints) - 1
                ep_ph = -(endpoint_idx[ek] + 1)
                entity_type = "Endpoint"

            # -- evidence ------------------------------------------------
            ev_text = f.get("evidence") or ""
            evidence.append(Evidence(raw_excerpt=str(ev_text)[:4000] or None))
            ev_idx = len(evidence) - 1

            check_id = f.get("check_id") or ""
            kwargs = {
                "kind": check_id or self._slug(f.get("title") or "finding"),
                "severity": Severity(sev),
                "confidence": _CONFIDENCE.get((f.get("confidence") or "firm").lower(), 0.6),
                "title": f.get("title") or check_id or "OPTIC finding",
                "description": f.get("description") or "",
                "recommendation": f.get("remediation") or "",
                "source_tool": f"optic:{f.get('source') or 'engine'}",
                "template_id": check_id or None,
            }
            pending.append((entity_type, webapp_ph if ep_ph is None else ep_ph, ev_idx, kwargs))
            result.titles.append(kwargs["title"])
            result.cursor = max(result.cursor, int(f.get("id") or fid))

        # -- phase 1: commit entities + evidence to get real ids ----------
        phase1 = Observation(
            source_tool="optic-analyst",
            notes="analyst: entities + evidence for OPTIC findings",
            hosts=hosts, webapps=webapps, endpoints=endpoints, evidence=evidence,
        )
        counts = self.store.commit(phase1)

        # -- phase 2: build findings with resolved entity + evidence ids --
        findings: list[Finding] = []
        for entity_type, placeholder, ev_idx, kwargs in pending:
            if entity_type == "Endpoint":
                ent_id = endpoints[-placeholder - 1].id
            else:
                ent_id = webapps[-placeholder - 1].id
            if ent_id is None:
                continue
            ev_id = evidence[ev_idx].id
            findings.append(Finding(entity_type=entity_type, entity_id=int(ent_id),
                                    evidence_id=ev_id, **kwargs))
        fcounts = self.store.commit(Observation(source_tool="optic-analyst", findings=findings))

        result.findings_ingested = len(findings)
        result.committed = {
            "hosts": counts.get("hosts", 0),
            "webapps": counts.get("webapps", 0),
            "endpoints": counts.get("endpoints", 0),
            "evidence": counts.get("evidence", 0),
            "findings": fcounts.get("findings", 0),
        }
        logger.info(
            f"[bold]analyst[/bold] distilled {result.findings_ingested} OPTIC finding(s) → "
            f"DB2 {result.committed} (cursor={result.cursor})"
        )
        if self.audit is not None:
            try:
                self.audit.log("analyst_distil", result.summary())
            except Exception:
                logger.debug("audit log failed", exc_info=True)
        return result

    # -- helpers --------------------------------------------------------
    def _finding_ids(self, *, since_id: int) -> list[int]:
        """Return OPTIC finding ids (newer than since_id) by parsing the
        ``list_findings`` prose listing."""
        listing = self.optic.list_findings(min_severity=self.min_severity, since_id=since_id)
        if isinstance(listing, (list, dict)):
            # A future OPTIC could return JSON; handle it defensively.
            rows = listing if isinstance(listing, list) else listing.get("findings", [])
            return sorted({int(r["id"]) for r in rows if "id" in r})
        if not isinstance(listing, str):
            return []
        ids: list[int] = []
        for line in listing.splitlines():
            m = _ID_LINE.match(line.strip())
            if m:
                fid = int(m.group(1))
                if fid > since_id:
                    ids.append(fid)
        return sorted(set(ids))

    @staticmethod
    def _slug(text: str) -> str:
        s = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
        return s[:48] or "finding"


__all__ = ["Analyst", "AnalystResult"]
