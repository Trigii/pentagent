"""Per-asset test-coverage view.

The report's existing coverage-gap check answers "did we probe everything?"
globally. This complements it with a per-asset *matrix*: for each host,
web app and endpoint in the knowledge store, which test categories have
actually been exercised against it, and which expected ones are still
missing. It is the reviewer's "what got tested where" at a glance — and the
operator's cue for where to point the next iteration.

Coverage is computed from the action log (every tool invocation, with its
params) joined to the asset graph. A tool's *category* comes from its own
``ToolSpec`` via the registry, so the matrix stays in step with the tool set
automatically. A run is credited to an asset when its params carry that
asset's id (``webapp_id`` / ``endpoint_id`` / ``host_id``) or when its target
string matches the asset's URL / hostname / IP. Failed runs (the dead-tool
``exit_code == -1`` marker) are not credited — a tool that never succeeded
leaves the gap open.

Pure and store-only: no network, no LLM. Rendering is a separate Rich helper
so the data can also be consumed as JSON.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from ..memory.store import KnowledgeStore
from ..tools.registry import ToolRegistry, default_registry

# Coarse test categories a thorough engagement should cover, per asset type.
# Mapped from each tool's fine-grained ToolSpec.category.
_CATEGORY_GROUP = {
    "port-scan": "port-scan",
    "recon-passive": "recon",
    "web-liveness": "recon",
    "web-crawl": "content-discovery",
    "crawler": "content-discovery",
    "content-discovery": "content-discovery",
    "web-fingerprint": "fingerprint",
    "web-recon": "fingerprint",
    "param-discovery": "param-discovery",
    "tls-audit": "tls-audit",
    "vuln-scan": "vuln-scan",
    "exploitation": "exploitation",
}

EXPECTED: dict[str, tuple[str, ...]] = {
    "Host": ("port-scan", "vuln-scan"),
    "WebApp": ("fingerprint", "content-discovery", "param-discovery", "vuln-scan", "exploitation"),
    "Endpoint": ("param-discovery", "exploitation"),
}


@dataclass
class AssetCoverage:
    asset_type: str          # "Host" | "WebApp" | "Endpoint"
    asset_id: int
    label: str
    categories: set[str] = field(default_factory=set)   # groups actually run
    tools: set[str] = field(default_factory=set)        # tool names run

    @property
    def expected(self) -> tuple[str, ...]:
        return EXPECTED.get(self.asset_type, ())

    @property
    def missing(self) -> list[str]:
        return [c for c in self.expected if c not in self.categories]

    @property
    def pct(self) -> int:
        exp = self.expected
        if not exp:
            return 100
        covered = sum(1 for c in exp if c in self.categories)
        return round(100 * covered / len(exp))


def _category_for(tool_name: str, registry: ToolRegistry) -> str | None:
    try:
        spec = registry.get(tool_name).spec
    except Exception:
        return None
    return _CATEGORY_GROUP.get(spec.category)


def _run_targets(params: dict) -> tuple[set[tuple[str, int]], set[str]]:
    """Extract (id-refs, target-strings) a run touched from its params."""
    id_refs: set[tuple[str, int]] = set()
    for key, atype in (("host_id", "Host"), ("webapp_id", "WebApp"), ("endpoint_id", "Endpoint")):
        v = params.get(key)
        if isinstance(v, int):
            id_refs.add((atype, v))
    strings: set[str] = set()
    tgt = params.get("target") or params.get("targets") or params.get("url")
    if isinstance(tgt, list):
        strings.update(str(t) for t in tgt)
    elif isinstance(tgt, str):
        strings.add(tgt)
    return id_refs, strings


def _matches_string(asset: AssetCoverage, host, webapp, endpoint, s: str) -> bool:
    s = s.lower()
    if asset.asset_type == "Host" and host is not None:
        return (host.hostname or "").lower() in s or (host.ip or "").lower() == s or s == (host.hostname or "").lower()
    if asset.asset_type == "WebApp" and webapp is not None:
        base = (webapp.base_url or "").lower()
        return bool(base) and (s == base or s.startswith(base) or base.startswith(s))
    return False


def per_asset_coverage(store: KnowledgeStore, *, registry: ToolRegistry = default_registry) -> list[AssetCoverage]:
    """Build the coverage matrix for every asset in the store."""
    hosts = store.hosts()
    webapps = store.webapps()
    endpoints = store.endpoints()

    rows: list[AssetCoverage] = []
    by_id: dict[tuple[str, int], AssetCoverage] = {}
    host_by_id = {h.id: h for h in hosts}
    webapp_by_id = {w.id: w for w in webapps}

    for h in hosts:
        label = h.hostname or h.ip or f"host#{h.id}"
        ac = AssetCoverage("Host", int(h.id), label)
        rows.append(ac); by_id[("Host", int(h.id))] = ac
    for w in webapps:
        ac = AssetCoverage("WebApp", int(w.id), w.base_url or f"webapp#{w.id}")
        rows.append(ac); by_id[("WebApp", int(w.id))] = ac
    for e in endpoints:
        label = f"{e.method} {e.path}"
        ac = AssetCoverage("Endpoint", int(e.id), label)
        rows.append(ac); by_id[("Endpoint", int(e.id))] = ac

    for run in store.actions():
        if run.get("exit_code") == -1:
            continue
        cat = _category_for(run["tool"], registry)
        if cat is None:
            continue
        id_refs, strings = _run_targets(run.get("params") or {})

        credited: set[tuple[str, int]] = set()
        # 1. Direct id references.
        for ref in id_refs:
            if ref in by_id:
                credited.add(ref)
        # 2. String-target matches against hosts / webapps.
        if strings:
            for ac in rows:
                if (ac.asset_type, ac.asset_id) in credited:
                    continue
                host = host_by_id.get(ac.asset_id) if ac.asset_type == "Host" else None
                webapp = webapp_by_id.get(ac.asset_id) if ac.asset_type == "WebApp" else None
                if any(_matches_string(ac, host, webapp, None, s) for s in strings):
                    credited.add((ac.asset_type, ac.asset_id))

        for ref in credited:
            ac = by_id[ref]
            ac.categories.add(cat)
            ac.tools.add(run["tool"])

    return rows


def coverage_summary(rows: list[AssetCoverage]) -> dict:
    """Aggregate counts for a quick headline."""
    total = len(rows)
    fully = sum(1 for r in rows if not r.missing)
    untested = sum(1 for r in rows if not r.categories)
    avg = round(sum(r.pct for r in rows) / total) if total else 100
    return {"assets": total, "fully_covered": fully, "untested": untested, "avg_pct": avg}


def render_coverage_table(rows: list[AssetCoverage]):
    """Rich renderable: one row per asset, covered vs missing categories."""
    from rich.table import Table

    table = Table(title="Per-asset test coverage", expand=True, header_style="bold")
    table.add_column("Asset", overflow="fold", max_width=48)
    table.add_column("Type", style="cyan", no_wrap=True)
    table.add_column("Cov", justify="right", no_wrap=True)
    table.add_column("Tested", overflow="fold")
    table.add_column("Missing", overflow="fold", style="yellow")

    order = {"Host": 0, "WebApp": 1, "Endpoint": 2}
    for r in sorted(rows, key=lambda x: (order.get(x.asset_type, 9), -x.pct, x.label)):
        pct = r.pct
        colour = "green" if pct >= 100 else "yellow" if pct >= 40 else "red"
        table.add_row(
            r.label,
            r.asset_type,
            f"[{colour}]{pct}%[/{colour}]",
            ", ".join(sorted(r.categories)) or "[dim]—[/dim]",
            ", ".join(r.missing) or "[green]none[/green]",
        )
    return table


__all__ = [
    "AssetCoverage",
    "per_asset_coverage",
    "coverage_summary",
    "render_coverage_table",
    "EXPECTED",
]
