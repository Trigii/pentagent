"""Parsers for the broadened tool set (recon/enum/exploit additions).

Each is pure: ToolResult -> Observation. Context keys used (all optional):
  - webapp_id: int   — attach endpoints / web findings to this WebApp
  - host_id:   int   — attach services / host findings to this Host
  - entity_type/entity_id — generic finding attachment
"""
from __future__ import annotations

import json
import re
from urllib.parse import parse_qsl, urlparse

from ..memory import Endpoint, Evidence, Finding, Host, Observation, Service, Severity
from ..tools.base import ToolResult


# -- severity mapping -----------------------------------------------------
_SEV = {
    "critical": Severity.critical,
    "high": Severity.high,
    "medium": Severity.medium,
    "low": Severity.low,
    "info": Severity.info,
    "warn": Severity.low,
    "warning": Severity.low,
}


def _sev(word: str, default: Severity = Severity.info) -> Severity:
    return _SEV.get((word or "").strip().lower(), default)


def _iter_json_lines(text: str):
    """Yield parsed JSON objects from either a JSON array or JSONL stdout."""
    text = text.strip()
    if not text:
        return
    # Whole-document array/object first.
    try:
        doc = json.loads(text)
        if isinstance(doc, list):
            yield from (d for d in doc if isinstance(d, dict))
            return
        if isinstance(doc, dict):
            yield doc
            return
    except json.JSONDecodeError:
        pass
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            d = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(d, dict):
            yield d


# -- recon: historical URL feeds -----------------------------------------
def parse_url_list(result: ToolResult, context: dict) -> Observation:
    """waybackurls / gau: one URL per line. With a webapp_id, materialise
    endpoints (and their query parameter names); always record hosts seen."""
    obs = Observation(raw_excerpt=result.stdout[:2000])
    webapp_id = context.get("webapp_id")
    seen_ep: set[tuple[str, str]] = set()
    seen_host: set[str] = set()
    for line in result.stdout.splitlines():
        url = line.strip()
        if not url or "://" not in url:
            continue
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        if host and host not in seen_host:
            seen_host.add(host)
            obs.hosts.append(Host(hostname=host))
        if webapp_id is not None:
            path = parsed.path or "/"
            key = ("GET", path)
            if key in seen_ep:
                continue
            seen_ep.add(key)
            params = [k for k, _ in parse_qsl(parsed.query)]
            obs.endpoints.append(
                Endpoint(webapp_id=webapp_id, method="GET", path=path, params=params)
            )
    return obs


# -- recon: dns resolution ------------------------------------------------
def parse_dnsx(result: ToolResult, context: dict) -> Observation:
    """dnsx -json: {host, a:[ips]} → resolved Hosts."""
    obs = Observation(raw_excerpt=result.stdout[:2000])
    for d in _iter_json_lines(result.stdout):
        name = (d.get("host") or d.get("name") or "").strip().lower()
        if not name:
            continue
        a = d.get("a") or d.get("aaaa") or []
        if isinstance(a, list) and a:
            for ip in a:
                obs.hosts.append(Host(hostname=name, ip=str(ip)))
        else:
            obs.hosts.append(Host(hostname=name))
    return obs


# -- enum: fast port sweep ------------------------------------------------
def parse_naabu(result: ToolResult, context: dict) -> Observation:
    """naabu -json: {host/ip, port} → Services under host_id (if known)."""
    obs = Observation(raw_excerpt=result.stdout[:2000])
    host_id = context.get("host_id")
    if host_id is None:
        return obs
    seen: set[int] = set()
    for d in _iter_json_lines(result.stdout):
        try:
            port = int(d.get("port"))
        except (TypeError, ValueError):
            continue
        if port in seen:
            continue
        seen.add(port)
        obs.services.append(Service(host_id=host_id, port=port, proto="tcp"))
    return obs


# -- enum: web fingerprint ------------------------------------------------
def parse_whatweb(result: ToolResult, context: dict) -> Observation:
    """whatweb --log-json: record detected technologies as an info finding."""
    obs = Observation(raw_excerpt=result.stdout[:2000])
    entity_id = context.get("webapp_id") or context.get("entity_id")
    entity_type = "WebApp" if context.get("webapp_id") else context.get("entity_type", "WebApp")
    if entity_id is None:
        return obs
    techs: set[str] = set()
    for d in _iter_json_lines(result.stdout):
        plugins = d.get("plugins") or {}
        if isinstance(plugins, dict):
            techs.update(plugins.keys())
    techs.discard("HTTPServer")
    if not techs:
        return obs
    obs.findings.append(
        Finding(
            kind="tech-fingerprint", severity=Severity.info,
            entity_type=entity_type, entity_id=int(entity_id),
            title="Technologies: " + ", ".join(sorted(techs))[:120],
            description="whatweb detected: " + ", ".join(sorted(techs)),
            source_tool="whatweb", confidence=0.6,
        )
    )
    return obs


def parse_wafw00f(result: ToolResult, context: dict) -> Observation:
    """wafw00f -f json: emit an info finding naming the WAF, if any."""
    obs = Observation(raw_excerpt=result.stdout[:2000])
    entity_id = context.get("webapp_id") or context.get("entity_id")
    entity_type = "WebApp" if context.get("webapp_id") else context.get("entity_type", "WebApp")
    if entity_id is None:
        return obs
    for d in _iter_json_lines(result.stdout):
        detected = d.get("detected") or d.get("firewall")
        name = d.get("firewall") or d.get("waf") or ""
        if detected and name and str(name).lower() not in ("none", "generic"):
            obs.findings.append(
                Finding(
                    kind="waf-detected", severity=Severity.info,
                    entity_type=entity_type, entity_id=int(entity_id),
                    title=f"WAF detected: {name}",
                    description=f"wafw00f fingerprinted a WAF ({name}); "
                                "payload strategy and 403 handling should account for it.",
                    source_tool="wafw00f", confidence=0.7,
                )
            )
            break
    return obs


# -- vuln: TLS audit ------------------------------------------------------
_TESTSSL_SKIP = {"ok", "info"}


def parse_testssl(result: ToolResult, context: dict) -> Observation:
    """testssl.sh --jsonfile-pretty -: array of {id, severity, finding}."""
    obs = Observation(raw_excerpt=result.stdout[:4000])
    entity_id = context.get("webapp_id") or context.get("host_id") or context.get("entity_id")
    entity_type = (
        "WebApp" if context.get("webapp_id")
        else "Host" if context.get("host_id")
        else context.get("entity_type", "WebApp")
    )
    if entity_id is None:
        return obs
    for d in _iter_json_lines(result.stdout):
        sev_word = (d.get("severity") or "").lower()
        if sev_word in _TESTSSL_SKIP or not sev_word:
            continue
        sev = _sev(sev_word, Severity.low)
        if sev == Severity.info:
            continue
        fid = d.get("id") or "testssl"
        obs.findings.append(
            Finding(
                kind="tls:" + str(fid), severity=sev,
                entity_type=entity_type, entity_id=int(entity_id),
                title=f"TLS: {fid}",
                description=str(d.get("finding") or d.get("cve") or "")[:500],
                source_tool="testssl", template_id=str(fid),
                confidence=0.7,
            )
        )
    return obs


# -- enum: parameter discovery -------------------------------------------
def parse_arjun(result: ToolResult, context: dict) -> Observation:
    """arjun -oJ: {url: [params]} → endpoint with discovered parameters."""
    obs = Observation(raw_excerpt=result.stdout[:2000])
    webapp_id = context.get("webapp_id")
    if webapp_id is None:
        return obs
    for d in _iter_json_lines(result.stdout):
        for url, params in d.items():
            if not isinstance(params, list):
                continue
            path = urlparse(str(url)).path or context.get("path") or "/"
            names = [str(p) for p in params if p]
            if names:
                obs.endpoints.append(
                    Endpoint(webapp_id=webapp_id,
                             method=str(context.get("method", "GET")).upper(),
                             path=path, params=names)
                )
    return obs


# -- enum: JS-rendered crawl ---------------------------------------------
def parse_jscrawl(result: ToolResult, context: dict) -> Observation:
    """jscrawl JSONL: {url, method, params, source} → endpoints (+ hosts)."""
    obs = Observation(raw_excerpt=result.stdout[:2000])
    webapp_id = context.get("webapp_id")
    seen: set[tuple[str, str]] = set()
    seen_host: set[str] = set()
    for d in _iter_json_lines(result.stdout):
        url = d.get("url")
        if not url:
            continue
        parsed = urlparse(str(url))
        host = (parsed.hostname or "").lower()
        if host and host not in seen_host:
            seen_host.add(host)
            obs.hosts.append(Host(hostname=host))
        if webapp_id is None:
            continue
        method = str(d.get("method") or "GET").upper()
        path = parsed.path or "/"
        key = (method, path)
        if key in seen:
            continue
        seen.add(key)
        params = d.get("params") if isinstance(d.get("params"), list) else []
        obs.endpoints.append(
            Endpoint(webapp_id=webapp_id, method=method, path=path,
                     params=[str(p) for p in params if p])
        )
    return obs


# -- exploit: credential brute force -------------------------------------
_HYDRA_HIT = re.compile(
    r"host:\s*(?P<host>\S+)\s+login:\s*(?P<login>\S+)\s+password:\s*(?P<password>\S+)",
    re.IGNORECASE,
)


def parse_hydra(result: ToolResult, context: dict) -> Observation:
    """Scrape hydra stdout for recovered credentials."""
    obs = Observation(raw_excerpt=result.stdout[:4000])
    entity_id = context.get("host_id") or context.get("entity_id")
    entity_type = "Host" if context.get("host_id") else context.get("entity_type", "Host")
    hits = [m.groupdict() for m in _HYDRA_HIT.finditer(result.stdout)]
    if not hits or entity_id is None:
        return obs
    ev = Evidence(raw_excerpt=result.stdout[:2000])
    obs.evidence.append(ev)
    creds = ", ".join(f"{h['login']}:{h['password']}" for h in hits)
    obs.findings.append(
        Finding(
            kind="weak-credentials", severity=Severity.high,
            entity_type=entity_type, entity_id=int(entity_id),
            title=f"Valid credentials recovered ({len(hits)})",
            description=f"hydra recovered working login(s): {creds}",
            recommendation="Enforce strong passwords, rate limiting / lockout, and MFA.",
            source_tool="hydra", confidence=0.95,
        )
    )
    return obs


# -- metasploit -----------------------------------------------------------
# Success/compromise markers in msfconsole batch output.
_MSF_SESSION = re.compile(
    r"(?im)^\s*\[\*\]\s+(?:Command shell|Meterpreter)\s+session\s+\d+\s+opened"
)
_MSF_VULN = re.compile(r"(?im)^\s*\[\+\]\s+.*\b(?:vulnerable|exploit(?:ed)? successful|"
                       r"the target (?:is|appears) vulnerable|logged in|valid)\b.*$")


def parse_metasploit(result: ToolResult, context: dict) -> Observation:
    """Scrape msfconsole batch output for a session or a positive check."""
    obs = Observation(raw_excerpt=result.stdout[:4000])
    entity_id = context.get("host_id") or context.get("entity_id")
    entity_type = "Host" if context.get("host_id") else context.get("entity_type", "Host")
    text = result.stdout or ""

    session = bool(_MSF_SESSION.search(text))
    vuln_lines = [m.group(0).strip() for m in _MSF_VULN.finditer(text)]
    if not (session or vuln_lines) or entity_id is None:
        return obs

    ev = Evidence(raw_excerpt=text[:2000])
    obs.evidence.append(ev)
    if session:
        sev, title = Severity.critical, "Metasploit opened a session on the target"
        desc = "A command shell / Meterpreter session was established — remote code execution confirmed."
    else:
        sev, title = Severity.high, "Metasploit module reported the target vulnerable"
        desc = "msfconsole reported a positive result:\n" + "\n".join(vuln_lines[:5])
    obs.findings.append(
        Finding(
            kind="exploit", severity=sev,
            entity_type=entity_type, entity_id=int(entity_id),
            title=title, description=desc,
            recommendation="Patch/upgrade the affected service; restrict exposure; rotate any exposed secrets.",
            source_tool="metasploit", confidence=0.95 if session else 0.75,
        )
    )
    return obs


# -- dalfox ---------------------------------------------------------------
def parse_dalfox(result: ToolResult, context: dict) -> Observation:
    """Parse dalfox JSONL output into XSS findings.

    dalfox emits one JSON object per line; a verified vuln has type == "V".
    """
    obs = Observation(raw_excerpt=result.stdout[:4000])
    entity_id = context.get("webapp_id") or context.get("entity_id") or context.get("endpoint_id")
    entity_type = (
        "WebApp" if context.get("webapp_id")
        else "Endpoint" if context.get("endpoint_id")
        else context.get("entity_type", "WebApp")
    )
    if entity_id is None:
        return obs

    verified = []
    for line in (result.stdout or "").splitlines():
        line = line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if str(rec.get("type", "")).upper() == "V":
            verified.append(rec)

    if not verified:
        return obs

    ev = Evidence(raw_excerpt=result.stdout[:2000])
    obs.evidence.append(ev)
    first = verified[0]
    sev = _SEV.get(str(first.get("severity", "high")).lower(), Severity.high)
    params = sorted({str(r.get("param")) for r in verified if r.get("param")})
    payload = first.get("payload") or first.get("data") or ""
    obs.findings.append(
        Finding(
            kind="xss", severity=sev,
            entity_type=entity_type, entity_id=int(entity_id),
            title=f"Cross-site scripting confirmed ({len(verified)} vector(s))",
            description=(
                "dalfox verified XSS"
                + (f" on parameter(s): {', '.join(params)}" if params else "")
                + (f"\nPoC payload: {payload[:300]}" if payload else "")
            ),
            recommendation="Context-aware output encoding; a strict CSP; validate/sanitize inputs.",
            source_tool="dalfox", confidence=0.9,
        )
    )
    return obs


# -- graphql introspection ------------------------------------------------
def _graphql_schema(stdout: str) -> dict | None:
    """Pull ``data.__schema`` out of a GraphQL introspection response.

    Returns the schema dict when introspection is enabled, else ``None``
    (errors-only response, non-JSON, or a REST endpoint that happened to
    answer).
    """
    text = (stdout or "").strip()
    if not text or text[0] not in "{[":
        return None
    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        return None
    if not isinstance(doc, dict):
        return None
    data = doc.get("data")
    if not isinstance(data, dict):
        return None
    schema = data.get("__schema")
    return schema if isinstance(schema, dict) else None


def _graphql_op_fields(schema: dict, op_type_key: str) -> list[str]:
    """Field names of the query/mutation/subscription root type, if present."""
    root = schema.get(op_type_key) or {}
    root_name = root.get("name") if isinstance(root, dict) else None
    if not root_name:
        return []
    for t in schema.get("types") or []:
        if isinstance(t, dict) and t.get("name") == root_name:
            return [f.get("name") for f in (t.get("fields") or []) if isinstance(f, dict) and f.get("name")]
    return []


def parse_graphql(result: ToolResult, context: dict) -> Observation:
    """Turn a GraphQL introspection response into a finding + attack surface.

    When introspection is enabled the schema is information disclosure in its
    own right; the mutation list is the write-side attack surface, so it is
    summarised into the finding description. A disabled/guarded endpoint
    produces no finding.
    """
    obs = Observation(raw_excerpt=result.stdout[:4000], source_tool="graphql")
    schema = _graphql_schema(result.stdout)
    if schema is None:
        return obs

    entity_id = context.get("webapp_id") or context.get("endpoint_id") or context.get("entity_id")
    entity_type = (
        "WebApp" if context.get("webapp_id")
        else "Endpoint" if context.get("endpoint_id")
        else context.get("entity_type", "WebApp")
    )
    if entity_id is None:
        return obs

    queries = _graphql_op_fields(schema, "queryType")
    mutations = _graphql_op_fields(schema, "mutationType")
    subscriptions = _graphql_op_fields(schema, "subscriptionType")
    type_count = len([t for t in (schema.get("types") or []) if isinstance(t, dict)])

    ev = Evidence(raw_excerpt=result.stdout[:2000])
    obs.evidence.append(ev)

    sample_mut = ", ".join(mutations[:12]) + ("…" if len(mutations) > 12 else "")
    sample_qry = ", ".join(queries[:12]) + ("…" if len(queries) > 12 else "")
    desc = (
        f"GraphQL introspection is enabled, exposing the full schema: "
        f"{type_count} types, {len(queries)} queries, {len(mutations)} mutations, "
        f"{len(subscriptions)} subscriptions.\n"
    )
    if mutations:
        desc += f"Mutations (write-side attack surface): {sample_mut}\n"
    if queries:
        desc += f"Queries: {sample_qry}"

    obs.findings.append(
        Finding(
            kind="graphql-introspection",
            severity=Severity.medium if mutations else Severity.low,
            entity_type=entity_type,
            entity_id=int(entity_id),
            title="GraphQL introspection enabled",
            description=desc.strip(),
            recommendation=(
                "Disable introspection in production (or gate it behind auth); "
                "enforce query depth/complexity limits and authorization on every "
                "mutation and sensitive field."
            ),
            source_tool="graphql",
            confidence=0.95,
        )
    )
    return obs
