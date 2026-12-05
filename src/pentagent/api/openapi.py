"""OpenAPI / Swagger ingestion.

An API spec is the richest possible attack-surface map: every path, method and
parameter, declared. This parses OpenAPI 3.x and Swagger 2.0 (JSON or YAML)
into endpoints + parameter names, which become graph `Endpoint` rows ready for
parameter-level testing. Pure parsing — the caller commits.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import urlparse

from ..memory import Endpoint, Observation

_METHODS = {"get", "put", "post", "delete", "patch", "options", "head", "trace"}


@dataclass
class ApiEndpoint:
    method: str
    path: str
    params: list[str] = field(default_factory=list)


def _load(text: str) -> dict:
    text = text.strip()
    if not text:
        raise ValueError("empty spec")
    # Try JSON, then YAML.
    import json
    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        import yaml
        doc = yaml.safe_load(text)
    if not isinstance(doc, dict):
        raise ValueError("spec did not parse to an object")
    return doc


def _base_path(doc: dict) -> str:
    """Server/basePath prefix. OpenAPI 3 uses `servers[0].url`; Swagger 2 uses
    `basePath`. We only keep the path component."""
    servers = doc.get("servers")
    if isinstance(servers, list) and servers:
        url = servers[0].get("url") if isinstance(servers[0], dict) else ""
        path = urlparse(str(url)).path if "://" in str(url) else str(url)
        return "/" + path.strip("/") if path and path != "/" else ""
    bp = doc.get("basePath")
    if isinstance(bp, str) and bp not in ("", "/"):
        return "/" + bp.strip("/")
    return ""


def _param_names(*blocks) -> list[str]:
    names: list[str] = []
    for block in blocks:
        if not isinstance(block, list):
            continue
        for p in block:
            if isinstance(p, dict):
                loc = p.get("in")
                name = p.get("name")
                if name and loc in ("query", "path", "header", "formData", "cookie", None):
                    names.append(str(name))
    return names


def _body_param_names(op: dict) -> list[str]:
    """requestBody (OpenAPI 3) JSON schema property names → parameter names."""
    names: list[str] = []
    rb = op.get("requestBody")
    if not isinstance(rb, dict):
        return names
    content = rb.get("content")
    if not isinstance(content, dict):
        return names
    for media in content.values():
        schema = media.get("schema") if isinstance(media, dict) else None
        props = schema.get("properties") if isinstance(schema, dict) else None
        if isinstance(props, dict):
            names.extend(str(k) for k in props.keys())
    return names


def parse_openapi(text: str) -> list[ApiEndpoint]:
    """Parse an OpenAPI 3 / Swagger 2 document into endpoints."""
    doc = _load(text)
    base = _base_path(doc)
    paths = doc.get("paths")
    out: list[ApiEndpoint] = []
    if not isinstance(paths, dict):
        return out
    for raw_path, item in paths.items():
        if not isinstance(item, dict):
            continue
        path = base + "/" + str(raw_path).lstrip("/")
        path = "/" + path.strip("/") if path.strip("/") else "/"
        shared = item.get("parameters")
        for method, op in item.items():
            if method.lower() not in _METHODS or not isinstance(op, dict):
                continue
            params = _param_names(shared, op.get("parameters"))
            params += _body_param_names(op)
            # dedupe, preserve order
            seen: set[str] = set()
            uniq = [p for p in params if not (p in seen or seen.add(p))]
            out.append(ApiEndpoint(method=method.upper(), path=path, params=uniq))
    return out


def to_observation(endpoints: list[ApiEndpoint], webapp_id: int) -> Observation:
    obs = Observation(source_tool="openapi")
    for e in endpoints:
        obs.endpoints.append(
            Endpoint(webapp_id=webapp_id, method=e.method, path=e.path, params=list(e.params))
        )
    return obs


__all__ = ["ApiEndpoint", "parse_openapi", "to_observation"]
