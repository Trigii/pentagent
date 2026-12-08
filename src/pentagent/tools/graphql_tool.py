"""GraphQL introspection recon — map a GraphQL endpoint's schema.

GraphQL endpoints frequently ship with introspection left enabled in
production, which hands an attacker the entire schema: every query, every
mutation, every type and field. That is both a finding in its own right
(information disclosure) and the single most valuable recon step against a
GraphQL target — the mutation list *is* the write-side attack surface.

This tool POSTs the standard introspection query with ``curl`` (always
present, and read-only, so it runs in ``safe`` mode) and leaves the parsing
to :func:`~pentagent.parsers.extra.parse_graphql`, which turns an enabled
schema into a finding plus a summary of the exposed queries/mutations. A
custom query body can be supplied via ``query_json`` to probe a specific
operation instead.

Params:
  - url: str (required) — the GraphQL endpoint (e.g. https://host/graphql)
  - headers: list[str] — extra ``Name: Value`` headers (auth, etc.)
  - query_json: str — raw JSON request body (defaults to introspection)
  - timeout: int — curl max-time seconds (default 20)
  - insecure: bool — pass ``-k`` to accept self-signed TLS (default False)
"""
from __future__ import annotations

from typing import Any

from .base import Tool, ToolSpec
from .registry import register_tool

# Compact introspection query: enough to enumerate the schema's shape and the
# fields of every type (so the parser can list queries and mutations) without
# pulling the full type-ref graph the giant canonical query returns.
INTROSPECTION_QUERY = (
    '{"query":"query IntrospectionQuery { __schema { '
    "queryType { name } mutationType { name } subscriptionType { name } "
    'types { name kind fields { name } } } }"}'
)


@register_tool
class GraphqlTool(Tool):
    spec = ToolSpec(
        name="graphql",
        binary="curl",
        supports_modes=("safe", "aggressive"),
        category="web-recon",
    )

    def build_argv(self, params: dict[str, Any]) -> list[str]:
        url = params.get("url") or params.get("target")
        if not url:
            raise ValueError("graphql requires `url` (the GraphQL endpoint)")
        body = params.get("query_json") or INTROSPECTION_QUERY
        argv = [
            "-s", "-S",                       # silent but still show errors
            "-m", str(int(params.get("timeout", 20))),
            "-X", "POST",
            "-H", "Content-Type: application/json",
        ]
        if params.get("insecure"):
            argv.append("-k")
        for h in params.get("headers") or []:
            argv.extend(["-H", str(h)])
        argv.extend(["-d", str(body), str(url)])
        return argv

    def targets(self, params: dict[str, Any]) -> list[str]:
        u = params.get("url") or params.get("target")
        return [u] if u else []
