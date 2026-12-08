"""GraphQL introspection recon: the curl-backed tool + the parser."""
from __future__ import annotations

import json

from pentagent.parsers import parse_for
from pentagent.tools.base import ToolResult
from pentagent.tools.graphql_tool import GraphqlTool, INTROSPECTION_QUERY


def _result(stdout: str) -> ToolResult:
    return ToolResult(
        tool="graphql", argv=[], stdout=stdout, stderr="", exit_code=0, duration_s=0.1
    )


def _schema_stdout(*, mutations=True) -> str:
    types = [
        {"name": "Query", "kind": "OBJECT", "fields": [{"name": "me"}, {"name": "users"}]},
        {"name": "User", "kind": "OBJECT", "fields": [{"name": "id"}, {"name": "email"}]},
    ]
    schema = {
        "queryType": {"name": "Query"},
        "subscriptionType": None,
        "types": types,
    }
    if mutations:
        types.append(
            {"name": "Mutation", "kind": "OBJECT",
             "fields": [{"name": "deleteUser"}, {"name": "resetPassword"}]}
        )
        schema["mutationType"] = {"name": "Mutation"}
    else:
        schema["mutationType"] = None
    return json.dumps({"data": {"__schema": schema}})


# --------------------------------------------------------------- tool
def test_tool_builds_introspection_post():
    argv = GraphqlTool().build_argv({"url": "https://h/graphql"})
    assert argv[0:2] == ["-s", "-S"]
    assert "-X" in argv and argv[argv.index("-X") + 1] == "POST"
    # content-type header present
    assert "Content-Type: application/json" in argv
    # body is the introspection query, endpoint is last
    assert INTROSPECTION_QUERY in argv
    assert argv[-1] == "https://h/graphql"
    assert GraphqlTool().targets({"url": "https://h/graphql"}) == ["https://h/graphql"]


def test_tool_passes_headers_and_insecure_and_custom_query():
    argv = GraphqlTool().build_argv({
        "url": "https://h/graphql",
        "headers": ["Authorization: Bearer x"],
        "insecure": True,
        "query_json": '{"query":"{ me { id } }"}',
    })
    assert "-k" in argv
    assert "Authorization: Bearer x" in argv
    assert '{"query":"{ me { id } }"}' in argv
    assert INTROSPECTION_QUERY not in argv


def test_tool_requires_url():
    try:
        GraphqlTool().build_argv({})
        assert False, "expected ValueError"
    except ValueError:
        pass


# --------------------------------------------------------------- parser
def test_introspection_enabled_with_mutations_is_medium():
    obs = parse_for("graphql", _result(_schema_stdout(mutations=True)), {"webapp_id": 1})
    assert len(obs.findings) == 1
    f = obs.findings[0]
    assert f.kind == "graphql-introspection"
    assert f.severity.value == "medium"
    assert f.entity_type == "WebApp" and f.entity_id == 1
    assert "deleteUser" in f.description and "resetPassword" in f.description
    assert "2 queries" in f.description and "2 mutations" in f.description
    assert obs.evidence  # evidence captured


def test_introspection_without_mutations_is_low():
    obs = parse_for("graphql", _result(_schema_stdout(mutations=False)), {"webapp_id": 2})
    assert obs.findings[0].severity.value == "low"
    assert "0 mutations" in obs.findings[0].description


def test_endpoint_entity_resolution():
    obs = parse_for("graphql", _result(_schema_stdout()), {"endpoint_id": 7})
    assert obs.findings[0].entity_type == "Endpoint" and obs.findings[0].entity_id == 7


def test_introspection_disabled_no_finding():
    disabled = json.dumps({"errors": [{"message": "introspection is disabled"}]})
    obs = parse_for("graphql", _result(disabled), {"webapp_id": 1})
    assert obs.findings == []


def test_non_json_no_finding():
    obs = parse_for("graphql", _result("<html>404</html>"), {"webapp_id": 1})
    assert obs.findings == []


def test_no_entity_no_finding():
    # schema present but nowhere to attach → no finding, no crash
    obs = parse_for("graphql", _result(_schema_stdout()), {})
    assert obs.findings == []
