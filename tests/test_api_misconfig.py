"""Tests for OpenAPI ingestion and the misconfig analyzers/scanner."""
from __future__ import annotations

import json

from pentagent.api import parse_openapi, to_observation
from pentagent.misconfig import check_cors, check_security_headers, check_takeover
from pentagent.misconfig.scanner import MisconfigScanner


# --------------------------------------------------------------------------
# OpenAPI / Swagger ingestion
# --------------------------------------------------------------------------
OPENAPI3 = json.dumps({
    "openapi": "3.0.0",
    "servers": [{"url": "https://api.example.com/v1"}],
    "paths": {
        "/users/{id}": {
            "parameters": [{"name": "id", "in": "path"}],
            "get": {"parameters": [{"name": "fields", "in": "query"}]},
            "post": {
                "requestBody": {"content": {"application/json": {
                    "schema": {"properties": {"name": {}, "email": {}}}}}}
            },
        },
        "/ping": {"get": {}},
    },
})

SWAGGER2 = json.dumps({
    "swagger": "2.0",
    "basePath": "/api",
    "paths": {"/search": {"get": {"parameters": [{"name": "q", "in": "query"}]}}},
})


def test_parse_openapi3_paths_methods_params_and_server_base():
    eps = {(e.method, e.path): e for e in parse_openapi(OPENAPI3)}
    assert ("GET", "/v1/users/{id}") in eps
    assert set(eps[("GET", "/v1/users/{id}")].params) == {"id", "fields"}
    # POST body properties become params too (plus the shared path param)
    assert set(eps[("POST", "/v1/users/{id}")].params) == {"id", "name", "email"}
    assert ("GET", "/v1/ping") in eps


def test_parse_swagger2_basepath():
    eps = parse_openapi(SWAGGER2)
    assert eps[0].path == "/api/search"
    assert eps[0].params == ["q"]


def test_parse_openapi_yaml_and_empty():
    yaml_spec = "openapi: 3.0.0\npaths:\n  /x:\n    get: {}\n"
    assert parse_openapi(yaml_spec)[0].path == "/x"
    assert parse_openapi("{}") == []


def test_to_observation_binds_webapp_id():
    obs = to_observation(parse_openapi(SWAGGER2), webapp_id=9)
    assert obs.endpoints[0].webapp_id == 9
    assert obs.source_tool == "openapi"


# --------------------------------------------------------------------------
# pure misconfig checks
# --------------------------------------------------------------------------
def test_security_headers_flags_missing_and_respects_present():
    issues = check_security_headers("https://x", 200, {"X-Frame-Options": "DENY"})
    titles = {i.title for i in issues}
    assert "Missing security header: content-security-policy" in titles
    assert "Missing security header: x-frame-options" not in titles


def test_security_headers_hsts_only_https():
    http_issues = {i.title for i in check_security_headers("http://x", 200, {})}
    assert "Missing security header: strict-transport-security" not in http_issues
    https_issues = {i.title for i in check_security_headers("https://x", 200, {})}
    assert "Missing security header: strict-transport-security" in https_issues


def test_cors_wildcard_with_credentials_is_high():
    issues = check_cors("https://x", "https://evil.test",
                        {"Access-Control-Allow-Origin": "*",
                         "Access-Control-Allow-Credentials": "true"})
    assert issues and issues[0].severity == "high"


def test_cors_reflected_origin():
    issues = check_cors("https://x", "https://evil.test",
                        {"Access-Control-Allow-Origin": "https://evil.test"})
    assert issues and "reflects arbitrary Origin" in issues[0].title
    # no ACAO header → nothing
    assert check_cors("https://x", "https://evil.test", {}) == []


def test_takeover_body_fingerprint_and_cname():
    f = check_takeover("gone.example.com", body="There isn't a GitHub Pages site here")
    assert f and f.service == "GitHub Pages"
    # CNAME-only (no body) is a lower-confidence lead
    f2 = check_takeover("gone.example.com", cname="foo.herokudns.com")
    assert f2 and f2.service == "Heroku" and f2.confidence < 0.6
    assert check_takeover("ok.example.com", body="normal page") is None


# --------------------------------------------------------------------------
# scanner (with fake fetch)
# --------------------------------------------------------------------------
def test_scanner_emits_header_cors_and_takeover_findings():
    def fake_fetch(method, url, headers):
        if headers.get("Origin"):
            return 200, {"Access-Control-Allow-Origin": "https://evil.example.com",
                         "Access-Control-Allow-Credentials": "true"}, ""
        return 200, {}, "No such app"   # Heroku takeover fingerprint

    scanner = MisconfigScanner(fetch=fake_fetch)
    findings = scanner.scan_webapp(base_url="https://sub.example.com", webapp_id=4)
    kinds = {f.kind for f in findings}
    assert "security-header" in kinds
    assert "cors" in kinds
    assert "subdomain-takeover" in kinds
    assert all(f.entity_id == 4 and f.entity_type == "WebApp" for f in findings)


def test_scanner_swallows_fetch_errors():
    def boom(method, url, headers):
        raise RuntimeError("network down")
    assert MisconfigScanner(fetch=boom).scan_webapp(base_url="https://x", webapp_id=1) == []
