"""Tests for the JS-rendering crawler tool: argv builder + JSONL parser.

The parser is pure and fully covered here. An optional end-to-end test drives
the real Node/Playwright script against a local server; it is skipped unless
node + playwright are present.
"""
from __future__ import annotations

import json
import shutil
import subprocess

import pytest

from pentagent.parsers import parse_for
from pentagent.tools import default_registry
from pentagent.tools.base import ToolResult


def _result(stdout):
    return ToolResult(tool="jscrawl", argv=[], stdout=stdout, stderr="", exit_code=0, duration_s=0.1)


def test_jscrawl_registered_and_argv():
    t = default_registry.get("jscrawl")
    argv = t.build_argv({"url": "https://x", "depth": 3, "headers": ["Cookie: a=b"]})
    assert argv[0].endswith("js_crawl.js")
    assert argv[1] == "https://x"
    assert "--depth" in argv and "3" in argv
    assert "--header" in argv and "Cookie: a=b" in argv
    assert t.spec.binary == "node"


def test_parse_jscrawl_endpoints_and_params():
    lines = "\n".join(json.dumps(o) for o in [
        {"url": "https://api.x/", "method": "GET", "params": [], "source": "link"},
        {"url": "https://api.x/search", "method": "GET", "params": ["q", "lang"], "source": "form"},
        {"url": "https://api.x/api/items?page=2", "method": "GET", "params": ["page"], "source": "xhr"},
        {"url": "https://api.x/search", "method": "GET", "params": ["q"], "source": "link"},  # dup (method,path)
    ])
    obs = parse_for("jscrawl", _result(lines), {"webapp_id": 3})
    paths = {(e.method, e.path) for e in obs.endpoints}
    assert ("GET", "/search") in paths and ("GET", "/api/items") in paths
    search = next(e for e in obs.endpoints if e.path == "/search")
    assert set(search.params) == {"q", "lang"}        # first wins, deduped
    assert any(h.hostname == "api.x" for h in obs.hosts)


def test_parse_jscrawl_without_webapp_id_still_records_hosts():
    obs = parse_for("jscrawl", _result(json.dumps(
        {"url": "https://api.x/a", "method": "GET", "params": [], "source": "link"})))
    assert obs.endpoints == []
    assert obs.hosts and obs.hosts[0].hostname == "api.x"


# -- optional live run ----------------------------------------------------
def _playwright_ready() -> bool:
    if not shutil.which("node"):
        return False
    try:
        r = subprocess.run(["node", "-e", "require('playwright')"],
                           capture_output=True, timeout=20)
        return r.returncode == 0
    except Exception:
        return False


@pytest.mark.skipif(not _playwright_ready(), reason="node + playwright not available")
def test_jscrawl_live_against_local_server(tmp_path):
    import http.server
    import socketserver
    import threading
    from importlib.resources import files

    (tmp_path / "index.html").write_text(
        '<a href="/about?id=1">a</a>'
        '<form action="/search" method="get"><input name="q"></form>'
        '<script>fetch("/api/items?page=2")</script>'
    )
    (tmp_path / "about.html").write_text('<a href="/">home</a>')

    class H(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *a, **k):
            super().__init__(*a, directory=str(tmp_path), **k)
        def log_message(self, *a):
            pass

    with socketserver.TCPServer(("127.0.0.1", 0), H) as srv:
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        script = str(files("pentagent.tools").joinpath("scripts", "js_crawl.js"))
        r = subprocess.run(
            ["node", script, f"http://127.0.0.1:{port}/", "--depth", "2",
             "--max-pages", "10", "--timeout", "15000"],
            capture_output=True, text=True, timeout=90)
        srv.shutdown()

    assert r.returncode == 0, r.stderr
    rows = [json.loads(line) for line in r.stdout.splitlines() if line.strip()]
    urls = {row["url"] for row in rows}
    assert any(u.endswith("/search") for u in urls)             # form
    assert any("page=2" in u for u in urls)                      # xhr
    search = next(row for row in rows if row["url"].endswith("/search"))
    assert "q" in search["params"]
