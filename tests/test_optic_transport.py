"""OPTIC MCP transport: resilience to the SDK's streamable-HTTP client rename."""
from __future__ import annotations

import types

import pytest

from pentagent.optic import transport


def _mod(*, new=False, old=False):
    m = types.SimpleNamespace()
    if new:
        m.streamable_http_client = lambda url: ("new", url)
    if old:
        m.streamablehttp_client = lambda url: ("old", url)
    return m


def test_resolves_new_name():
    fn = transport._resolve_streamable_http_client(_mod(new=True))
    assert fn("u") == ("new", "u")


def test_resolves_legacy_name():
    fn = transport._resolve_streamable_http_client(_mod(old=True))
    assert fn("u") == ("old", "u")


def test_prefers_new_over_legacy():
    assert transport._resolve_streamable_http_client(_mod(new=True, old=True))("u")[0] == "new"


def test_raises_when_neither_present():
    with pytest.raises(ImportError):
        transport._resolve_streamable_http_client(_mod())


def test_installed_sdk_exposes_a_client():
    """Against the real installed mcp SDK, resolution must succeed."""
    pytest.importorskip("mcp.client.streamable_http")
    assert callable(transport._resolve_streamable_http_client())
