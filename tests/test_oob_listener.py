"""Out-of-band interaction listener — correlation + a real loopback round-trip."""
from __future__ import annotations

import urllib.request

import pytest

from pentagent.oob import OOBListener
from pentagent.oob.listener import _token_from


# --------------------------------------------------------------- token parsing
def test_token_from_host_label():
    assert _token_from("abc1234567.oob.example:80", "/") == "abc1234567"


def test_token_from_path_segment():
    assert _token_from("127.0.0.1", "/abc1234567/callback?x=1") == "abc1234567"


def test_token_from_none_when_too_short():
    assert _token_from("x.example", "/y") is None


# --------------------------------------------------------------- live server
@pytest.fixture
def listener():
    lis = OOBListener().start()
    yield lis
    lis.stop()


def test_new_canary_shape(listener):
    c = listener.new_canary()
    assert set(c) == {"token", "host", "url"}
    assert c["host"].startswith(c["token"] + ".")
    assert c["url"].endswith("/" + c["token"])
    assert f":{listener.port}/" in c["url"]


def test_real_callback_is_recorded_and_confirms(listener):
    c = listener.new_canary()
    # Simulate the target fetching the canary URL (path-based correlation).
    with urllib.request.urlopen(c["url"], timeout=3) as r:
        assert r.status == 200
    assert listener.wait(c["token"], timeout=3) is True
    hits = listener.interactions(c["token"])
    assert len(hits) == 1
    assert hits[0].method == "GET"
    assert hits[0].path.endswith(c["token"])


def test_unrelated_token_not_confirmed(listener):
    c = listener.new_canary()
    with urllib.request.urlopen(c["url"], timeout=3):
        pass
    other = listener.new_canary()
    assert listener.confirmed(other["token"]) is False
    assert listener.wait(other["token"], timeout=0.3) is False


def test_host_header_correlation(listener):
    c = listener.new_canary()
    # A request to the root path but with the canary in the Host header
    # (DNS/Host-based SSRF callback).
    req = urllib.request.Request(f"http://{listener.host}:{listener.port}/",
                                 headers={"Host": c["host"]})
    with urllib.request.urlopen(req, timeout=3):
        pass
    assert listener.confirmed(c["token"]) is True


def test_context_manager_starts_and_stops():
    with OOBListener() as lis:
        c = lis.new_canary()
        with urllib.request.urlopen(c["url"], timeout=3):
            pass
        assert lis.confirmed(c["token"])
