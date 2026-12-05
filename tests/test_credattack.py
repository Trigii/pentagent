"""Tests for credential-attack (hydra) proposals and deeper arjun argv."""
from __future__ import annotations

from pentagent.memory import Host, Service
from pentagent.strategy.credattack import hydra_module_for, propose_credential_attacks
from pentagent.tools import default_registry


def _svc_key(s: Service) -> str | None:
    # stand-in for followups._service_key: map by port
    return {22: "ssh", 21: "ftp", 3306: "mysql", 80: "http"}.get(s.port)


def test_hydra_module_mapping():
    assert hydra_module_for("ssh") == "ssh"
    assert hydra_module_for("postgres") == "postgres"
    assert hydra_module_for("http") is None          # web forms out of scope here


def test_proposes_hydra_for_auth_services_only():
    hosts = [Host(id=1, ip="10.0.0.5", hostname="box")]
    services = [
        Service(id=1, host_id=1, port=22),   # ssh → yes
        Service(id=2, host_id=1, port=3306), # mysql → yes
        Service(id=3, host_id=1, port=80),   # http → no module
    ]
    done: set = set()
    actions = propose_credential_attacks(services, hosts, service_key=_svc_key, done=done)
    modules = {a.params["service"] for a in actions}
    assert modules == {"ssh", "mysql"}
    assert all(a.tool == "hydra" for a in actions)
    assert all(a.params["target"] == "10.0.0.5" for a in actions)
    # dedup: a second pass with the same `done` proposes nothing new
    assert propose_credential_attacks(services, hosts, service_key=_svc_key, done=done) == []


def test_hydra_wordlists_overridable():
    hosts = [Host(id=1, ip="10.0.0.5")]
    services = [Service(id=1, host_id=1, port=22)]
    actions = propose_credential_attacks(
        services, hosts, service_key=_svc_key, done=set(),
        userlist="/u.txt", passlist="/p.txt", tasks=2)
    a = actions[0]
    assert a.params["userlist"] == "/u.txt" and a.params["passlist"] == "/p.txt"
    assert a.params["tasks"] == 2


def test_arjun_argv_wordlist_and_chunk():
    argv = default_registry.get("arjun").build_argv(
        {"url": "https://x/api", "method": "POST", "wordlist": "/w.txt", "chunk": 250})
    assert "-w" in argv and "/w.txt" in argv
    assert "-c" in argv and "250" in argv
    assert "-m" in argv and "POST" in argv
