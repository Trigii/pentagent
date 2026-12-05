"""Credential-attack proposals (hydra) off discovered login services.

A senior tester, once enumeration turns up an auth service — SSH, FTP, RDP, a
database — tries weak/default credentials against it. This maps a discovered
:class:`Service` to the right hydra module and builds a throttled, opt-in
proposal. Kept separate from the heuristics core so the credential policy
(which services, which wordlists) lives in one small, testable place.

Gating is the caller's job: hydra is aggressive and noisy, so heuristics only
calls this in aggressive/ctf mode with the tool enabled, exactly like sqlmap.
"""
from __future__ import annotations

from ..memory import Host, Service
from .actions import Action, ActionPriority

# Service key → hydra module name. Only services hydra can actually attack and
# that make sense to try credentials against. Web forms are deliberately out of
# scope here (they need a per-form spec).
_HYDRA_MODULE: dict[str, str] = {
    "ssh": "ssh",
    "ftp": "ftp",
    "telnet": "telnet",
    "smb": "smb",
    "mysql": "mysql",
    "postgres": "postgres",
    "mssql": "mssql",
    "oracle": "oracle",
    "rdp": "rdp",
    "vnc": "vnc",
    "pop3": "pop3",
    "imap": "imap",
    "smtp": "smtp",
    "redis": "redis",
    "mongodb": "mongodb",
}

_DEFAULT_USERLIST = "/usr/share/seclists/Usernames/top-usernames-shortlist.txt"
_DEFAULT_PASSLIST = "/usr/share/seclists/Passwords/Common-Credentials/10-million-password-list-top-100.txt"


def hydra_module_for(service_key: str) -> str | None:
    return _HYDRA_MODULE.get((service_key or "").lower())


def propose_credential_attacks(
    services: list[Service],
    hosts: list[Host],
    *,
    service_key,
    done: set,
    userlist: str | None = None,
    passlist: str | None = None,
    tasks: int = 4,
) -> list[Action]:
    """One hydra proposal per (host, auth-service) not already attempted.

    `service_key` is the heuristics helper mapping a Service to a profile key
    (reused so port/product normalisation stays consistent). `done` is the set
    of (host_label, port) already proposed, mutated here.
    """
    hosts_by_id = {h.id: h for h in hosts if h.id is not None}
    ul = userlist or _DEFAULT_USERLIST
    pl = passlist or _DEFAULT_PASSLIST
    out: list[Action] = []
    for s in services:
        key = service_key(s)
        module = hydra_module_for(key) if key else None
        if not module:
            continue
        host = hosts_by_id.get(s.host_id)
        label = (host.ip or host.hostname) if host else None
        if not label:
            continue
        dedup = (label, int(s.port))
        if dedup in done:
            continue
        done.add(dedup)
        out.append(Action(
            tool="hydra",
            params={
                "target": label, "service": module, "port": int(s.port),
                "userlist": ul, "passlist": pl, "tasks": int(tasks),
                "host_id": s.host_id,
            },
            parser_context={"entity_type": "Host", "entity_id": s.host_id},
            reason=f"weak/default credential check on {module} at {label}:{s.port}",
            expected_signal="valid login(s) via online brute force",
            priority=ActionPriority.normal,
        ))
    return out


__all__ = ["hydra_module_for", "propose_credential_attacks"]
