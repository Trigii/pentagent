"""Tests for the specialist team: phase ownership and controller dispatch."""
from __future__ import annotations

from pentagent.strategy import (
    Action,
    ENUMERATE,
    EXPLOIT,
    POST_EXPLOIT,
    SpecialistTeam,
)
from pentagent.strategy.phases import Phase


def _a(tool: str) -> Action:
    return Action(tool=tool, params={"target": "x.example.com"}, reason="r")


def test_phase_ownership():
    # enumerate owns recon/enum/vuln; exploit owns exploit
    assert ENUMERATE.owns_phase(Phase.recon)
    assert ENUMERATE.owns_phase(Phase.enum)
    assert ENUMERATE.owns_phase(Phase.vuln)
    assert not ENUMERATE.owns_phase(Phase.exploit)
    assert EXPLOIT.owns_phase(Phase.exploit)
    assert POST_EXPLOIT.owns == frozenset()


def test_claim_filters_by_phase():
    cands = [_a("subfinder"), _a("httpx"), _a("nuclei"), _a("sqlmap")]
    enum_claim = ENUMERATE.claim(cands)
    assert [a.tool for a in enum_claim] == ["subfinder", "httpx", "nuclei"]
    assert [a.tool for a in EXPLOIT.claim(cands)] == ["sqlmap"]


def test_for_phase_routing():
    team = SpecialistTeam()
    assert team.for_phase(Phase.recon).name == "enumerate"
    assert team.for_phase(Phase.exploit).name == "exploit"
    # report phase is owned by nobody
    assert team.for_phase(Phase.report) is None


def test_active_picks_lowest_phase_owner():
    team = SpecialistTeam()
    # recon present → enumerate is active even though exploit candidates exist
    cands = [_a("sqlmap"), _a("subfinder"), _a("nuclei")]
    assert team.active(cands).name == "enumerate"
    # only exploit-phase actions left → exploit becomes active
    assert team.active([_a("sqlmap")]).name == "exploit"
    assert team.active([]) is None


def test_dispatch_groups_by_specialist():
    team = SpecialistTeam()
    grouped = team.dispatch([_a("subfinder"), _a("httpx"), _a("sqlmap")])
    assert set(grouped.keys()) == {"enumerate", "exploit"}
    assert [a.tool for a in grouped["enumerate"]] == ["subfinder", "httpx"]
    assert [a.tool for a in grouped["exploit"]] == ["sqlmap"]
