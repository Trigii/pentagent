"""Specialist agents — the controller's team.

The ARTEX design splits the engagement across a controller and a team of
specialist agents: **enumerate, exploit, post-exploit** (plus **correlate**,
which is the analyst). The controller reads the curated knowledge each
iteration, picks the next objective, and dispatches it to the specialist that
owns it.

pentagent already produces a single, phase-sorted candidate pool from its
hybrid planner (``recon → enum → vuln → exploit``). Rather than throw that
away, a specialist here is defined by the **phases it owns**: it claims the
candidate actions in those phases. The controller asks the planner for
candidates as before, then dispatches the batch to the one specialist that
owns the current (lowest) phase — so work proceeds specialist-by-specialist
instead of mixing phases in one batch, which is the behaviour the design
describes while preserving the emergent, graph-driven planning underneath.

Mapping onto pentagent's phases:

    enumerate     recon + enum + vuln   (surface mapping + signature scans)
    exploit       exploit               (active, state-touching probes)
    post-exploit   —                    (no tools yet; reserved for later)
    correlate     (the analyst)         distils raw evidence → curated store

The ``correlate`` role is not a tool-proposing specialist — it is the
:class:`~pentagent.analyst.Analyst`, which the controller runs as its distil
step. It is named here for completeness but owns no planner phases.
"""
from __future__ import annotations

from dataclasses import dataclass

from .actions import Action
from .phases import Phase, dominant_phase


@dataclass(frozen=True)
class Specialist:
    """A specialist agent, defined by the lifecycle phases it owns."""
    name: str
    owns: frozenset[Phase]

    def owns_phase(self, phase: Phase) -> bool:
        return phase in self.owns

    def claim(self, candidates: list[Action]) -> list[Action]:
        """Return the subset of candidates whose phase this specialist owns,
        preserving the caller's ordering."""
        return [a for a in candidates if a.phase() in self.owns]


# -- the canonical team ------------------------------------------------------
ENUMERATE = Specialist("enumerate", frozenset({Phase.recon, Phase.enum, Phase.vuln}))
EXPLOIT = Specialist("exploit", frozenset({Phase.exploit}))
# No tools map to post-exploit yet; it is a structural placeholder that later
# increments (lateral movement, credential reuse, loot) will populate.
POST_EXPLOIT = Specialist("post-exploit", frozenset())
# correlate == the analyst agent; owns no planner phases.
CORRELATE = Specialist("correlate", frozenset())

DEFAULT_TEAM: tuple[Specialist, ...] = (ENUMERATE, EXPLOIT, POST_EXPLOIT)


class SpecialistTeam:
    """Routes planner candidates to the specialist that owns them.

    Specialists are consulted in order, so an earlier one wins a phase if two
    overlap. Order the team from earliest lifecycle stage to latest.
    """

    def __init__(self, specialists: tuple[Specialist, ...] | list[Specialist] | None = None) -> None:
        self.specialists: list[Specialist] = list(specialists or DEFAULT_TEAM)

    def for_phase(self, phase: Phase) -> Specialist | None:
        for s in self.specialists:
            if s.owns_phase(phase):
                return s
        return None

    def active(self, candidates: list[Action]) -> Specialist | None:
        """The specialist that owns the dominant (lowest) phase among
        ``candidates`` — i.e. whose turn it is this iteration."""
        if not candidates:
            return None
        return self.for_phase(dominant_phase(candidates))

    def dispatch(self, candidates: list[Action]) -> dict[str, list[Action]]:
        """Group candidates by owning specialist name (diagnostics / logging).
        Actions owned by no specialist are collected under ``"unassigned"``."""
        out: dict[str, list[Action]] = {}
        for a in candidates:
            owner = self.for_phase(a.phase())
            key = owner.name if owner else "unassigned"
            out.setdefault(key, []).append(a)
        return out


__all__ = [
    "Specialist",
    "SpecialistTeam",
    "ENUMERATE",
    "EXPLOIT",
    "POST_EXPLOIT",
    "CORRELATE",
    "DEFAULT_TEAM",
]
