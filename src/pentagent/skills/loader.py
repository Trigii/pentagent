"""Skill & agent loader.

Pentesting know-how lives as **markdown** — a human-editable playbook per phase
(``library/*.md``) and a role definition per agent (``agents/*.md``) — not as
code. This loader reads those files (packaged as data) into :class:`Skill`
objects and exposes them as a :class:`SkillLibrary`, so the LLM planner can be
handed the right playbook for the phase it is working, and so operators can
tune the agent's behaviour by editing text rather than Python.

Each markdown file may start with a lightweight YAML-ish front-matter block::

    ---
    name: web-exploitation
    phase: exploit
    description: One-line summary.
    ---
    # body…

Front matter is optional; missing fields fall back to the file name. Keeping
skills as data (and discoverable) is what lets the tool scale — add a file,
it's picked up; no wiring.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
from importlib.resources import files
from typing import Any, Iterable

from ..logging_setup import get_logger

logger = get_logger(__name__)

_FM_DELIM = "---"


@dataclass(frozen=True)
class Skill:
    """A single markdown playbook or agent definition."""
    name: str
    body: str
    kind: str = "skill"              # "skill" | "agent"
    phase: str = ""                  # recon|enum|vuln|exploit|report (skills)
    role: str = ""                   # controller|enumerate|exploit|… (agents)
    description: str = ""
    meta: dict[str, str] = field(default_factory=dict)

    def text(self, *, include_title: bool = True) -> str:
        """The playbook text to inject into a prompt."""
        if include_title and self.description:
            return f"## {self.name} — {self.description}\n\n{self.body}".strip()
        return self.body.strip()


def parse_markdown(name: str, raw: str) -> tuple[dict[str, str], str]:
    """Split optional front matter from the body. Returns (meta, body)."""
    text = raw.lstrip("﻿").lstrip()
    if not text.startswith(_FM_DELIM):
        return {}, raw.strip()
    lines = text.splitlines()
    # lines[0] is the opening '---'; find the closing one.
    end = None
    for i in range(1, len(lines)):
        if lines[i].strip() == _FM_DELIM:
            end = i
            break
    if end is None:
        return {}, raw.strip()
    meta: dict[str, str] = {}
    for line in lines[1:end]:
        if ":" in line:
            k, _, v = line.partition(":")
            meta[k.strip().lower()] = v.strip()
    body = "\n".join(lines[end + 1:]).strip()
    return meta, body


def _skill_from(resource: Any, kind: str) -> Skill | None:
    fname = resource.name
    if not fname.endswith(".md"):
        return None
    try:
        raw = resource.read_text(encoding="utf-8")
    except Exception as e:  # pragma: no cover - unexpected IO
        logger.debug(f"could not read skill {fname}: {e}")
        return None
    meta, body = parse_markdown(fname, raw)
    stem = fname[:-3]
    return Skill(
        name=meta.get("name", stem),
        body=body,
        kind=kind,
        phase=meta.get("phase", "").lower(),
        role=meta.get("role", "").lower(),
        description=meta.get("description", ""),
        meta=meta,
    )


class SkillLibrary:
    """An in-memory collection of skills + agent definitions, indexed for
    lookup by name, by phase, and by agent role."""

    def __init__(self, skills: Iterable[Skill] = ()) -> None:
        self._by_name: dict[str, Skill] = {}
        self._by_phase: dict[str, list[Skill]] = {}
        self._agents: dict[str, Skill] = {}
        for s in skills:
            self.add(s)

    def add(self, skill: Skill) -> None:
        self._by_name[skill.name] = skill
        if skill.kind == "agent":
            key = skill.role or skill.name
            self._agents[key] = skill
        if skill.phase:
            self._by_phase.setdefault(skill.phase, []).append(skill)

    # -- lookups --------------------------------------------------------
    def get(self, name: str) -> Skill | None:
        return self._by_name.get(name)

    def agent(self, role: str) -> Skill | None:
        return self._agents.get((role or "").lower())

    def for_phase(self, phase: str) -> list[Skill]:
        return list(self._by_phase.get((phase or "").lower(), []))

    def skills(self) -> list[Skill]:
        return [s for s in self._by_name.values() if s.kind == "skill"]

    def agents(self) -> list[Skill]:
        return list(self._agents.values())

    def names(self) -> list[str]:
        return sorted(self._by_name)

    # -- prompt helpers -------------------------------------------------
    def playbook_for_phase(self, phase: str, *, max_chars: int = 6000) -> str:
        """Concatenated playbook text for a phase, for prompt injection."""
        parts = [s.text() for s in self.for_phase(phase)]
        text = "\n\n".join(p for p in parts if p).strip()
        if len(text) > max_chars:
            text = text[: max_chars - 3] + "..."
        return text

    def __len__(self) -> int:
        return len(self._by_name)


def _load_dir(package: str, kind: str) -> list[Skill]:
    skills: list[Skill] = []
    try:
        root = files(package)
    except (ModuleNotFoundError, FileNotFoundError):
        return skills
    for entry in root.iterdir():
        if entry.is_file():
            s = _skill_from(entry, kind)
            if s is not None:
                skills.append(s)
    return skills


@lru_cache(maxsize=1)
def load_default_library() -> SkillLibrary:
    """Load the packaged skills (``skills/library``) and agent definitions
    (``skills/agents``). Cached — the files don't change at runtime."""
    lib = SkillLibrary()
    for s in _load_dir("pentagent.skills.library", "skill"):
        lib.add(s)
    for a in _load_dir("pentagent.skills.agents", "agent"):
        lib.add(a)
    logger.debug(f"loaded {len(lib)} skill(s)/agent(s)")
    return lib


__all__ = ["Skill", "SkillLibrary", "load_default_library", "parse_markdown"]
