"""Pentesting skills & agent definitions, as editable markdown.

See :mod:`pentagent.skills.loader`. Skills (``library/*.md``) are per-phase
playbooks injected into the planner's context; agents (``agents/*.md``) define
each specialist's role and remit.
"""
from __future__ import annotations

from .loader import Skill, SkillLibrary, load_default_library, parse_markdown

__all__ = ["Skill", "SkillLibrary", "load_default_library", "parse_markdown"]
