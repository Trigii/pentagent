"""Tests for the markdown skill/agent library and its wiring into the planner."""
from __future__ import annotations

from pentagent.skills import (
    Skill,
    SkillLibrary,
    load_default_library,
    parse_markdown,
)
from pentagent.strategy.phases import Phase


# --------------------------------------------------------------------------
# front-matter parsing
# --------------------------------------------------------------------------
def test_parse_markdown_with_front_matter():
    raw = "---\nname: web-exploitation\nphase: exploit\ndescription: Prove it.\n---\n# Body\ntext here"
    meta, body = parse_markdown("x.md", raw)
    assert meta["name"] == "web-exploitation"
    assert meta["phase"] == "exploit"
    assert body.startswith("# Body")
    assert "text here" in body


def test_parse_markdown_without_front_matter():
    meta, body = parse_markdown("x.md", "# Just a doc\nno front matter")
    assert meta == {}
    assert body.startswith("# Just a doc")


def test_parse_markdown_unterminated_front_matter_is_body():
    raw = "---\nname: oops\nno closing delimiter"
    meta, body = parse_markdown("x.md", raw)
    assert meta == {}
    assert "no closing delimiter" in body


# --------------------------------------------------------------------------
# library indexing
# --------------------------------------------------------------------------
def test_library_indexes_by_phase_and_role():
    lib = SkillLibrary([
        Skill(name="recon", body="r", kind="skill", phase="recon"),
        Skill(name="exploit-pb", body="e", kind="skill", phase="exploit"),
        Skill(name="post-pb", body="p", kind="skill", phase="exploit"),
        Skill(name="exploit", body="agent", kind="agent", role="exploit"),
    ])
    assert lib.get("recon").body == "r"
    assert {s.name for s in lib.for_phase("exploit")} == {"exploit-pb", "post-pb"}
    assert lib.agent("exploit").kind == "agent"
    assert len(lib.skills()) == 3
    assert len(lib.agents()) == 1


def test_playbook_for_phase_concatenates_and_truncates():
    lib = SkillLibrary([
        Skill(name="a", body="X" * 100, kind="skill", phase="exploit", description="d"),
        Skill(name="b", body="Y" * 100, kind="skill", phase="exploit"),
    ])
    text = lib.playbook_for_phase("exploit", max_chars=50)
    assert len(text) == 50
    assert text.endswith("...")
    assert lib.playbook_for_phase("recon") == ""


# --------------------------------------------------------------------------
# the packaged default library
# --------------------------------------------------------------------------
def test_default_library_loads_packaged_skills_and_agents():
    lib = load_default_library()
    skill_names = {s.name for s in lib.skills()}
    assert {"recon", "enumeration", "web-exploitation", "post-exploitation", "reporting"} <= skill_names
    agent_roles = {a.role for a in lib.agents()}
    assert {"controller", "enumerate", "exploit", "post-exploit", "correlate"} <= agent_roles
    # every phase the engine uses has at least one playbook
    for label in ("recon", "enum", "vuln", "exploit", "report"):
        assert lib.playbook_for_phase(label), f"no playbook for phase {label}"


def test_default_library_is_cached():
    assert load_default_library() is load_default_library()


# --------------------------------------------------------------------------
# planner wiring
# --------------------------------------------------------------------------
def test_planner_system_prompt_injects_phase_playbook():
    from pentagent.strategy.planner import LLMPlanner

    lib = SkillLibrary([
        Skill(name="web-exploitation", body="CONFIRM DONT BREAK", kind="skill",
              phase="exploit", description="prove it"),
    ])
    planner = LLMPlanner(llm=None, skills=lib)
    sp = planner._system_prompt(Phase.exploit)
    assert "CONFIRM DONT BREAK" in sp
    assert "PLAYBOOK FOR THE CURRENT PHASE (exploit)" in sp
    # a phase with no playbook falls back to the base prompt unchanged
    assert "PLAYBOOK" not in planner._system_prompt(Phase.recon)
    # no library → base prompt
    assert "PLAYBOOK" not in LLMPlanner(llm=None)._system_prompt(Phase.exploit)
