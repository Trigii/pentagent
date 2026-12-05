"""Tests for the simple-UX commands: default settings + init-scope."""
from __future__ import annotations

from typer.testing import CliRunner

from pentagent.cli import _default_settings, app
from pentagent.safety import Scope

runner = CliRunner()


def test_default_settings_is_valid_and_enables_core_tools():
    s = _default_settings()
    assert s.llm.providers["anthropic"].model
    assert s.tool("httpx").enabled and s.tool("nuclei").enabled
    # a tool not in the auto set is disabled (fail-safe)
    assert not s.tool("hydra").enabled


def test_init_scope_writes_loadable_scope(tmp_path):
    out = tmp_path / "scope.yaml"
    result = runner.invoke(app, [
        "init-scope", "-o", str(out), "-t", "example.com", "-t", "*.example.com",
        "--by", "Jane", "--source", "SOW 42",
    ])
    assert result.exit_code == 0, result.output
    scope = Scope.load(out)                     # must satisfy required auth fields
    assert scope.include == ["example.com", "*.example.com"]
    assert scope.authorized_by == "Jane"
    assert scope.operator == "Jane"             # defaults to --by


def test_init_scope_refuses_overwrite_without_force(tmp_path):
    out = tmp_path / "scope.yaml"
    out.write_text("program_name: x\n")
    result = runner.invoke(app, [
        "init-scope", "-o", str(out), "-t", "example.com",
        "--by", "x", "--source", "y",
    ])
    assert result.exit_code == 1
    assert "force" in result.output


def test_auto_refuses_without_authorization():
    result = runner.invoke(app, ["auto", "-t", "example.com"])
    assert result.exit_code == 2
    assert "i-have-authorization" in result.output
