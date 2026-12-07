"""Tests for immutable Registry."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from mcp_server.core.manifest_loader import ManifestIssue, load_manifest_file
from mcp_server.core.manifest_validator import validate_loaded_tools
from mcp_server.core.models import Policies
from mcp_server.core.registry import Registry

CONFIG_DIR = Path(__file__).resolve().parent.parent / "config"


def test_registry_lookup_enabled_and_immutability(tmp_path: Path) -> None:
    policies = Policies.model_validate(
        json.loads((CONFIG_DIR / "policies.json").read_text(encoding="utf-8"))
    )
    enabled_line = {
        "schema_version": 1,
        "name": "tool_enabled",
        "description": "Enabled tool in registry test.",
        "kind": "docker",
        "enabled": True,
        "opsec": "QUIET",
        "image": "neuropwn/a:1.0",
        "entrypoint": "a",
        "inputs": [{"name": "target", "type": "target", "description": "Host"}],
        "argv": [{"input": "target"}],
        "output": {"mode": "stdout", "format": "json", "parser": "json"},
    }
    disabled_line = dict(enabled_line, name="tool_disabled", enabled=False)
    manifest_file = tmp_path / "tools.jsonl"
    manifest_file.write_text(
        json.dumps(enabled_line) + "\n" + json.dumps(disabled_line) + "\n",
        encoding="utf-8",
    )

    loaded, load_issues = load_manifest_file(manifest_file)
    valid, val_issues = validate_loaded_tools(loaded, policies)
    issue = ManifestIssue(line_no=99, tool_name="other", message="sample issue")
    reg = Registry(valid, [*load_issues, *val_issues, issue])

    assert [t.manifest.name for t in reg.all()] == ["tool_enabled", "tool_disabled"]
    assert [t.manifest.name for t in reg.enabled()] == ["tool_enabled"]
    assert reg.get("tool_enabled") is not None
    assert reg.get("tool_disabled") is not None
    assert reg.get("missing") is None
    assert reg.issues == (issue,)

    with pytest.raises(AttributeError):
        reg._tools = {}  # type: ignore[misc]
    with pytest.raises(AttributeError):
        reg.extra = 1  # type: ignore[attr-defined]
