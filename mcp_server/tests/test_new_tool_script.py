"""Tests for scripts/new_tool.py one-command Docker tool scaffolder."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from mcp_server.core.manifest_loader import load_manifest_file
from mcp_server.core.manifest_validator import validate_loaded_tools
from mcp_server.core.models import Policies
from mcp_server.integrations import ADAPTERS
from scripts.new_tool import scaffold_tool

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_new_tool_scaffold_creates_valid_files_and_registers(tmp_path: Path) -> None:
    cfg = tmp_path / "mcp_server" / "config"
    cfg.mkdir(parents=True)
    shutil.copy(REPO_ROOT / "mcp_server" / "config" / "policies.json", cfg / "policies.json")
    (cfg / "tools.jsonl").write_text("", encoding="utf-8")

    res = scaffold_tool(
        repo_root=tmp_path,
        raw_name="run_whois",
        entrypoint="whois",
        version="5.5.20",
        opsec="QUIET",
        input_type="target",
        output_format="text",
        register=True,
    )
    assert res["tool_name"] == "run_whois"
    assert res["registered"] is True
    assert Path(res["dockerfile"]).is_file()
    assert Path(res["fixture"]).is_file()
    assert Path(res["test_file"]).is_file()

    fixture_data = json.loads(Path(res["fixture"]).read_text(encoding="utf-8"))
    assert "data" in fixture_data

    policies = Policies.model_validate_json((cfg / "policies.json").read_text("utf-8"))
    loaded, load_errs = load_manifest_file(cfg / "tools.jsonl")
    assert load_errs == []
    valid, val_errs = validate_loaded_tools(loaded, policies, adapters=ADAPTERS)
    assert val_errs == []
    assert [v.manifest.name for v in valid] == ["run_whois"]
    # Generated tools start disabled until image/binary is verified
    assert valid[0].manifest.enabled is False


def test_new_tool_loud_requires_explicit_rate_flag(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="--rate-flag"):
        scaffold_tool(
            repo_root=tmp_path,
            raw_name="ffuf",
            entrypoint="ffuf",
            version="2.1.0",
            opsec="LOUD",
            input_type="url",
            output_format="json",
        )
