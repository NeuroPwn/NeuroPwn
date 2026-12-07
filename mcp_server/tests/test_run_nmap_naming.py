"""Regression tests for the C1 rename: nmap_scan -> run_nmap (team sheet naming)."""

from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from mcp_server.core.models import ExecutionResult, load_scope

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
SHIPPED_CONFIG = REPO_ROOT / "mcp_server" / "config"


def _prepare_temp_env(tmp_path: Path) -> tuple[Path, Path]:
    cfg = tmp_path / "config"
    storage = tmp_path / "storage"
    cfg.mkdir()
    shutil.copy(SHIPPED_CONFIG / "tools.jsonl", cfg / "tools.jsonl")
    shutil.copy(SHIPPED_CONFIG / "policies.json", cfg / "policies.json")

    scope = json.loads((SHIPPED_CONFIG / "scope.example.json").read_text(encoding="utf-8"))
    scope["rules"]["max_rate_rps"] = 50
    scope["mcp"]["allow_private_ips"] = True
    (cfg / "scope.json").write_text(json.dumps(scope), encoding="utf-8")
    return cfg, storage


def test_shipped_manifest_uses_run_nmap() -> None:
    lines = [
        line
        for line in (SHIPPED_CONFIG / "tools.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    manifests = [json.loads(line) for line in lines]
    names = [manifest["name"] for manifest in manifests]

    assert "run_nmap" in names
    assert "nmap_scan" not in names


def test_scope_example_allows_run_nmap() -> None:
    scope = load_scope(SHIPPED_CONFIG / "scope.example.json")

    assert "run_nmap" in scope.allowed_tools
    assert "nmap_scan" not in scope.allowed_tools


@pytest.mark.anyio
async def test_old_tool_name_is_unknown_via_mcp(tmp_path: Path) -> None:
    cfg_dir, storage_dir = _prepare_temp_env(tmp_path)
    env = os.environ.copy()
    env["NEUROPWN_CONFIG_DIR"] = str(cfg_dir)
    env["NEUROPWN_STORAGE_DIR"] = str(storage_dir)
    env["NEUROPWN_LOG_LEVEL"] = "WARNING"
    env.pop("NEUROPWN_SCOPE_FILE", None)

    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "mcp_server.main", "--mock", "--transport", "stdio"],
        env=env,
        cwd=str(REPO_ROOT),
    )

    async with stdio_client(params) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            await session.initialize()

            listed = await session.list_tools()
            names = [tool.name for tool in listed.tools]
            assert "run_nmap" in names
            assert "nmap_scan" not in names

            old_call = await session.call_tool("nmap_scan", {"target": "127.0.0.1"})
            assert old_call.is_error is True
            result = ExecutionResult.model_validate_json(old_call.content[0].text)
            assert result.status.value == "invalid_input"
            assert result.error is not None
            assert result.error.code.value == "UNKNOWN_TOOL"
