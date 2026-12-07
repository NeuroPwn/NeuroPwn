"""Stranger-test coverage for the isolated httpx scratch example."""
from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from mcp_server.core.errors import PipelineStop
from mcp_server.core.manifest_loader import load_manifest_file
from mcp_server.core.manifest_validator import validate_loaded_tools
from mcp_server.core.models import Policies
from mcp_server.core.tool_factory import build_argv, normalize_inputs, resolve_profile
from mcp_server.integrations import ADAPTERS

REPO_ROOT = Path(__file__).resolve().parents[2]
EXAMPLE = REPO_ROOT / "docs" / "examples" / "httpx"


def test_httpx_manifest_and_fixed_argv() -> None:
    policies = Policies.model_validate_json((EXAMPLE / "policies.json").read_text())
    loaded, load_errors = load_manifest_file(EXAMPLE / "tools.jsonl")
    valid, errors = validate_loaded_tools(loaded, policies, adapters=ADAPTERS)
    assert load_errors == []
    assert errors == []
    manifest = valid[0].manifest
    assert manifest.name == "run_httpx"
    assert set(manifest.profiles or {}) == {"probe", "tech"}
    for profile_name in ("probe", "tech"):
        arguments = {"url": "http://127.0.0.1:3000/", "profile": profile_name}
        profile = resolve_profile(manifest, arguments)
        inputs = normalize_inputs(manifest, profile, arguments)
        argv = build_argv(manifest, profile, inputs, {}, rate=2)
        assert argv.count("-rate-limit") == 1
        assert argv[argv.index("-rate-limit") + 1] == "2"
        assert argv[argv.index("-target") + 1] == "http://127.0.0.1:3000/"
        assert ("-tech-detect" in argv) is (profile_name == "tech")


def test_httpx_rejects_flag_in_url() -> None:
    policies = Policies.model_validate_json((EXAMPLE / "policies.json").read_text())
    loaded, _ = load_manifest_file(EXAMPLE / "tools.jsonl")
    valid, errors = validate_loaded_tools(loaded, policies, adapters=ADAPTERS)
    assert errors == []
    manifest = valid[0].manifest
    with pytest.raises(PipelineStop):
        normalize_inputs(manifest, "probe", {"url": "-oN /tmp/out"})


@pytest.mark.anyio
async def test_httpx_mcp_mock_discovery_and_call(tmp_path: Path) -> None:
    config = tmp_path / "config"
    storage = tmp_path / "storage"
    config.mkdir()
    shutil.copy(EXAMPLE / "tools.jsonl", config / "tools.jsonl")
    shutil.copy(EXAMPLE / "policies.json", config / "policies.json")
    scope = json.loads((EXAMPLE / "scope.example.json").read_text())
    (config / "scope.json").write_text(json.dumps(scope), encoding="utf-8")
    env = os.environ.copy()
    env["NEUROPWN_CONFIG_DIR"] = str(config)
    env["NEUROPWN_STORAGE_DIR"] = str(storage)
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
            assert "run_httpx" in {tool.name for tool in listed.tools}
            result = await session.call_tool(
                "run_httpx", {"url": "http://127.0.0.1:3000/", "profile": "probe"}
            )
            payload = json.loads(result.content[0].text)
            assert payload["status"] == "success"
            assert payload["data"]["count"] == 1
