"""Stranger-test suite for run_httpx (adapted from test_new_tool.template.py).

Runs against the isolated scratch config in docs/examples/httpx/ only.
"""
# ruff: noqa: S101

from __future__ import annotations

import ipaddress
import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from mcp_server.core.artifact_manager import ArtifactManager
from mcp_server.core.audit_logger import AuditLogger
from mcp_server.core.errors import PipelineStop
from mcp_server.core.execution_service import ExecutionService
from mcp_server.core.manifest_loader import load_manifest_file
from mcp_server.core.manifest_validator import validate_loaded_tools
from mcp_server.core.models import ExecutionJob, ExecutorOutput, Policies, load_scope
from mcp_server.core.registry import Registry
from mcp_server.core.result_normalizer import ResultNormalizer
from mcp_server.core.state_store import StateStore
from mcp_server.core.tool_factory import build_argv, normalize_inputs, resolve_profile
from mcp_server.integrations import ADAPTERS

TOOL_NAME = "run_httpx"
DEFAULT_PROFILE = "probe"
VALID_ARGS: dict[str, Any] = {"url": "http://127.0.0.1:3000/", "profile": DEFAULT_PROFILE}
HOSTILE_ARGS: dict[str, Any] = {"url": "-oN /tmp/pwn", "profile": DEFAULT_PROFILE}

REPO_ROOT = Path(__file__).resolve().parents[3]
CONFIG_DIR = REPO_ROOT / "docs" / "examples" / "httpx"
SAMPLE_FIXTURE = CONFIG_DIR / "fixtures" / "sample_output.jsonl"


def _load_valid_manifest() -> tuple[Any, Policies]:
    policies = Policies.model_validate_json((CONFIG_DIR / "policies.json").read_text("utf-8"))
    loaded, load_errors = load_manifest_file(CONFIG_DIR / "tools.jsonl")
    assert load_errors == []
    valid, issues = validate_loaded_tools(loaded, policies, adapters=ADAPTERS)
    assert issues == []
    item = next(v for v in valid if v.manifest.name == TOOL_NAME)
    return item, policies


class _FakeDockerExecutor:
    def __init__(self, stdout: str) -> None:
        self._stdout = stdout
        self.last_argv: list[str] = []

    def run(self, job: ExecutionJob) -> ExecutorOutput:
        self.last_argv = list(job.argv)
        return ExecutorOutput(stdout=self._stdout, stderr="", exit_code=0, duration_ms=42)


def test_manifest_and_hostile_argv() -> None:
    """Checks 1 & 2: Manifest passes V1-V19, argv is safe, and hostile input is rejected."""
    loaded_item, _ = _load_valid_manifest()
    manifest = loaded_item.manifest
    for profile_name in ("probe", "tech"):
        args = {"url": "http://127.0.0.1:3000/", "profile": profile_name}
        profile = resolve_profile(manifest, args)
        normalized = normalize_inputs(manifest, profile, args)
        argv = build_argv(manifest, profile, normalized, {}, rate=2)
        assert argv[argv.index("-rate-limit") + 1] == "2"
        assert argv[argv.index("-target") + 1] == "http://127.0.0.1:3000/"
        assert ("-tech-detect" in argv) is (profile_name == "tech")

    with pytest.raises(PipelineStop):
        normalize_inputs(manifest, DEFAULT_PROFILE, HOSTILE_ARGS)


def test_pipeline_with_fake_docker_fixture(tmp_path: Path) -> None:
    """Check 3: Full ExecutionService run through a fake Docker executor with a fixture."""
    loaded_item, policies = _load_valid_manifest()
    scope_cfg = load_scope(CONFIG_DIR / "scope.example.json")
    raw_output = SAMPLE_FIXTURE.read_text(encoding="utf-8")

    fake_executor = _FakeDockerExecutor(raw_output)
    registry = Registry([loaded_item])
    storage = tmp_path / "storage"
    state = StateStore(storage / "state.db")
    service = ExecutionService(
        registry=registry,
        executors={"docker": fake_executor},
        scope_loader=lambda: scope_cfg,
        policies_loader=lambda: policies,
        state_store=state,
        audit=AuditLogger(storage / "audit.jsonl"),
        artifacts=ArtifactManager(storage, policies),
        normalizer=ResultNormalizer(),
        resolver=lambda _host: {ipaddress.ip_address("127.0.0.1")},
        mock_mode=False,
    )
    try:
        result = service.execute(TOOL_NAME, dict(VALID_ARGS))
        assert result.status.value == "success"
        assert result.success is True
        assert result.evidence_file is not None
        assert (storage / result.evidence_file).is_file()
        assert result.data is not None
        assert result.data["count"] == 1
        assert result.data["items"][0]["status_code"] == 200
        assert "-target" in fake_executor.last_argv
    finally:
        state.close()


@pytest.mark.anyio
async def test_mcp_mock_discovery_and_call(tmp_path: Path) -> None:
    """Check 4: Real MCP stdio --mock discovery and tool call."""
    config = tmp_path / "config"
    storage = tmp_path / "storage"
    config.mkdir()
    shutil.copy(CONFIG_DIR / "tools.jsonl", config / "tools.jsonl")
    shutil.copy(CONFIG_DIR / "policies.json", config / "policies.json")
    shutil.copy(CONFIG_DIR / "scope.example.json", config / "scope.json")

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
            assert TOOL_NAME in {tool.name for tool in listed.tools}
            resp = await session.call_tool(TOOL_NAME, dict(VALID_ARGS))
            payload = json.loads(resp.content[0].text)
            assert payload["status"] == "success"
            assert payload["evidence_file"] is not None
            assert payload["data"]["count"] == 1
