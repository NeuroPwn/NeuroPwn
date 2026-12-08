from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import sys
from pathlib import Path
from typing import Any

import pytest

from mcp_server.core.approval_manager import ApprovalManager
from mcp_server.core.artifact_manager import ArtifactManager
from mcp_server.core.audit_logger import AuditLogger
from mcp_server.core.errors import ErrorCode, PipelineStop
from mcp_server.core.execution_service import ExecutionService
from mcp_server.core.manifest_loader import load_manifest_file
from mcp_server.core.manifest_validator import validate_loaded_tools
from mcp_server.core.models import ExecutionJob, ExecutorOutput, Policies, load_scope
from mcp_server.core.registry import Registry
from mcp_server.core.result_normalizer import ResultNormalizer
from mcp_server.core.state_store import StateStore
from mcp_server.core.tool_factory import build_argv, normalize_inputs, resolve_profile
from mcp_server.integrations import ADAPTERS
from mcp_server.parsers import PARSERS, ParseContext

TOOL_NAME = "run_ffuf"
VALID_ARGS: dict[str, Any] = {'url': 'http://127.0.0.1:3000/FUZZ', 'profile': 'dir_discovery', 'wordlist': 'common.txt', 'match_codes': [200, 301], 'filter_codes': [404], 'auto_calibrate': True}
HOSTILE_ARGS: dict[str, Any] = {'url': 'http://127.0.0.1:3000/FUZZ', 'profile': 'dir_discovery', 'wordlist': '../../etc/passwd'}
EXPECTED_ARGV = ['-s', '-noninteractive', '-timeout', '10', '-rate', '2', '--wordlist', 'common.txt', '-u', 'http://127.0.0.1:3000/FUZZ', '-mc', '200,301', '-fc', '404', '-ac', '-o', '/out/result', '-of', 'json']
PARSER_NAME = "ffuf_json"

REPO_ROOT = Path(__file__).resolve().parents[2]
CONFIG_DIR = REPO_ROOT / "mcp_server" / "config"
MOCK_FIXTURE = REPO_ROOT / "mcp_server" / "tests" / "fixtures" / "mock" / f"{TOOL_NAME}.json"
RAW_SAMPLE = r"""{"commandline": "ffuf -w common.txt", "results": [{"input": "http://127.0.0.1:3000/FUZZ", "url": "http://127.0.0.1:3000/admin", "host": "127.0.0.1", "port": 3000, "status": 200, "length": 4812, "words": 731, "lines": 189, "redirectlocation": "", "content-type": "text/html"}], "config": {"method": "GET", "wordlist": "/opt/wordlists/common.txt", "url": "http://127.0.0.1:3000/FUZZ"}}"""


def _load_item() -> tuple[Any, Policies]:
    policies = Policies.model_validate_json((CONFIG_DIR / "policies.json").read_text("utf-8"))
    loaded, load_errors = load_manifest_file(CONFIG_DIR / "tools.jsonl")
    assert load_errors == []
    valid, issues = validate_loaded_tools(loaded, policies, adapters=ADAPTERS)
    assert issues == []
    return next(v for v in valid if v.manifest.name == TOOL_NAME), policies


class _FakeDockerExecutor:
    def __init__(self, stdout: str) -> None:
        self._stdout = stdout
        self.last_argv: list[str] = []

    def run(self, job: ExecutionJob) -> ExecutorOutput:
        self.last_argv = list(job.argv)
        return ExecutorOutput(stdout=self._stdout, stderr="", exit_code=0, duration_ms=42)


def test_manifest_and_image_tag() -> None:
    item, _ = _load_item()
    manifest = item.manifest
    assert manifest.image == "neuropwn/ffuf:2.1.0-r1"
    dockerfile = (REPO_ROOT / manifest.image_build / "Dockerfile").read_text("utf-8")
    assert 'org.opencontainers.image.version="2.1.0-r1"' in dockerfile


def test_argv_and_hostile_rejection() -> None:
    item, _ = _load_item()
    manifest = item.manifest
    profile = resolve_profile(manifest, VALID_ARGS)
    normalized = normalize_inputs(manifest, profile, VALID_ARGS)
    argv = build_argv(manifest, profile, normalized, {}, rate=2, out_file_name="result")
    assert argv == EXPECTED_ARGV
    args2 = dict(VALID_ARGS)
    args2.update({'url': 'http://127.0.0.1:3000/FUZZ', 'profile': 'dir_discovery', 'wordlist': 'common.txt', 'match_codes': [200, 301], 'filter_codes': [404], 'auto_calibrate': True, 'extensions': ['.bak', '.json'], 'filter_size': 42, 'filter_words': 7})
    profile2 = resolve_profile(manifest, args2)
    normalized2 = normalize_inputs(manifest, profile2, args2)
    argv2 = build_argv(manifest, profile2, normalized2, {}, rate=2, out_file_name='result')
    assert argv2 == ['-s', '-noninteractive', '-timeout', '10', '-rate', '2', '--wordlist', 'common.txt', '-u', 'http://127.0.0.1:3000/FUZZ', '-mc', '200,301', '-fc', '404', '-e', '.bak,.json', '-fs', '42', '-fw', '7', '-ac', '-o', '/out/result', '-of', 'json']
    with pytest.raises(PipelineStop):
        hostile_profile = resolve_profile(manifest, HOSTILE_ARGS)
        normalize_inputs(manifest, hostile_profile, HOSTILE_ARGS)


def test_parser_matches_mock_fixture() -> None:
    fixture = json.loads(MOCK_FIXTURE.read_text("utf-8"))
    parsed = PARSERS[PARSER_NAME](RAW_SAMPLE, "", ParseContext(tool=TOOL_NAME))
    assert parsed == fixture["data"]


def test_pipeline_with_fake_docker(tmp_path: Path) -> None:
    item, policies = _load_item()
    scope_cfg = load_scope(CONFIG_DIR / "scope.example.json")
    fake = _FakeDockerExecutor(RAW_SAMPLE)
    storage = tmp_path / "storage"
    state = StateStore(storage / "state.db")
    service = ExecutionService(
        registry=Registry([item]),
        executors={"docker": fake},
        scope_loader=lambda: scope_cfg,
        policies_loader=lambda: policies,
        state_store=state,
        audit=AuditLogger(storage / "audit.jsonl"),
        artifacts=ArtifactManager(storage, policies),
        normalizer=ResultNormalizer(),
        resolver=lambda _host: [ipaddress.ip_address("127.0.0.1")],
        mock_mode=False,
    )
    try:
        result = _execute_with_approval(service, state, scope_cfg)
        assert result.status.value == "success"
        assert result.success is True
        assert result.evidence_file is not None
        assert (storage / result.evidence_file).is_file()
        assert result.data == json.loads(MOCK_FIXTURE.read_text("utf-8"))["data"]
    finally:
        state.close()


def _execute_with_approval(service: ExecutionService, state: StateStore, scope_cfg: Any) -> Any:
    return service.execute(TOOL_NAME, dict(VALID_ARGS))

@pytest.mark.anyio
async def test_mcp_mock_discovery_and_call(tmp_path: Path) -> None:
    pytest.importorskip("mcp")
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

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
            assert payload["data"] == json.loads(MOCK_FIXTURE.read_text("utf-8"))["data"]
