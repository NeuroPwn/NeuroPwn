"""End-to-end Nmap pipeline tests (fake DockerRunner, MCP stdio mock, and live Docker lab)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from mcp_server.core.artifact_manager import ArtifactManager
from mcp_server.core.audit_logger import AuditLogger
from mcp_server.core.docker_runner import DockerExecutor, DockerRunner
from mcp_server.core.errors import ErrorCode, Status
from mcp_server.core.execution_service import ExecutionService
from mcp_server.core.manifest_loader import load_manifest_file
from mcp_server.core.manifest_validator import validate_loaded_tools
from mcp_server.core.models import ExecutionResult, Policies, ScopeConfig
from mcp_server.core.registry import Registry
from mcp_server.core.result_normalizer import ResultNormalizer
from mcp_server.core.state_store import StateStore
from mcp_server.integrations import ADAPTERS

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
SHIPPED_CONFIG = REPO_ROOT / "mcp_server" / "config"
FIXTURES_NMAP = Path(__file__).resolve().parent / "fixtures" / "nmap"


class _FakePipe:
    def __init__(self, payload: bytes) -> None:
        self._buf = payload
        self._done = False

    def read(self, _n: int = -1) -> bytes:
        if self._done:
            return b""
        self._done = True
        return self._buf

    def close(self) -> None:
        return None


def _setup_service(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    stdout_bytes: bytes = b"",
    stderr_bytes: bytes = b"",
    exit_code: int = 0,
    timeout_once: bool = False,
    max_rate_rps: int = 4,
) -> tuple[ExecutionService, list[list[str]], Path, StateStore]:
    cfg_dir = tmp_path / "config"
    storage_dir = tmp_path / "storage"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy(SHIPPED_CONFIG / "tools.jsonl", cfg_dir / "tools.jsonl")
    shutil.copy(SHIPPED_CONFIG / "policies.json", cfg_dir / "policies.json")

    policies = Policies.model_validate_json((cfg_dir / "policies.json").read_text(encoding="utf-8"))
    policies = policies.model_copy(
        update={"dedup": policies.dedup.model_copy(update={"enabled": False, "window_seconds": 0})}
    )
    scope = ScopeConfig.model_validate(
        {
            "schema_version": 1,
            "engagement_id": "lab-001",
            "allowed_targets": ["127.0.0.1", "10.10.0.5"],
            "excluded_targets": [],
            "allowed_ports": None,
            "allowed_tools": ["run_nmap"],
            "max_rate_rps": max_rate_rps,
            "passive_first": False,
            "no_destructive_actions": True,
            "allow_private_ips": True,
        }
    )

    loaded, _ = load_manifest_file(cfg_dir / "tools.jsonl")
    valid, issues = validate_loaded_tools(loaded, policies, adapters=ADAPTERS)
    assert issues == []
    registry = Registry(valid, [])

    started_cmds: list[list[str]] = []

    class _FakePopen:
        def __init__(self, cmd: list[str], **_kwargs: Any) -> None:
            started_cmds.append(list(cmd))
            self.stdout = _FakePipe(stdout_bytes)
            self.stderr = _FakePipe(stderr_bytes)
            self._timeout = timeout_once
            self._done = False

        def poll(self) -> int | None:
            return exit_code if self._done else None

        def wait(self, timeout: float | None = None) -> int:
            if self._timeout:
                self._timeout = False
                raise subprocess.TimeoutExpired(cmd="docker", timeout=timeout or 1)
            self._done = True
            return exit_code

        def kill(self) -> None:
            self._done = True

    def _fake_run(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        if cmd[1] == "version":
            return subprocess.CompletedProcess(cmd, 0, "27.3.1\n", "")
        if cmd[1:3] == ["image", "inspect"]:
            return subprocess.CompletedProcess(cmd, 0, "[{}]", "")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(subprocess, "Popen", _FakePopen)
    monkeypatch.setattr(subprocess, "run", _fake_run)

    runner = DockerRunner(policies)
    artifacts = ArtifactManager(storage_dir, policies)
    store = StateStore(storage_dir / "state" / "state.db")
    audit = AuditLogger(storage_dir / "audit_logs" / "audit.jsonl")

    svc = ExecutionService(
        registry=registry,
        executors={"docker": DockerExecutor(runner, artifacts)},
        scope_loader=lambda: scope,
        policies_loader=lambda: policies,
        state_store=store,
        audit=audit,
        artifacts=artifacts,
        normalizer=ResultNormalizer(),
        mock_mode=False,
    )
    return svc, started_cmds, storage_dir, store


def test_nmap_e2e_fake_docker_success_with_stderr_noise(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    xml_bytes = (FIXTURES_NMAP / "open_ports_versions.xml").read_bytes()
    svc, cmds, storage_dir, store = _setup_service(
        tmp_path,
        monkeypatch,
        stdout_bytes=xml_bytes,
        stderr_bytes=b"WARNING: Non-fatal timing jitter notice\n",
        exit_code=0,
        max_rate_rps=4,
    )
    try:
        res = svc.execute(
            "run_nmap",
            {"target": "10.10.0.5", "profile": "basic", "ports": "22,80,8080"},
        )
        assert res.status == Status.SUCCESS
        assert res.success is True
        assert res.metadata.mock is False
        assert res.metadata.untrusted_output is True
        assert res.data["summary"] == {"hosts_up": 1, "open_ports": 3}
        assert len(res.data["hosts"][0]["ports"]) == 3

        assert len(cmds) == 1
        cmd = cmds[0]
        rate_idx = cmd.index("--max-rate")
        assert cmd[rate_idx + 1] == "4"

        kinds = {art.kind for art in res.artifacts}
        assert "stdout" in kinds
        assert "stderr" in kinds
        stdout_art = next(a for a in res.artifacts if a.kind == "stdout")
        assert (storage_dir / stdout_art.path).is_file()

        audit_path = storage_dir / "audit_logs" / "audit.jsonl"
        audit_lines = audit_path.read_text(encoding="utf-8").splitlines()
        assert len(audit_lines) == 1
        record = json.loads(audit_lines[0])
        assert record["tool"] == "run_nmap"
        assert record["status"] == "success"
    finally:
        store.close()


def test_nmap_e2e_fake_docker_tool_failed_timeout_and_truncated_xml(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Non-zero exit code -> TOOL_FAILED
    svc_fail, _, _, store_fail = _setup_service(
        tmp_path / "fail",
        monkeypatch,
        stderr_bytes=b"nmap: fatal flag error",
        exit_code=1,
    )
    try:
        r_fail = svc_fail.execute("run_nmap", {"target": "127.0.0.1", "profile": "quick"})
        assert r_fail.status == Status.TOOL_FAILED
        assert r_fail.error is not None and r_fail.error.code == ErrorCode.TOOL_FAILED
    finally:
        store_fail.close()

    # 2. Timeout -> TIMEOUT
    svc_to, _, _, store_to = _setup_service(
        tmp_path / "to",
        monkeypatch,
        stdout_bytes=b"",
        timeout_once=True,
    )
    try:
        r_to = svc_to.execute("run_nmap", {"target": "127.0.0.1", "profile": "quick"})
        assert r_to.status == Status.TIMEOUT
        assert r_to.error is not None and r_to.error.code == ErrorCode.TIMEOUT
    finally:
        store_to.close()

    # 3. Truncated XML -> PARSE_FAILED with stdout evidence stored on disk
    trunc_bytes = (FIXTURES_NMAP / "truncated.xml").read_bytes()
    svc_trunc, _, storage_trunc, store_trunc = _setup_service(
        tmp_path / "trunc",
        monkeypatch,
        stdout_bytes=trunc_bytes,
        exit_code=0,
    )
    try:
        r_trunc = svc_trunc.execute("run_nmap", {"target": "127.0.0.1", "profile": "quick"})
        assert r_trunc.status == Status.TOOL_FAILED
        assert r_trunc.error is not None and r_trunc.error.code == ErrorCode.PARSE_FAILED
        assert any(a.kind == "stdout" for a in r_trunc.artifacts)
        stdout_art = next(a for a in r_trunc.artifacts if a.kind == "stdout")
        assert (storage_trunc / stdout_art.path).is_file()
    finally:
        store_trunc.close()


@pytest.mark.anyio
async def test_mcp_stdio_mock_nmap_schema_defaults_and_call(tmp_path: Path) -> None:
    cfg = tmp_path / "config"
    storage = tmp_path / "storage"
    cfg.mkdir()
    shutil.copy(SHIPPED_CONFIG / "tools.jsonl", cfg / "tools.jsonl")
    shutil.copy(SHIPPED_CONFIG / "policies.json", cfg / "policies.json")
    scope = json.loads((SHIPPED_CONFIG / "scope.example.json").read_text(encoding="utf-8"))
    scope["mcp"]["allow_private_ips"] = True
    (cfg / "scope.json").write_text(json.dumps(scope), encoding="utf-8")

    env = os.environ.copy()
    env["NEUROPWN_CONFIG_DIR"] = str(cfg)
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
            nmap_tool = next(t for t in listed.tools if t.name == "run_nmap")

            schema = nmap_tool.input_schema
            assert schema["additionalProperties"] is False
            assert schema["properties"]["profile"]["enum"] == ["quick", "basic", "full_tcp"]
            assert schema["properties"]["profile"]["default"] == "quick"
            assert schema["properties"]["ports"]["default"] == "1-1000"
            assert schema["required"] == ["target"]

            res = await session.call_tool("run_nmap", {"target": "127.0.0.1"})
            assert res.is_error is False
            parsed = ExecutionResult.model_validate_json(res.content[0].text)
            assert parsed.status == Status.SUCCESS
            assert parsed.data["summary"]["open_ports"] == 1
            assert parsed.metadata.untrusted_output is True


@pytest.mark.docker
@pytest.mark.live
def test_live_nmap_build_and_scan_local_lab(tmp_path: Path) -> None:
    assert os.getenv("NEUROPWN_LIVE_TESTS") == "1"
    lab_host = os.getenv("NEUROPWN_LAB_HOST", "").strip()
    lab_port_raw = os.getenv("NEUROPWN_LAB_PORT", "").strip()
    if not lab_host or not lab_port_raw:
        pytest.fail("Set NEUROPWN_LAB_HOST and NEUROPWN_LAB_PORT to run live nmap lab tests.")
    lab_port = int(lab_port_raw)

    build_proc = subprocess.run(  # noqa: S603
        [sys.executable, str(REPO_ROOT / "scripts" / "build_images.py"), "--only", "run_nmap"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert build_proc.returncode == 0, (
        f"Image build failed: {build_proc.stdout}\n{build_proc.stderr}"
    )

    cfg = tmp_path / "config"
    storage = tmp_path / "storage"
    cfg.mkdir()
    shutil.copy(SHIPPED_CONFIG / "tools.jsonl", cfg / "tools.jsonl")
    shutil.copy(SHIPPED_CONFIG / "policies.json", cfg / "policies.json")

    policies = Policies.model_validate_json((cfg / "policies.json").read_text(encoding="utf-8"))
    scope = ScopeConfig.model_validate(
        {
            "schema_version": 1,
            "engagement_id": "lab-live",
            "allowed_targets": [lab_host],
            "excluded_targets": [],
            "allowed_ports": [str(lab_port)],
            "allowed_tools": ["run_nmap"],
            "max_rate_rps": 5,
            "passive_first": False,
            "no_destructive_actions": True,
            "allow_private_ips": True,
        }
    )

    loaded, _ = load_manifest_file(cfg / "tools.jsonl")
    valid, issues = validate_loaded_tools(loaded, policies, adapters=ADAPTERS)
    assert issues == []
    registry = Registry(valid, [])

    runner = DockerRunner(policies)
    artifacts = ArtifactManager(storage, policies)
    store = StateStore(storage / "state" / "state.db")
    audit = AuditLogger(storage / "audit_logs" / "audit.jsonl")

    svc = ExecutionService(
        registry=registry,
        executors={"docker": DockerExecutor(runner, artifacts)},
        scope_loader=lambda: scope,
        policies_loader=lambda: policies,
        state_store=store,
        audit=audit,
        artifacts=artifacts,
        normalizer=ResultNormalizer(),
        mock_mode=False,
    )

    try:
        live_res = svc.execute(
            "run_nmap",
            {"target": lab_host, "profile": "basic", "ports": str(lab_port)},
        )
        assert live_res.status == Status.SUCCESS
        assert live_res.data["summary"]["open_ports"] >= 1
        open_ports = live_res.data["hosts"][0]["ports"]
        matched = [p for p in open_ports if p["port"] == lab_port and p["state"] == "open"]
        assert len(matched) == 1
        assert matched[0]["service"]

        # Out-of-scope target refused before starting any container
        oos_res = svc.execute(
            "run_nmap",
            {"target": "example.invalid", "profile": "basic", "ports": str(lab_port)},
        )
        assert oos_res.status == Status.DENIED
        assert oos_res.error is not None and oos_res.error.code == ErrorCode.SCOPE_DENIED

        docker_bin = shutil.which(policies.docker.bin)
        assert docker_bin is not None
        leftovers = subprocess.run(  # noqa: S603
            [docker_bin, "ps", "-aq", "--filter", "label=neuropwn.managed=true"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert leftovers.stdout.strip() == ""
    finally:
        store.close()
