"""Regression tests for P1/P2 security remediation items (#5, #6, #7)."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest

from mcp_server.core.artifact_manager import ArtifactManager
from mcp_server.core.audit_logger import AuditLogger
from mcp_server.core.docker_runner import DockerRunner
from mcp_server.core.errors import ErrorCode, Status
from mcp_server.core.execution_service import ExecutionService
from mcp_server.core.manifest_loader import load_manifest_file
from mcp_server.core.manifest_validator import validate_loaded_tools
from mcp_server.core.models import ExecutionJob, ExecutorOutput, Policies, ScopeConfig
from mcp_server.core.registry import Registry
from mcp_server.core.result_normalizer import ResultNormalizer
from mcp_server.core.state_store import StateStore
from mcp_server.integrations import ADAPTERS

REPO_ROOT = Path(__file__).resolve().parents[2]
CONFIG_DIR = REPO_ROOT / "mcp_server" / "config"


def _policies(max_ev_bytes: int = 1024) -> Policies:
    raw = json.loads((CONFIG_DIR / "policies.json").read_text(encoding="utf-8"))
    raw["dedup"] = {"enabled": False, "window_seconds": 0}
    raw["evidence"] = {"max_bytes_per_execution": max_ev_bytes}
    return Policies.model_validate(raw)


def test_p1_5_bounded_artifact_collection_never_reads_unbounded_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Oversized or multi-file /out artifacts are bounded in memory, hashed, and capped."""
    pol = _policies(max_ev_bytes=200)
    mgr = ArtifactManager(tmp_path / "storage", pol)
    eng = "eng-1"
    eid = "exec-20261207T000000Z-11112222"
    out_dir = mgr.prepare_out_dir(eng, eid)

    # 1. File larger than cap (50 KB binary) -> streaming read must stay bounded well under 50 KB
    big_file = out_dir / "huge.bin"
    big_file.write_bytes(b"\x00\x01" * 25_000)  # 50,000 bytes

    bytes_read_calls: list[int] = []
    real_os_read = os.read

    def _spy_read(fd: int, n: int) -> bytes:
        chunk = real_os_read(fd, n)
        bytes_read_calls.append(len(chunk))
        return chunk

    monkeypatch.setattr(os, "read", _spy_read)
    arts = mgr.collect_out_files(eng, eid, out_dir, max_bytes=200)
    assert len(arts) == 1
    assert arts[0].bytes == 200
    assert sum(bytes_read_calls) <= 200 + 4096
    saved = (tmp_path / "storage" / arts[0].path).read_bytes()
    assert len(saved) == 200
    assert arts[0].sha256 == hashlib.sha256(saved).hexdigest()

    # 2. Multiple files exceeding total cap -> second file is skipped once cap is reached
    eid2 = "exec-20261207T000000Z-33334444"
    out_dir2 = mgr.prepare_out_dir(eng, eid2)
    (out_dir2 / "a_exact.bin").write_bytes(b"\x00" * 200)
    (out_dir2 / "b_extra.bin").write_bytes(b"\x00" * 50)
    arts2 = mgr.collect_out_files(eng, eid2, out_dir2, max_bytes=200)
    assert [a.path.rsplit("/", 1)[-1] for a in arts2] == ["a_exact.bin"]
    assert arts2[0].bytes == 200


def test_p1_6_run_curl_pins_validated_ip_via_resolve_and_rejects_multi_ip(
    tmp_path: Path,
) -> None:
    """run_curl injects --resolve host:port:ip while preserving URL Host/SNI, and fails multi-IP."""
    pol = _policies(max_ev_bytes=1_000_000)
    loaded, _ = load_manifest_file(CONFIG_DIR / "tools.jsonl")
    valid, _ = validate_loaded_tools(loaded, pol, adapters=ADAPTERS)
    reg = Registry(valid)

    scope = ScopeConfig.model_validate(
        {
            "schema_version": 1,
            "engagement_id": "pin-test",
            "allowed_targets": ["app.lab.test", "multi.lab.test", "127.0.0.1"],
            "excluded_targets": [],
            "allowed_ports": ["80", "443", "3000"],
            "allowed_tools": ["run_curl"],
            "max_rate_rps": 5,
            "passive_first": False,
            "no_destructive_actions": True,
            "allow_private_ips": True,
        }
    )

    captured_argvs: list[list[str]] = []

    class _FakeExec:
        def run(self, job: ExecutionJob) -> ExecutorOutput:
            captured_argvs.append(list(job.argv))
            return ExecutorOutput(
                stdout="HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nok",
                stderr="",
                exit_code=0,
                duration_ms=5,
            )

    def _resolver(host: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
        if host == "app.lab.test":
            return [ipaddress.ip_address("203.0.113.42")]
        if host == "multi.lab.test":
            return [ipaddress.ip_address("203.0.113.1"), ipaddress.ip_address("203.0.113.2")]
        return [ipaddress.ip_address("127.0.0.1")]

    storage = tmp_path / "storage"
    store = StateStore(storage / "state.db")
    svc = ExecutionService(
        registry=reg,
        executors={"docker": _FakeExec()},
        scope_loader=lambda: scope,
        policies_loader=lambda: pol,
        state_store=store,
        audit=AuditLogger(storage / "audit.jsonl"),
        artifacts=ArtifactManager(storage, pol),
        normalizer=ResultNormalizer(),
        resolver=_resolver,
        mock_mode=False,
    )
    try:
        # 1. HTTP custom port hostname -> --resolve app.lab.test:3000:203.0.113.42
        r1 = svc.execute("run_curl", {"url": "http://app.lab.test:3000/api", "method": "GET"})
        assert r1.status == Status.SUCCESS
        assert captured_argvs[-1][:2] == ["--resolve", "app.lab.test:3000:203.0.113.42"]
        assert "http://app.lab.test:3000/api" in captured_argvs[-1]

        # 2. HTTPS default port -> --resolve app.lab.test:443:203.0.113.42 (preserves SNI)
        r2 = svc.execute("run_curl", {"url": "https://app.lab.test/login", "method": "GET"})
        assert r2.status == Status.SUCCESS
        assert captured_argvs[-1][:2] == ["--resolve", "app.lab.test:443:203.0.113.42"]
        assert "https://app.lab.test/login" in captured_argvs[-1]

        # 3. Multiple DNS answers -> fail closed (POLICY_DENIED), never re-resolve in curl
        r3 = svc.execute("run_curl", {"url": "https://multi.lab.test/", "method": "GET"})
        assert r3.status == Status.DENIED
        assert r3.error is not None and r3.error.code == ErrorCode.POLICY_DENIED
        assert len(captured_argvs) == 2

        # 4. Direct IP URL works without --resolve
        r4 = svc.execute("run_curl", {"url": "http://127.0.0.1:3000/", "method": "GET"})
        assert r4.status == Status.SUCCESS
        assert "--resolve" not in captured_argvs[-1]
    finally:
        store.close()


def test_p1_7_cleanup_orphans_respects_active_and_other_instance_containers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Cleanup removes expired/own orphans, never active containers of self or other instances."""
    rm_calls: list[list[str]] = []

    def _fake_run(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        if cmd[1] == "ps":
            return subprocess.CompletedProcess(
                cmd,
                0,
                "c_own_active\tneuropwn-exec-1\tinst-a\t5000\n"
                "c_own_orphan\tneuropwn-exec-2\tinst-a\t5000\n"
                "c_other_live\tneuropwn-exec-3\tinst-b\t5000\n"
                "c_other_dead\tneuropwn-exec-4\tinst-b\t1000\n",
                "",
            )
        rm_calls.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(subprocess, "run", _fake_run)
    runner = DockerRunner(_policies(), wall_clock=lambda: 2000.0, instance_id="inst-a")
    runner._active_containers.add("neuropwn-exec-1")

    removed = runner.cleanup_orphans()
    assert removed == ["c_own_orphan", "c_other_dead"]
    assert rm_calls == [["docker", "rm", "-f", "c_own_orphan", "c_other_dead"]]
