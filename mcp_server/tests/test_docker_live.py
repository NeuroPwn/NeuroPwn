"""Live Docker containment tests (skipped unless NEUROPWN_LIVE_TESTS=1)."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from mcp_server.core.artifact_manager import ArtifactManager
from mcp_server.core.docker_runner import DockerExecutor, DockerRunner
from mcp_server.core.models import ExecutionJob, Limits, Policies, ToolManifest

pytestmark = pytest.mark.docker

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
SELFTEST_CTX = Path(__file__).resolve().parent / "fixtures" / "docker" / "selftest"
SELFTEST_IMAGE = "neuropwn/selftest:1.0"
EXEC_ID = "exec-20261202T120001Z-12345678"


def _live_policies(tmp_path: Path) -> Policies:
    return Policies.model_validate(
        {
            "schema_version": 1,
            "max_concurrent_executions": 1,
            "queue_timeout_s": 30,
            "defaults": {
                "timeout_s": 30,
                "memory_mb": 64,
                "cpus": 0.5,
                "pids": 64,
                "max_output_bytes": 262_144,
            },
            "ceilings": {
                "timeout_s": 300,
                "memory_mb": 256,
                "cpus": 1.0,
                "pids": 128,
                "max_output_bytes": 1_000_000,
            },
            "allowed_image_prefixes": ["neuropwn/"],
            "allowed_capabilities": [],
            "docker": {
                "bin": "docker",
                "network_mode": "bridge",
                "add_host_gateway": False,
                "user": "auto",
            },
            "evidence": {"max_bytes_per_execution": 1_000_000},
            "dedup": {"enabled": False, "window_seconds": 0},
            "response": {"max_string_chars": 300, "max_items": 500},
            "burp": {
                "enabled": False,
                "mcp_url": "http://127.0.0.1:9876",
                "transport": "sse",
                "connect_timeout_s": 5.0,
                "call_timeout_s": 30.0,
                "history_max_entries": 50,
                "body_max_chars": 2000,
                "allowed_methods": ["GET"],
                "tool_map": {},
            },
        }
    )


def _selftest_manifest(mode: str = "stdout") -> ToolManifest:
    out_spec: dict[str, object] = {"mode": mode, "format": "text", "parser": "text"}
    if mode == "file":
        out_spec["file_name"] = "result.txt"
    return ToolManifest.model_validate(
        {
            "schema_version": 1,
            "name": "selftest_tool",
            "description": "Self-test hardened container probe tool.",
            "kind": "docker",
            "opsec": "QUIET",
            "image": SELFTEST_IMAGE,
            "entrypoint": "sh",
            "ports_agnostic": True,
            "inputs": [{"name": "target", "type": "target", "description": "Unused probe"}],
            "argv": ["-c", {"input": "target"}],
            "output": out_spec,
        }
    )


@pytest.fixture(scope="module")
def built_selftest_image() -> str:
    docker_bin = shutil.which("docker")
    assert docker_bin is not None, "docker CLI binary must be on PATH for live tests"
    proc = subprocess.run(  # noqa: S603
        [docker_bin, "build", "-t", SELFTEST_IMAGE, str(SELFTEST_CTX)],
        check=False,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, f"Failed building selftest image: {proc.stderr}"
    return SELFTEST_IMAGE


def test_live_container_hardening_timeout_out_dir_and_symlink_safety(
    tmp_path: Path,
    built_selftest_image: str,
) -> None:
    assert os.getenv("NEUROPWN_LIVE_TESTS") == "1"
    policies = _live_policies(tmp_path)
    runner = DockerRunner(policies)
    artifacts = ArtifactManager(tmp_path / "storage", policies)
    executor = DockerExecutor(runner, artifacts)

    # 1. Verify non-root user, read-only rootfs, writable /tmp, and cgroup memory cap
    probe_script = (
        "echo uid=$(id -u); "
        "touch /ro_fail 2>/dev/null && echo ro=BAD || echo ro=OK; "
        "touch /tmp/rw_ok && echo tmp=OK || echo tmp=BAD; "
        "cat /sys/fs/cgroup/memory.max 2>/dev/null || "
        "cat /sys/fs/cgroup/memory/memory.limit_in_bytes"
    )
    probe_job = ExecutionJob(
        execution_id="exec-20261202T120001Z-00000001",
        engagement_id="lab-001",
        manifest=_selftest_manifest("stdout"),
        argv=["-c", probe_script],
        inputs={"target": "127.0.0.1"},
        limits=Limits(timeout_s=15, memory_mb=64, cpus=0.5, pids=64, max_output_bytes=65536),
        rate=5,
    )
    probe_out = executor.run(probe_job)
    assert probe_out.error is None
    assert probe_out.exit_code == 0
    lines = probe_out.stdout.splitlines()
    uid_val = int(lines[0].split("=", 1)[1])
    assert uid_val != 0
    assert "ro=OK" in probe_out.stdout
    assert "tmp=OK" in probe_out.stdout
    assert str(64 * 1024 * 1024) in probe_out.stdout

    # 2. Verify timeout kills container cleanly and leaves zero neuropwn containers behind
    timeout_job = ExecutionJob(
        execution_id="exec-20261202T120002Z-00000002",
        engagement_id="lab-001",
        manifest=_selftest_manifest("stdout"),
        argv=["-c", "sleep 20"],
        inputs={"target": "127.0.0.1"},
        limits=Limits(timeout_s=1, memory_mb=64, cpus=0.5, pids=64, max_output_bytes=65536),
        rate=5,
    )
    timeout_out = executor.run(timeout_job)
    assert timeout_out.timed_out is True

    docker_bin = shutil.which("docker")
    assert docker_bin is not None
    leftovers = subprocess.run(  # noqa: S603
        [docker_bin, "ps", "-aq", "--filter", "label=neuropwn.managed=true"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert leftovers.stdout.strip() == ""

    # 3. Verify /out host write permissions AND symlink rejection
    file_job = ExecutionJob(
        execution_id="exec-20261202T120003Z-00000003",
        engagement_id="lab-001",
        manifest=_selftest_manifest("file"),
        argv=[
            "-c",
            "printf 'selftest-data\\n' > /out/result.txt && ln -s /etc/passwd /out/evil_symlink",
        ],
        inputs={"target": "127.0.0.1"},
        limits=Limits(timeout_s=15, memory_mb=64, cpus=0.5, pids=64, max_output_bytes=65536),
        rate=5,
    )
    file_out = executor.run(file_job)
    assert file_out.error is None
    assert file_out.exit_code == 0
    assert file_out.stdout.strip() == "selftest-data"
    out_dir = artifacts.existing_out_dir("lab-001", file_job.execution_id)
    assert out_dir is not None
    collected = artifacts.collect_out_files(
        "lab-001",
        file_job.execution_id,
        out_dir,
    )
    assert [a.path.rsplit("/", 1)[-1] for a in collected] == ["result.txt"]
