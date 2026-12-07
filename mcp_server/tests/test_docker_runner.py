"""Unit tests for DockerRunner, DockerExecutor, and ExecutionService integration (no Docker)."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

import pytest

from mcp_server.core.artifact_manager import ArtifactManager
from mcp_server.core.audit_logger import AuditLogger
from mcp_server.core.docker_runner import (
    DockerExecutionError,
    DockerExecutor,
    DockerRunner,
    DockerUnavailableError,
    build_docker_health_status,
)
from mcp_server.core.errors import ErrorCode, Status
from mcp_server.core.execution_service import ExecutionService
from mcp_server.core.manifest_loader import LoadedTool
from mcp_server.core.models import (
    ExecutionJob,
    Limits,
    Policies,
    ScopeConfig,
    ToolManifest,
)
from mcp_server.core.registry import Registry
from mcp_server.core.result_normalizer import ResultNormalizer
from mcp_server.core.state_store import StateStore

EXEC_ID = "exec-20261202T120000Z-abcdef12"


class TrackingPipe:
    """Fake binary stdout/stderr pipe tracking whether all bytes are drained until EOF."""

    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = list(chunks)
        self.bytes_read = 0
        self.eof_reached = False
        self.closed = False

    def read(self, _size: int = -1) -> bytes:
        if not self._chunks:
            self.eof_reached = True
            return b""
        chunk = self._chunks.pop(0)
        self.bytes_read += len(chunk)
        return chunk

    def close(self) -> None:
        self.closed = True


class FakePopen:
    """Fake subprocess.Popen supporting separate pipes, timeouts, and process termination."""

    def __init__(
        self,
        *,
        stdout_chunks: list[bytes] | None = None,
        stderr_chunks: list[bytes] | None = None,
        exit_code: int = 0,
        timeout_on_first_wait: bool = False,
        on_start: list[list[str]] | None = None,
    ) -> None:
        self.stdout = TrackingPipe(stdout_chunks or [])
        self.stderr = TrackingPipe(stderr_chunks or [])
        self._exit_code = exit_code
        self._timeout_once = timeout_on_first_wait
        self._finished = False
        self.killed = False
        self._on_start = on_start

    def __call__(self, cmd: list[str], **_kwargs: Any) -> FakePopen:
        if self._on_start is not None:
            self._on_start.append(list(cmd))
        return self

    def poll(self) -> int | None:
        return self._exit_code if self._finished else None

    def wait(self, timeout: float | None = None) -> int:
        if self._timeout_once:
            self._timeout_once = False
            raise subprocess.TimeoutExpired(cmd="docker", timeout=timeout or 1)
        self._finished = True
        return self._exit_code

    def kill(self) -> None:
        self.killed = True
        self._finished = True


def _policies(**overrides: object) -> Policies:
    base: dict[str, object] = {
        "schema_version": 1,
        "max_concurrent_executions": 1,
        "queue_timeout_s": 30,
        "defaults": {
            "timeout_s": 120,
            "memory_mb": 512,
            "cpus": 1.0,
            "pids": 256,
            "max_output_bytes": 1_000_000,
        },
        "ceilings": {
            "timeout_s": 900,
            "memory_mb": 1024,
            "cpus": 2.0,
            "pids": 512,
            "max_output_bytes": 5_000_000,
        },
        "allowed_image_prefixes": ["neuropwn/"],
        "allowed_capabilities": [],
        "docker": {
            "bin": "docker",
            "network_mode": "bridge",
            "add_host_gateway": False,
            "user": "auto",
        },
        "evidence": {"max_bytes_per_execution": 20_000_000},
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
            "allowed_methods": ["GET", "HEAD", "OPTIONS"],
            "tool_map": {},
        },
    }
    base.update(overrides)
    return Policies.model_validate(base)


def _scope(allowed_tools: list[str] | None = None) -> ScopeConfig:
    return ScopeConfig.model_validate(
        {
            "schema_version": 1,
            "engagement_id": "lab-001",
            "allowed_targets": ["127.0.0.1"],
            "excluded_targets": [],
            "allowed_ports": ["1-65535"],
            "allowed_tools": allowed_tools or ["json_tool"],
            "max_rate_rps": 50,
            "passive_first": False,
            "no_destructive_actions": True,
            "allow_private_ips": True,
        }
    )


def _json_manifest(name: str = "json_tool", mode: str = "stdout") -> ToolManifest:
    out_spec: dict[str, Any] = {"mode": mode, "format": "json", "parser": "json"}
    argv: list[Any] = [{"input": "target"}]
    if mode == "file":
        out_spec["file_name"] = "result.json"
        argv = ["-o", {"output_path": True}, {"input": "target"}]
    return ToolManifest.model_validate(
        {
            "schema_version": 1,
            "name": name,
            "description": "Unit test Docker tool producing structured JSON.",
            "kind": "docker",
            "opsec": "QUIET",
            "image": "neuropwn/test:1.0",
            "entrypoint": "tool",
            "ports_agnostic": True,
            "inputs": [{"name": "target", "type": "target", "description": "Host"}],
            "argv": argv,
            "output": out_spec,
        }
    )


def _make_job(manifest: ToolManifest, *, max_output_bytes: int = 1024) -> ExecutionJob:
    return ExecutionJob(
        execution_id=EXEC_ID,
        engagement_id="lab-001",
        manifest=manifest,
        argv=["127.0.0.1"],
        inputs={"target": "127.0.0.1"},
        limits=Limits(
            timeout_s=5,
            memory_mb=128,
            cpus=0.5,
            pids=64,
            max_output_bytes=max_output_bytes,
        ),
        out_dir=None,
        rate=10,
    )


def test_runner_normal_run_separate_pipes_and_lossy_utf8(monkeypatch: pytest.MonkeyPatch) -> None:
    started: list[list[str]] = []
    fake = FakePopen(
        stdout_chunks=[b'{"ok": ', b'true, "bad": "\xff"}'],
        stderr_chunks=[b"warning line 1\n", b"warning line 2\n"],
        exit_code=0,
        on_start=started,
    )
    monkeypatch.setattr(subprocess, "Popen", fake)

    runner = DockerRunner(_policies())
    out = runner.run(_make_job(_json_manifest()))

    assert out.exit_code == 0
    assert out.timed_out is False
    assert out.truncated is False
    assert '{"ok": true, "bad": "\ufffd"}' == out.stdout
    assert out.stderr == "warning line 1\nwarning line 2\n"
    assert len(started) == 1
    assert out.duration_ms >= 0


def test_runner_truncation_keeps_draining_pipes(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakePopen(
        stdout_chunks=[b"A" * 50, b"B" * 50, b"C" * 50],
        stderr_chunks=[b"err-" * 10],
        exit_code=0,
    )
    monkeypatch.setattr(subprocess, "Popen", fake)

    runner = DockerRunner(_policies())
    out = runner.run(_make_job(_json_manifest(), max_output_bytes=64))

    assert out.truncated is True
    assert out.stdout_truncated is True
    assert out.stderr_truncated is False
    assert out.stdout == ("A" * 50) + ("B" * 14)
    assert fake.stdout.bytes_read == 150
    assert fake.stdout.eof_reached is True
    assert out.stderr == "err-" * 10


def test_runner_timeout_calls_kill_and_rm(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakePopen(stdout_chunks=[b"partial"], timeout_on_first_wait=True)
    monkeypatch.setattr(subprocess, "Popen", fake)

    calls: list[list[str]] = []

    def _fake_run(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(subprocess, "run", _fake_run)

    runner = DockerRunner(_policies())
    out = runner.run(_make_job(_json_manifest()))

    assert out.timed_out is True
    assert calls == [
        ["docker", "kill", f"neuropwn-{EXEC_ID}"],
        ["docker", "rm", "-f", f"neuropwn-{EXEC_ID}"],
    ]


def test_runner_missing_binary_and_daemon_down(monkeypatch: pytest.MonkeyPatch) -> None:
    def _raise_missing(*_args: Any, **_kwargs: Any) -> Any:
        raise FileNotFoundError("docker")

    monkeypatch.setattr(subprocess, "Popen", _raise_missing)
    runner = DockerRunner(_policies())
    with pytest.raises(DockerUnavailableError):
        runner.run(_make_job(_json_manifest()))

    # Daemon down reported by docker exit code 125
    fake_daemon_down = FakePopen(
        stderr_chunks=[b"docker: Cannot connect to the Docker daemon at unix:///var/run/docker.sock.\n"],
        exit_code=125,
    )
    monkeypatch.setattr(subprocess, "Popen", fake_daemon_down)
    with pytest.raises(DockerUnavailableError):
        runner.run(_make_job(_json_manifest()))

    # Arbitrary OS error maps to DockerExecutionError (INTERNAL_ERROR)
    def _raise_oserror(*_args: Any, **_kwargs: Any) -> Any:
        raise OSError("unexpected spawn failure")

    monkeypatch.setattr(subprocess, "Popen", _raise_oserror)
    with pytest.raises(DockerExecutionError) as exc_info:
        runner.run(_make_job(_json_manifest()))
    assert exc_info.value.code == ErrorCode.INTERNAL_ERROR


def test_available_cache_and_image_inspect(monkeypatch: pytest.MonkeyPatch) -> None:
    now = [0.0]
    calls: list[list[str]] = []

    def _fake_run(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append(list(cmd))
        if cmd[1] == "version":
            return subprocess.CompletedProcess(cmd, 0, "27.3.1\n", "")
        if cmd[1:3] == ["image", "inspect"]:
            if cmd[3] == "neuropwn/present:1.0":
                return subprocess.CompletedProcess(cmd, 0, "[{}]", "")
            return subprocess.CompletedProcess(cmd, 1, "", "Error: No such image: missing")
        return subprocess.CompletedProcess(cmd, 1, "", "")

    monkeypatch.setattr(subprocess, "run", _fake_run)
    runner = DockerRunner(_policies(), clock=lambda: now[0])

    assert runner.available() == (True, "Docker server 27.3.1")
    now[0] = 5.0
    assert runner.available() == (True, "Docker server 27.3.1")
    assert len(calls) == 1  # Cached for 10 seconds

    now[0] = 10.5
    assert runner.available() == (True, "Docker server 27.3.1")
    assert len(calls) == 2

    assert runner.image_exists("neuropwn/present:1.0") is True
    assert runner.image_exists("neuropwn/missing:1.0") is False
    assert calls[-1] == ["docker", "image", "inspect", "neuropwn/missing:1.0"]


def test_cleanup_orphans_command_shape_and_best_effort(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []

    def _fake_run(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append(list(cmd))
        if cmd[1] == "ps":
            # c111: owned by our instance (orphaned), c222: other instance but expired lease,
            # c333: other live instance with future expires_at -> MUST NOT be removed!
            return subprocess.CompletedProcess(
                cmd,
                0,
                "c111\tneuropwn-exec-1\tinst-self\t9999999999\n"
                "c222\tneuropwn-exec-2\tinst-dead\t1000\n"
                "c333\tneuropwn-exec-3\tinst-other\t9999999999\n",
                "",
            )
        return subprocess.CompletedProcess(cmd, 0, "c111\nc222\n", "")

    monkeypatch.setattr(subprocess, "run", _fake_run)
    runner = DockerRunner(_policies(), wall_clock=lambda: 2000.0, instance_id="inst-self")
    removed = runner.cleanup_orphans()

    assert removed == ["c111", "c222"]
    expected_fmt = (
        '{{.ID}}\t{{.Names}}\t'
        '{{.Label "neuropwn.instance_id"}}\t{{.Label "neuropwn.expires_at"}}'
    )
    assert calls == [
        [
            "docker",
            "ps",
            "-a",
            "--filter",
            "label=neuropwn.managed=true",
            "--format",
            expected_fmt,
        ],
        ["docker", "rm", "-f", "c111", "c222"],
    ]

    # Missing docker binary must never raise on startup cleanup
    def _missing_docker(*_args: Any, **_kwargs: Any) -> Any:
        raise FileNotFoundError("docker")

    monkeypatch.setattr(subprocess, "run", _missing_docker)
    assert runner.cleanup_orphans() == []


def test_pipeline_with_docker_executor_unavailable_missing_image_and_file_mode(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    policies = _policies()
    file_manifest = _json_manifest("file_tool", mode="file")
    stdout_manifest = _json_manifest("json_tool", mode="stdout")
    loaded = [
        LoadedTool(
            manifest=stdout_manifest,
            line_no=1,
            raw_canonical_json="{}",
            manifest_hash="a" * 64,
        ),
        LoadedTool(
            manifest=file_manifest,
            line_no=2,
            raw_canonical_json="{}",
            manifest_hash="b" * 64,
        ),
    ]
    registry = Registry(loaded, [])
    storage = tmp_path / "storage"
    artifacts = ArtifactManager(storage, policies)
    store = StateStore(storage / "state" / "state.db")
    audit = AuditLogger(storage / "audit_logs" / "audit.jsonl")

    avail_flag = [False]
    present_flag = [False]
    run_calls = [0]

    runner = DockerRunner(policies)
    monkeypatch.setattr(
        runner,
        "available",
        lambda: (True, "Docker 27.3") if avail_flag[0] else (False, "daemon down"),
    )
    monkeypatch.setattr(runner, "image_exists", lambda _img: present_flag[0])

    def _fake_runner_run(job: ExecutionJob) -> Any:
        from mcp_server.core.docker_runner import RunnerOutput

        run_calls[0] += 1
        if job.manifest.name == "file_tool":
            assert job.out_dir is not None
            (job.out_dir / "result.json").write_text('{"files": ["ok"]}', encoding="utf-8")
            return RunnerOutput(
                stdout="",
                stderr="",
                exit_code=0,
                timed_out=False,
                truncated=False,
                stdout_truncated=False,
                stderr_truncated=False,
                duration_ms=15,
            )
        return RunnerOutput(
            stdout='{"ports": [80]}',
            stderr="",
            exit_code=0,
            timed_out=False,
            truncated=False,
            stdout_truncated=False,
            stderr_truncated=False,
            duration_ms=12,
        )

    monkeypatch.setattr(runner, "run", _fake_runner_run)

    docker_executor = DockerExecutor(runner, artifacts)
    svc = ExecutionService(
        registry=registry,
        executors={"docker": docker_executor},
        scope_loader=lambda: _scope(["json_tool", "file_tool"]),
        policies_loader=lambda: policies,
        state_store=store,
        audit=audit,
        artifacts=artifacts,
        normalizer=ResultNormalizer(),
        mock_mode=False,
    )

    try:
        # 1. Docker unavailable -> DOCKER_UNAVAILABLE, runner.run never called
        r_unavail = svc.execute("json_tool", {"target": "127.0.0.1"})
        assert r_unavail.status == Status.ERROR
        assert r_unavail.error is not None
        assert r_unavail.error.code == ErrorCode.DOCKER_UNAVAILABLE
        assert run_calls[0] == 0

        # 2. Image missing -> IMAGE_MISSING, runner.run never called, out_dir not created
        avail_flag[0] = True
        r_missing = svc.execute("file_tool", {"target": "127.0.0.1"})
        assert r_missing.status == Status.ERROR
        assert r_missing.error is not None
        assert r_missing.error.code == ErrorCode.IMAGE_MISSING
        assert run_calls[0] == 0
        assert not (storage / "evidence" / "lab-001" / r_missing.execution_id / "out").exists()

        # 3. Normal Docker stdout execution through pipeline (non-mock)
        present_flag[0] = True
        r_ok = svc.execute("json_tool", {"target": "127.0.0.1"})
        assert r_ok.status == Status.SUCCESS
        assert r_ok.metadata.mock is False
        assert r_ok.data == {"object": {"ports": [80]}}
        assert run_calls[0] == 1

        # 4. File-mode Docker execution reads /out/result.json safely into parser
        r_file = svc.execute("file_tool", {"target": "127.0.0.1"})
        assert r_file.status == Status.SUCCESS
        assert r_file.data == {"object": {"files": ["ok"]}}
        assert any(a.kind == "file" for a in r_file.artifacts)
        assert run_calls[0] == 2

        # 5. Unexpected Docker execution failure maps cleanly to safe INTERNAL_ERROR
        monkeypatch.setattr(
            runner,
            "run",
            lambda _job: (_ for _ in ()).throw(DockerExecutionError("/secret/path details")),
        )
        r_err = svc.execute("json_tool", {"target": "127.0.0.1"})
        assert r_err.status == Status.ERROR
        assert r_err.error is not None and r_err.error.code == ErrorCode.INTERNAL_ERROR

        # 6. Health status helper reports available + missing image list
        present_flag[0] = False
        health = build_docker_health_status(runner, registry)
        assert health["available"] is True
        assert health["healthy"] is False
        assert health["missing_images"] == ["neuropwn/test:1.0"]
    finally:
        store.close()
