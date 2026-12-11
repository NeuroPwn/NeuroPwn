"""DNS pinning tests: `--add-host` injection, fail-closed mixed DNS, rebinding defenses."""

from __future__ import annotations

import ipaddress
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from mcp_server.core.artifact_manager import ArtifactManager
from mcp_server.core.audit_logger import AuditLogger
from mcp_server.core.docker_runner import (
    DockerExecutionError,
    build_docker_command,
)
from mcp_server.core.errors import ErrorCode, Status
from mcp_server.core.execution_service import ExecutionService
from mcp_server.core.manifest_loader import load_manifest_file
from mcp_server.core.models import (
    ExecutionJob,
    ExecutorOutput,
    Limits,
    Policies,
    ToolManifest,
    load_scope,
)
from mcp_server.core.registry import Registry
from mcp_server.core.result_normalizer import ResultNormalizer
from mcp_server.core.scope_checker import ScopeChecker, parse_target
from mcp_server.core.state_store import StateStore

SHIPPED_CONFIG = Path(__file__).resolve().parent.parent / "config"
EXEC_ID = "exec-20261208T120000Z-1a2b3c4d"
LAB_IP = "10.10.0.5"
_FIXED_NOW = datetime(2026, 12, 8, 10, 0, 0, tzinfo=UTC)


def _policies() -> Policies:
    raw = json.loads((SHIPPED_CONFIG / "policies.json").read_text(encoding="utf-8"))
    raw.setdefault("docker", {})["add_host_gateway"] = False
    return Policies.model_validate(raw)


def _limits() -> Limits:
    return Limits(
        timeout_s=300,
        memory_mb=512,
        cpus=1.0,
        pids=256,
        max_output_bytes=1_000_000,
    )


def _minimal_manifest() -> ToolManifest:
    return ToolManifest.model_validate(
        {
            "schema_version": 1,
            "name": "run_nmap",
            "description": "Scan one host for open TCP ports using nmap.",
            "kind": "docker",
            "opsec": "MODERATE",
            "image": "neuropwn/nmap:7.95-r1",
            "entrypoint": "nmap",
            "inputs": [{"name": "target", "type": "target", "description": "Host"}],
            "argv": ["-sT", "-Pn", "-oX", "-", {"input": "target"}],
            "output": {"mode": "stdout", "format": "xml", "parser": "nmap_xml"},
        }
    )


def _job(dns_pins: dict[str, str]) -> ExecutionJob:
    return ExecutionJob(
        execution_id=EXEC_ID,
        engagement_id="lab-001",
        manifest=_minimal_manifest(),
        argv=["-sT", "-Pn", "-oX", "-", "lab.test"],
        inputs={"target": "lab.test"},
        limits=_limits(),
        out_dir=None,
        rate=5,
        dns_pins=dns_pins,
    )


def _argv_for(dns_pins: dict[str, str]) -> list[str]:
    return build_docker_command(
        _job(dns_pins),
        _policies(),
        EXEC_ID,
        "10001:10001",
        instance_id=None,
        expires_at_epoch=None,
    )


# ---------------------------------------------------------------------------
# (a) --add-host injection for valid hostname resolutions
# ---------------------------------------------------------------------------


def test_add_host_injected_for_valid_resolution() -> None:
    argv = _argv_for({"lab.test": LAB_IP})
    pairs = list(zip(argv, argv[1:], strict=False))
    assert ("--add-host", f"lab.test:{LAB_IP}") in pairs
    assert argv.count("--add-host") == 1
    # Security posture is preserved alongside the pin.
    assert ("--cap-drop", "ALL") in pairs
    assert ("--security-opt", "no-new-privileges") in pairs
    assert "--privileged" not in argv
    assert not any("docker.sock" in a for a in argv)


def test_add_host_absent_without_pins() -> None:
    argv = _argv_for({})
    assert "--add-host" not in argv


def test_multiple_pins_sorted_deterministically() -> None:
    argv = _argv_for({"b.test": "10.10.0.6", "a.test": "10.10.0.5"})
    idx_a = argv.index("a.test:10.10.0.5") - 1
    idx_b = argv.index("b.test:10.10.0.6") - 1
    assert argv[idx_a] == "--add-host" and argv[idx_b] == "--add-host"
    assert idx_a < idx_b


def test_ipv6_pin_formats_safely() -> None:
    argv = _argv_for({"v6.test": "::1"})
    assert ("--add-host", "v6.test:::1") in list(zip(argv, argv[1:], strict=False))


# ---------------------------------------------------------------------------
# Strict validation before any --add-host is constructed
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad",
    [
        {"bad host": LAB_IP},
        {"-leading.example": LAB_IP},
        {"trailing-.example": LAB_IP},
        {"": LAB_IP},
        {"a" * 300 + ".test": LAB_IP},
        {"lab:colon.test": LAB_IP},
        {"localhost": LAB_IP},
        {"host.docker.internal": LAB_IP},
        {"LOCALHOST": LAB_IP},
    ],
)
def test_bad_hostname_pins_rejected(bad: dict[str, str]) -> None:
    with pytest.raises(DockerExecutionError):
        _argv_for(bad)


@pytest.mark.parametrize(
    "bad",
    [
        {"lab.test": "not-an-ip"},
        {"lab.test": "999.1.1.1"},
        {"lab.test": ""},
        {"lab.test": "10.10.0.5; rm -rf /"},
        {"lab.test": "$(reboot)"},
    ],
)
def test_bad_ip_pins_rejected(bad: dict[str, str]) -> None:
    with pytest.raises(DockerExecutionError):
        _argv_for(bad)


# ---------------------------------------------------------------------------
# (b) mixed DNS (1 allowed + 1 blocked) fails closed BEFORE execution
# ---------------------------------------------------------------------------


def _scope() -> Any:
    return load_scope(SHIPPED_CONFIG / "scope.example.json").model_copy(
        update={
            "allowed_targets": [
                "lab.test",
                "127.0.0.1",
                "localhost",
                "host.docker.internal",
                "10.10.0.0/24",
            ],
            "excluded_targets": [],
            "allow_private_ips": True,
            "allowed_tools": ["run_httpx", "run_nmap"],
        }
    )


class _RecordingExecutor:
    manages_out_dir = True

    def __init__(self) -> None:
        self.jobs: list[ExecutionJob] = []

    def run(self, job: ExecutionJob) -> ExecutorOutput:
        self.jobs.append(job)
        return ExecutorOutput(stdout="ok", exit_code=0, duration_ms=1, data={})


def _service(tmp_path: Path, resolver: Any, executor: _RecordingExecutor) -> ExecutionService:
    policies = _policies()
    scope = _scope()
    storage = tmp_path / "storage"
    store = StateStore(storage / "state.db", clock=lambda: _FIXED_NOW)
    return ExecutionService(
        registry=Registry(
            load_manifest_file(SHIPPED_CONFIG / "tools.jsonl")[0]
        ),
        executors={"docker": executor},
        scope_loader=lambda: scope,
        policies_loader=lambda: policies,
        state_store=store,
        audit=AuditLogger(storage / "audit.jsonl"),
        artifacts=ArtifactManager(storage, policies),
        normalizer=ResultNormalizer(),
        clock=lambda: _FIXED_NOW,
        resolver=resolver,
        mock_mode=True,
    )


def test_mixed_resolution_fails_closed_pre_execution(tmp_path: Path) -> None:
    """One allowed + one special-use (link-local metadata) IP must deny pre-execution."""

    def resolver(host: str) -> set:
        return {
            ipaddress.ip_address(LAB_IP),
            ipaddress.ip_address("169.254.169.254"),
        }

    executor = _RecordingExecutor()
    svc = _service(tmp_path, resolver, executor)
    result = svc.execute("run_httpx", {"url": "http://lab.test", "profile": "probe"})
    assert result.status == Status.DENIED
    assert result.error is not None and result.error.code == ErrorCode.SCOPE_DENIED
    assert executor.jobs == []


def test_mixed_resolution_with_excluded_ip_fails_closed(tmp_path: Path) -> None:
    """One allowed + one excluded IP must deny before execution."""

    def resolver(host: str) -> set:
        return {
            ipaddress.ip_address(LAB_IP),
            ipaddress.ip_address("8.8.8.8"),
        }

    scope = _scope().model_copy(update={"excluded_targets": ["8.8.8.8/32"]})
    policies = _policies()
    executor = _RecordingExecutor()
    storage = tmp_path / "storage"
    svc = ExecutionService(
        registry=Registry(load_manifest_file(SHIPPED_CONFIG / "tools.jsonl")[0]),
        executors={"docker": executor},
        scope_loader=lambda: scope,
        policies_loader=lambda: policies,
        state_store=StateStore(storage / "state.db", clock=lambda: _FIXED_NOW),
        audit=AuditLogger(storage / "audit.jsonl"),
        artifacts=ArtifactManager(storage, policies),
        normalizer=ResultNormalizer(),
        clock=lambda: _FIXED_NOW,
        resolver=resolver,
        mock_mode=True,
    )
    result = svc.execute("run_httpx", {"url": "http://lab.test", "profile": "probe"})
    assert result.status == Status.DENIED
    assert result.error is not None and result.error.code == ErrorCode.SCOPE_DENIED
    assert executor.jobs == []


def test_unresolvable_hostname_fails_closed(tmp_path: Path) -> None:
    def resolver(host: str) -> set:
        return set()

    executor = _RecordingExecutor()
    svc = _service(tmp_path, resolver, executor)
    result = svc.execute("run_httpx", {"url": "http://lab.test", "profile": "probe"})
    assert result.status == Status.DENIED
    assert executor.jobs == []


# ---------------------------------------------------------------------------
# (c) simulated DNS rebinding cannot bypass the pinned mapping
# ---------------------------------------------------------------------------


def test_dns_rebinding_cannot_bypass_pinned_mapping(tmp_path: Path) -> None:
    calls: list[str] = []

    def rebinding_resolver(host: str) -> set:
        calls.append(host)
        if len(calls) <= 1:
            return {ipaddress.ip_address(LAB_IP)}
        return {ipaddress.ip_address("6.6.6.6")}

    executor = _RecordingExecutor()
    svc = _service(tmp_path, rebinding_resolver, executor)
    result = svc.execute("run_httpx", {"url": "http://lab.test", "profile": "probe"})
    assert result.status == Status.SUCCESS
    assert len(executor.jobs) == 1
    job = executor.jobs[0]
    # The container mapping pins the scope-validated IP captured at check time.
    assert job.dns_pins == {"lab.test": LAB_IP}

    # After rebinding, the resolver now yields the attacker IP...
    evil = rebinding_resolver("lab.test")
    assert {str(ip) for ip in evil} == {"6.6.6.6"}

    # ...but the already-built container command can only use the pinned IP.
    argv = build_docker_command(
        job,
        _policies(),
        job.execution_id,
        "10001:10001",
        instance_id=None,
        expires_at_epoch=None,
    )
    joined = " ".join(argv)
    assert f"--add-host lab.test:{LAB_IP}" in joined
    assert "6.6.6.6" not in joined


# ---------------------------------------------------------------------------
# Pin collection: hostname decisions only; IP literals + lab hosts exempt
# ---------------------------------------------------------------------------


def test_ip_literal_target_not_pinned(tmp_path: Path) -> None:
    def resolver(host: str) -> set:
        raise AssertionError(f"resolver must not be called for IP literals: {host}")

    executor = _RecordingExecutor()
    svc = _service(tmp_path, resolver, executor)
    result = svc.execute("run_httpx", {"url": f"http://{LAB_IP}", "profile": "probe"})
    assert result.status == Status.SUCCESS
    assert executor.jobs[0].dns_pins == {}


def test_localhost_targets_exempt_from_pinning(tmp_path: Path) -> None:
    def resolver(host: str) -> set:
        return {ipaddress.ip_address("127.0.0.1")}

    executor = _RecordingExecutor()
    svc = _service(tmp_path, resolver, executor)
    for target in ("http://localhost", "http://host.docker.internal"):
        result = svc.execute("run_httpx", {"url": target, "profile": "probe"})
        assert result.status == Status.SUCCESS, target
        assert executor.jobs[-1].dns_pins == {}


def test_hostname_decision_pin_matches_checker_output() -> None:
    """ScopeChecker multi-IP all-pass pins the first (deterministic) resolved IP."""

    def resolver(host: str) -> set:
        return {
            ipaddress.ip_address("10.10.0.9"),
            ipaddress.ip_address("10.10.0.5"),
        }

    checker = ScopeChecker(_scope(), resolver=resolver)
    dec = checker.check(parse_target("lab.test"))
    assert {str(ip) for ip in dec.ips} == {"10.10.0.5", "10.10.0.9"}
    pinned = str(dec.ips[0])
    assert pinned == "10.10.0.5"
