"""Contract and policy tests for the shipped run_nmap manifest line."""

from __future__ import annotations

import ipaddress
import shutil
from pathlib import Path
from typing import Any

import pytest

from mcp_server.core.approval_manager import ApprovalManager
from mcp_server.core.artifact_manager import ArtifactManager
from mcp_server.core.audit_logger import AuditLogger
from mcp_server.core.errors import ErrorCode, Status
from mcp_server.core.execution_service import ExecutionService
from mcp_server.core.fingerprint import compute as compute_fp
from mcp_server.core.manifest_loader import load_manifest_file
from mcp_server.core.manifest_validator import validate_loaded_tools
from mcp_server.core.models import ExecutionJob, ExecutorOutput, Policies, ScopeConfig
from mcp_server.core.registry import Registry
from mcp_server.core.result_normalizer import ResultNormalizer
from mcp_server.core.state_store import StateStore
from mcp_server.integrations import ADAPTERS

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
SHIPPED_CONFIG = REPO_ROOT / "mcp_server" / "config"
FIXTURES_NMAP = Path(__file__).resolve().parent / "fixtures" / "nmap"


class RecordingExecutor:
    """Fake executor capturing ExecutionJobs and returning valid Nmap XML."""

    def __init__(self) -> None:
        self.calls: list[ExecutionJob] = []
        self.xml = (FIXTURES_NMAP / "host_up_no_open_ports.xml").read_text(encoding="utf-8")

    def run(self, job: ExecutionJob) -> ExecutorOutput:
        self.calls.append(job)
        return ExecutorOutput(stdout=self.xml, stderr="", exit_code=0, duration_ms=15)


def _offline_resolver(host: str) -> set[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    mapping = {
        "juice.lab.test": {ipaddress.ip_address("10.10.0.5")},
        "web.lab.test": {ipaddress.ip_address("10.10.0.6")},
    }
    if host in mapping:
        return mapping[host]
    return {ipaddress.ip_address("10.10.0.99")}


def _build_nmap_service(
    tmp_path: Path,
    *,
    allowed_ports: list[str] | None = None,
    allowed_targets: list[str] | None = None,
    excluded_targets: list[str] | None = None,
    max_rate_rps: int = 7,
) -> tuple[ExecutionService, RecordingExecutor, StateStore, ScopeConfig]:
    cfg_dir = tmp_path / "config"
    storage_dir = tmp_path / "storage"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy(SHIPPED_CONFIG / "tools.jsonl", cfg_dir / "tools.jsonl")
    shutil.copy(SHIPPED_CONFIG / "policies.json", cfg_dir / "policies.json")

    policies = Policies.model_validate_json((cfg_dir / "policies.json").read_text(encoding="utf-8"))
    dedup_off = policies.dedup.model_copy(update={"enabled": False, "window_seconds": 0})
    policies = policies.model_copy(update={"dedup": dedup_off})

    scope = ScopeConfig.model_validate(
        {
            "schema_version": 1,
            "engagement_id": "lab-001",
            "allowed_targets": allowed_targets
            if allowed_targets is not None
            else ["127.0.0.1", "juice.lab.test", "*.lab.test", "10.10.0.0/24"],
            "excluded_targets": excluded_targets or [],
            "allowed_ports": allowed_ports,
            "allowed_tools": ["run_nmap"],
            "max_rate_rps": max_rate_rps,
            "passive_first": False,
            "no_destructive_actions": True,
            "allow_private_ips": True,
            "approval": {"required_for_opsec": ["LOUD"], "ttl_seconds": 900},
        }
    )

    loaded, load_issues = load_manifest_file(cfg_dir / "tools.jsonl")
    assert load_issues == []
    valid, val_issues = validate_loaded_tools(loaded, policies, adapters=ADAPTERS)
    assert val_issues == []

    registry = Registry(valid, [])
    rec = RecordingExecutor()
    store = StateStore(storage_dir / "state" / "state.db")
    audit = AuditLogger(storage_dir / "audit_logs" / "audit.jsonl")
    artifacts = ArtifactManager(storage_dir, policies)

    svc = ExecutionService(
        registry=registry,
        executors={"docker": rec},
        scope_loader=lambda: scope,
        policies_loader=lambda: policies,
        state_store=store,
        audit=audit,
        artifacts=artifacts,
        normalizer=ResultNormalizer(),
        resolver=_offline_resolver,
        mock_mode=False,
    )
    return svc, rec, store, scope


def test_shipped_nmap_manifest_matches_contract() -> None:
    policies = Policies.model_validate_json(
        (SHIPPED_CONFIG / "policies.json").read_text(encoding="utf-8")
    )
    loaded, load_issues = load_manifest_file(SHIPPED_CONFIG / "tools.jsonl")
    valid, val_issues = validate_loaded_tools(loaded, policies, adapters=ADAPTERS)

    assert load_issues == []
    assert val_issues == []
    assert [t.manifest.name for t in valid] == ["run_nmap", "run_curl"]

    m = valid[0].manifest
    assert m.image == "neuropwn/nmap:7.95-r1"
    assert m.entrypoint == "nmap"
    assert m.default_profile == "quick"
    assert set(m.profiles or {}) == {"quick", "basic", "full_tcp"}
    assert m.image_build == "docker/images/nmap"
    assert m.capabilities == []


def test_nmap_argv_per_profile_for_hostname_pin_ip_and_ip(tmp_path: Path) -> None:
    svc, rec, store, scope = _build_nmap_service(tmp_path, max_rate_rps=7)
    try:
        # 1. Hostname with pin_ip on quick profile
        r_host = svc.execute("run_nmap", {"target": "juice.lab.test", "profile": "quick"})
        assert r_host.status == Status.SUCCESS
        assert rec.calls[-1].argv == [
            "-sT",
            "-Pn",
            "--open",
            "--top-ports",
            "100",
            "-T3",
            "--max-rate",
            "7",
            "-oX",
            "-",
            "10.10.0.5",
        ]

        # 2. Direct IP on basic with custom unsorted port list -> sorted & normalized
        r_basic = svc.execute(
            "run_nmap",
            {"target": "127.0.0.1", "profile": "basic", "ports": "443,80,80"},
        )
        assert r_basic.status == Status.SUCCESS
        assert rec.calls[-1].argv == [
            "-sT",
            "-sV",
            "-Pn",
            "--open",
            "-p",
            "80,443",
            "-T3",
            "--max-rate",
            "7",
            "-oX",
            "-",
            "127.0.0.1",
        ]

        # 3. full_tcp requires approval first, then executes once approved
        r_full_req = svc.execute("run_nmap", {"target": "juice.lab.test", "profile": "full_tcp"})
        assert r_full_req.status == Status.APPROVAL_REQUIRED
        assert r_full_req.error is not None
        assert r_full_req.error.code == ErrorCode.APPROVAL_REQUIRED
        assert r_full_req.approval is not None
        assert len(rec.calls) == 2

        mgr = ApprovalManager(store, scope)
        mgr.approve(r_full_req.approval.approval_id, decided_by="tester")

        r_full_ok = svc.execute("run_nmap", {"target": "juice.lab.test", "profile": "full_tcp"})
        assert r_full_ok.status == Status.SUCCESS
        assert r_full_ok.metadata.opsec.value == "LOUD"
        assert rec.calls[-1].argv == [
            "-sT",
            "-sV",
            "-Pn",
            "--open",
            "-p-",
            "-T3",
            "--max-rate",
            "7",
            "-oX",
            "-",
            "10.10.0.5",
        ]
        fp = compute_fp("lab-001", "run_nmap", {"profile": "full_tcp", "target": "juice.lab.test"})
        assert len(fp) == 64
    finally:
        store.close()


@pytest.mark.parametrize(
    ("args", "expected_code"),
    [
        ({"target": "127.0.0.1", "profile": "quick", "ports": "80"}, ErrorCode.INVALID_INPUT),
        ({"target": "-sV"}, ErrorCode.INVALID_INPUT),
        ({"target": "127.0.0.1:80"}, ErrorCode.INVALID_INPUT),
        ({"target": "http://127.0.0.1"}, ErrorCode.INVALID_INPUT),
        ({"target": "10.10.0.0/24"}, ErrorCode.INVALID_INPUT),
    ],
)
def test_nmap_invalid_inputs_and_target_injections_rejected(
    tmp_path: Path,
    args: dict[str, Any],
    expected_code: ErrorCode,
) -> None:
    svc, rec, store, _ = _build_nmap_service(tmp_path)
    try:
        res = svc.execute("run_nmap", args)
        assert res.status == Status.INVALID_INPUT
        assert res.error is not None and res.error.code == expected_code
        assert rec.calls == []
    finally:
        store.close()


def test_nmap_allowed_ports_enforcement_and_out_of_scope_refusal(tmp_path: Path) -> None:
    svc, rec, store, _ = _build_nmap_service(tmp_path, allowed_ports=["80", "443"])
    try:
        # quick does not use a port_list input -> POLICY_DENIED when allowed_ports is restricted
        r_quick = svc.execute("run_nmap", {"target": "127.0.0.1", "profile": "quick"})
        assert r_quick.status == Status.DENIED
        assert r_quick.error is not None and r_quick.error.code == ErrorCode.POLICY_DENIED
        assert rec.calls == []

        # basic with allowed ports -> succeeds
        r_basic_ok = svc.execute(
            "run_nmap",
            {"target": "127.0.0.1", "profile": "basic", "ports": "80,443"},
        )
        assert r_basic_ok.status == Status.SUCCESS
        assert len(rec.calls) == 1

        # basic with port outside allowed_ports -> PORT_DENIED
        r_basic_bad = svc.execute(
            "run_nmap",
            {"target": "127.0.0.1", "profile": "basic", "ports": "22,80"},
        )
        assert r_basic_bad.status == Status.DENIED
        assert r_basic_bad.error is not None and r_basic_bad.error.code == ErrorCode.PORT_DENIED
        assert len(rec.calls) == 1

        # Out-of-scope target never reaches executor
        r_oos = svc.execute(
            "run_nmap",
            {"target": "8.8.8.8", "profile": "basic", "ports": "80"},
        )
        assert r_oos.status == Status.DENIED
        assert r_oos.error is not None and r_oos.error.code == ErrorCode.SCOPE_DENIED
        assert len(rec.calls) == 1
    finally:
        store.close()
