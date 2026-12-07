"""Tests verifying every pipeline error includes a clear, safe, actionable reason."""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path

from mcp_server.core.artifact_manager import ArtifactManager
from mcp_server.core.audit_logger import AuditLogger
from mcp_server.core.errors import ErrorCode, Status
from mcp_server.core.execution_service import ExecutionService
from mcp_server.core.manifest_loader import load_manifest_file
from mcp_server.core.manifest_validator import validate_loaded_tools
from mcp_server.core.models import (
    ExecutionJob,
    ExecutorOutput,
    Policies,
    ScopeConfig,
    ScopeConfigError,
)
from mcp_server.core.registry import Registry
from mcp_server.core.result_normalizer import ResultNormalizer
from mcp_server.core.state_store import StateStore
from mcp_server.integrations import ADAPTERS

REPO_ROOT = Path(__file__).resolve().parents[2]
CONFIG_DIR = REPO_ROOT / "mcp_server" / "config"


def _setup(tmp_path: Path, scope: ScopeConfig | None = None, scope_loader: object = None):
    raw_pol = json.loads((CONFIG_DIR / "policies.json").read_text(encoding="utf-8"))
    raw_pol["dedup"] = {"enabled": False, "window_seconds": 0}
    policies = Policies.model_validate(raw_pol)
    loaded, _ = load_manifest_file(CONFIG_DIR / "tools.jsonl")
    valid, _ = validate_loaded_tools(loaded, policies, adapters=ADAPTERS)
    registry = Registry(valid)

    default_scope = ScopeConfig.model_validate(
        {
            "schema_version": 1,
            "engagement_id": "err-test",
            "allowed_targets": ["example.com", "127.0.0.1"],
            "excluded_targets": ["blocked.example.com"],
            "allowed_ports": ["80", "443", "3000"],
            "allowed_tools": ["run_nmap", "run_curl"],
            "max_rate_rps": 5,
            "passive_first": False,
            "no_destructive_actions": True,
            "allow_private_ips": False,
            "blocked_http_methods_without_approval": ["PUT", "DELETE", "PATCH"],
            "approval": {"required_for_opsec": ["LOUD"], "ttl_seconds": 600},
        }
    )
    sc = scope or default_scope
    storage = tmp_path / "storage"
    store = StateStore(storage / "state.db")

    class _FakeExec:
        def __init__(self) -> None:
            self.exit_code = 7
            self.timed_out = False

        def run(self, _job: ExecutionJob) -> ExecutorOutput:
            return ExecutorOutput(
                stdout="",
                stderr="",
                exit_code=self.exit_code,
                timed_out=self.timed_out,
                duration_ms=10,
            )

    fake_exec = _FakeExec()
    svc = ExecutionService(
        registry=registry,
        executors={"docker": fake_exec},
        scope_loader=scope_loader or (lambda: sc),  # type: ignore[arg-type]
        policies_loader=lambda: policies,
        state_store=store,
        audit=AuditLogger(storage / "audit.jsonl"),
        artifacts=ArtifactManager(storage, policies),
        normalizer=ResultNormalizer(),
        resolver=lambda h: (
            [ipaddress.ip_address("10.0.0.5")]
            if h == "example.com"
            else [ipaddress.ip_address("203.0.113.10")]
        ),
        mock_mode=False,
    )
    return svc, fake_exec, store


def test_error_messages_contain_specific_reasons(tmp_path: Path) -> None:
    svc, fake_exec, store = _setup(tmp_path)
    try:
        # 1. UNKNOWN_TOOL lists enabled registered tools
        r_unk = svc.execute("run_nonexistent", {})
        assert r_unk.error is not None and r_unk.error.code == ErrorCode.UNKNOWN_TOOL
        assert "run_nmap" in r_unk.error.message and "run_curl" in r_unk.error.message

        # 2. SCOPE_DENIED names the offending IP / hostname and reason
        r_ip = svc.execute("run_nmap", {"target": "192.168.1.1", "profile": "basic", "ports": "80"})
        assert r_ip.error is not None and r_ip.error.code == ErrorCode.SCOPE_DENIED
        assert "192.168.1.1" in r_ip.error.message
        assert "allowed_targets" in r_ip.error.message

        r_priv = svc.execute(
            "run_nmap", {"target": "example.com", "profile": "basic", "ports": "80"}
        )
        assert r_priv.error is not None and r_priv.error.code == ErrorCode.SCOPE_DENIED
        assert "10.0.0.5" in r_priv.error.message
        assert "allow_private_ips" in r_priv.error.message

        # 3. PORT_DENIED names the offending port
        r_port = svc.execute(
            "run_nmap", {"target": "127.0.0.1", "profile": "basic", "ports": "8080"}
        )
        assert r_port.error is not None and r_port.error.code == ErrorCode.PORT_DENIED
        assert "8080" in r_port.error.message

        # 4. APPROVAL_REQUIRED explains WHY approval is needed (OPSEC LOUD vs HTTP method)
        r_post = svc.execute("run_curl", {"url": "http://127.0.0.1:3000/api", "method": "POST"})
        assert r_post.status == Status.APPROVAL_REQUIRED and r_post.error is not None
        assert "POST" in r_post.error.message
        assert "scripts/approve.py approve" in r_post.error.message

        # 5. TOOL_FAILED for run_curl explains curl exit code 7 even when stderr is empty
        r_fail = svc.execute("run_curl", {"url": "http://127.0.0.1:3000/", "method": "GET"})
        assert r_fail.status == Status.TOOL_FAILED and r_fail.error is not None
        assert "failed to connect" in r_fail.error.message

        # 6. TIMEOUT includes the timeout duration
        fake_exec.timed_out = True
        r_to = svc.execute("run_curl", {"url": "http://127.0.0.1:3000/", "method": "GET"})
        assert r_to.status == Status.TIMEOUT and r_to.error is not None
        assert "30s" in r_to.error.message
    finally:
        store.close()


def test_scope_config_error_includes_schema_reason_without_host_paths(tmp_path: Path) -> None:
    def _bad_scope():
        raise ScopeConfigError(
            r"Team scope file C:\secret\dir\scope.json is missing required key 'engagement'."
        )

    svc, _fe, store = _setup(tmp_path, scope_loader=_bad_scope)
    try:
        res = svc.execute("run_curl", {"url": "http://127.0.0.1:3000/", "method": "GET"})
        assert res.error is not None and res.error.code == ErrorCode.SCOPE_CONFIG_ERROR
        assert "missing required key 'engagement'" in res.error.message
        assert r"C:\secret" not in res.error.message
    finally:
        store.close()
