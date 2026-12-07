"""End-to-end fake-Docker and live-Docker tests for run_curl (S5 / Amendment A8)."""

from __future__ import annotations

import ipaddress
import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

from mcp_server.core.artifact_manager import ArtifactManager
from mcp_server.core.audit_logger import AuditLogger
from mcp_server.core.docker_runner import DockerExecutor, DockerRunner
from mcp_server.core.errors import ErrorCode, Status
from mcp_server.core.execution_service import ExecutionService
from mcp_server.core.manifest_loader import load_manifest_file
from mcp_server.core.manifest_validator import validate_loaded_tools
from mcp_server.core.models import (
    CurlData,
    ExecutionJob,
    ExecutorOutput,
    Policies,
    ScopeConfig,
)
from mcp_server.core.registry import Registry
from mcp_server.core.result_normalizer import ResultNormalizer
from mcp_server.core.state_store import StateStore

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
CONFIG_DIR = REPO_ROOT / "mcp_server" / "config"
SCHEMAS_DIR = REPO_ROOT / "mcp_server" / "schemas"
CURL_FIXTURES = Path(__file__).resolve().parent / "fixtures" / "curl"
LEGACY_SCOPE_PATH = Path(__file__).resolve().parent / "fixtures" / "scope_legacy.json"


def _policies() -> Policies:
    raw = json.loads((CONFIG_DIR / "policies.json").read_text(encoding="utf-8"))
    raw["dedup"] = {"enabled": False, "window_seconds": 0}
    return Policies.model_validate(raw)


def _offline_resolver(host: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    if host in {"localhost", "127.0.0.1"}:
        return [ipaddress.ip_address("127.0.0.1")]
    return [ipaddress.ip_address("93.184.216.34")]


class _FakeDockerExecutor:
    def __init__(self, handler: Any) -> None:
        self._handler = handler

    def run(self, job: ExecutionJob) -> ExecutorOutput:
        return self._handler(job)


def test_run_curl_e2e_fake_docker_success_errors_truncation_and_audit_redaction(
    tmp_path: Path,
) -> None:
    """Fake Docker runner proves schema conformance, failures, truncation, and secret redaction."""
    result_schema = json.loads((SCHEMAS_DIR / "execution_result.json").read_text(encoding="utf-8"))
    validator = Draft202012Validator(result_schema)
    policies = _policies()

    loaded, load_issues = load_manifest_file(CONFIG_DIR / "tools.jsonl")
    assert not load_issues
    valid, val_issues = validate_loaded_tools(loaded, policies)
    assert not val_issues
    registry = Registry(valid)

    raw_scope = json.loads(LEGACY_SCOPE_PATH.read_text(encoding="utf-8"))
    raw_scope["allowed_tools"] = ["run_curl"]
    raw_scope["allow_private_ips"] = True
    scope = ScopeConfig.model_validate(raw_scope)

    mode = ["ok"]

    def _handler(_job: ExecutionJob) -> ExecutorOutput:
        if mode[0] == "ok":
            return ExecutorOutput(
                stdout=(CURL_FIXTURES / "200_json.txt").read_text(encoding="utf-8"),
                stderr="",
                exit_code=0,
                duration_ms=15,
            )
        if mode[0] == "nonzero":
            return ExecutorOutput(
                stdout="",
                stderr="curl: (7) Failed to connect",
                exit_code=7,
                duration_ms=12,
            )
        if mode[0] == "timeout":
            return ExecutorOutput(
                stdout="",
                stderr="",
                exit_code=124,
                timed_out=True,
                duration_ms=30000,
            )
        if mode[0] == "bad_parse":
            return ExecutorOutput(
                stdout=(CURL_FIXTURES / "non_http.txt").read_text(encoding="utf-8"),
                stderr="",
                exit_code=0,
                duration_ms=8,
            )
        if mode[0] == "truncated":
            big = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" + ("X" * 25000)
            return ExecutorOutput(
                stdout=big,
                stderr="",
                exit_code=0,
                truncated=True,
                duration_ms=20,
            )
        return ExecutorOutput(stdout="", stderr="", exit_code=1, duration_ms=1)

    storage = tmp_path / "storage"
    store = StateStore(storage / "state.db", clock=lambda: datetime(2026, 12, 6, 12, 0, tzinfo=UTC))
    svc = ExecutionService(
        registry=registry,
        executors={"docker": _FakeDockerExecutor(_handler)},
        scope_loader=lambda: scope,
        policies_loader=lambda: policies,
        state_store=store,
        audit=AuditLogger(storage / "audit.jsonl"),
        artifacts=ArtifactManager(storage, policies),
        normalizer=ResultNormalizer(),
        resolver=_offline_resolver,
        mock_mode=False,
    )
    try:
        # 1. Success with secret header -> validates against CurlData + execution_result.json
        mode[0] = "ok"
        r_ok = svc.execute(
            "run_curl",
            {
                "url": "http://127.0.0.1:3000/api/test",
                "method": "GET",
                "headers": {
                    "Authorization": "Bearer super_secret_bearer_999",
                    "X-API-Key": "secret_api_key_888",
                    "Accept": "application/json",
                },
            },
        )
        assert r_ok.status == Status.SUCCESS
        assert r_ok.evidence_file is not None
        assert (storage / r_ok.evidence_file).is_file()
        assert r_ok.data is not None
        CurlData.model_validate(r_ok.data)
        errs = list(validator.iter_errors(r_ok.model_dump(mode="json")))
        assert not errs, [e.message for e in errs]

        # Audit record MUST NOT contain header secrets
        audit_text = (storage / "audit.jsonl").read_text(encoding="utf-8")
        assert "super_secret_bearer_999" not in audit_text
        assert "secret_api_key_888" not in audit_text
        assert "[REDACTED]" in audit_text

        # 2. Non-zero exit -> tool_failed / TOOL_FAILED
        mode[0] = "nonzero"
        r_nz = svc.execute("run_curl", {"url": "http://127.0.0.1:3000/", "method": "GET"})
        assert r_nz.status == Status.TOOL_FAILED
        assert r_nz.error is not None and r_nz.error.code == ErrorCode.TOOL_FAILED
        assert r_nz.evidence_file is not None and (storage / r_nz.evidence_file).is_file()
        assert not list(validator.iter_errors(r_nz.model_dump(mode="json")))

        # 3. Timeout -> timeout / TIMEOUT
        mode[0] = "timeout"
        r_to = svc.execute("run_curl", {"url": "http://127.0.0.1:3000/", "method": "GET"})
        assert r_to.status == Status.TIMEOUT
        assert r_to.error is not None and r_to.error.code == ErrorCode.TIMEOUT
        assert r_to.evidence_file is not None and (storage / r_to.evidence_file).is_file()
        assert not list(validator.iter_errors(r_to.model_dump(mode="json")))

        # 4. Parse failure -> tool_failed / PARSE_FAILED with stdout stored
        mode[0] = "bad_parse"
        r_pf = svc.execute("run_curl", {"url": "http://127.0.0.1:3000/", "method": "GET"})
        assert r_pf.status == Status.TOOL_FAILED
        assert r_pf.error is not None and r_pf.error.code == ErrorCode.PARSE_FAILED
        assert r_pf.evidence_file is not None and (storage / r_pf.evidence_file).is_file()
        assert not list(validator.iter_errors(r_pf.model_dump(mode="json")))

        # 5. Truncation -> metadata.truncated=True and data.body_truncated=True
        mode[0] = "truncated"
        r_tr = svc.execute("run_curl", {"url": "http://127.0.0.1:3000/", "method": "GET"})
        assert r_tr.status == Status.SUCCESS
        assert r_tr.metadata.truncated is True
        assert r_tr.data is not None and r_tr.data["body_truncated"] is True
        assert not list(validator.iter_errors(r_tr.model_dump(mode="json")))
    finally:
        store.close()


@pytest.mark.docker
@pytest.mark.live
def test_live_run_curl_get_local_lab(tmp_path: Path) -> None:
    """Live Docker test: run_curl GET against local lab returns 200 and writes evidence_file."""
    assert os.getenv("NEUROPWN_LIVE_TESTS") == "1"
    lab_host = os.getenv("NEUROPWN_LAB_HOST", "").strip()
    lab_port = os.getenv("NEUROPWN_LAB_PORT", "").strip()
    if not lab_host or not lab_port:
        pytest.fail("Set NEUROPWN_LAB_HOST and NEUROPWN_LAB_PORT to run live curl lab test.")

    policies = _policies()
    loaded, load_issues = load_manifest_file(CONFIG_DIR / "tools.jsonl")
    assert not load_issues
    valid, val_issues = validate_loaded_tools(loaded, policies)
    assert not val_issues
    registry = Registry(valid)

    raw_scope = json.loads(LEGACY_SCOPE_PATH.read_text(encoding="utf-8"))
    raw_scope["allowed_targets"] = [lab_host]
    raw_scope["allowed_tools"] = ["run_curl"]
    raw_scope["allow_private_ips"] = True
    scope = ScopeConfig.model_validate(raw_scope)

    storage = tmp_path / "storage"
    artifacts = ArtifactManager(storage, policies)
    runner = DockerRunner(lambda: policies)
    store = StateStore(storage / "state.db")
    svc = ExecutionService(
        registry=registry,
        executors={"docker": DockerExecutor(runner, artifacts)},
        scope_loader=lambda: scope,
        policies_loader=lambda: policies,
        state_store=store,
        audit=AuditLogger(storage / "audit.jsonl"),
        artifacts=artifacts,
        normalizer=ResultNormalizer(),
        mock_mode=False,
    )
    try:
        res = svc.execute(
            "run_curl",
            {"url": f"http://{lab_host}:{lab_port}/", "method": "GET"},
        )
        assert res.status == Status.SUCCESS, f"Live curl failed: {res.error}"
        assert res.data is not None and res.data["status_code"] == 200
        assert res.evidence_file is not None
        assert (storage / res.evidence_file).is_file()
        result_schema = json.loads(
            (SCHEMAS_DIR / "execution_result.json").read_text(encoding="utf-8")
        )
        validator = Draft202012Validator(result_schema)
        assert not list(validator.iter_errors(res.model_dump(mode="json")))
    finally:
        store.close()
