"""Contract validation, schema-sync, and negative tests for P01."""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path

import pytest
from pydantic import ValidationError

from mcp_server.core.errors import STATUS_FOR_CODE, ErrorCode, Status
from mcp_server.core.models import (
    ApprovalInfo,
    ApprovalState,
    Artifact,
    AuditRecord,
    ErrorInfo,
    ExecutionJob,
    ExecutionRequest,
    ExecutionResult,
    ExecutorOutput,
    Limits,
    OpsecLevel,
    Policies,
    ResultMetadata,
    ScopeConfig,
    ToolKind,
    ToolManifest,
    load_scope,
)
from scripts.export_schemas import SCHEMAS_DIR, render_schemas

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
CONFIG_DIR = REPO_ROOT / "mcp_server" / "config"
LEGACY_SCOPE_PATH = REPO_ROOT / "mcp_server" / "tests" / "fixtures" / "scope_legacy.json"


def _load_first_manifest() -> dict:
    lines = [
        line.strip()
        for line in (CONFIG_DIR / "tools.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    assert len(lines) >= 1
    return json.loads(lines[0])


def _load_scope_example() -> dict:
    return json.loads(LEGACY_SCOPE_PATH.read_text(encoding="utf-8"))


def _load_policies() -> dict:
    return json.loads((CONFIG_DIR / "policies.json").read_text(encoding="utf-8"))


def _valid_docker_manifest() -> dict:
    return {
        "schema_version": 1,
        "name": "sample_tool",
        "description": "Valid sample docker tool for contract unit testing.",
        "kind": "docker",
        "enabled": True,
        "opsec": "QUIET",
        "approval": "none",
        "destructive": False,
        "image": "neuropwn/sample:1.0",
        "entrypoint": "sample",
        "inputs": [
            {
                "name": "target",
                "type": "target",
                "description": "Authorized target",
                "required": True,
            }
        ],
        "argv": ["-t", {"input": "target"}],
        "output": {"mode": "stdout", "format": "json", "parser": "json"},
    }


def _valid_result_dict(**overrides: object) -> dict:
    ev_path = "evidence/lab-001/exec-20260105T101500Z-1a2b3c4d/stdout.txt"
    base = {
        "execution_id": "exec-20260105T101500Z-1a2b3c4d",
        "engagement_id": "lab-001",
        "tool": "run_nmap",
        "status": "success",
        "success": True,
        "data": {"hosts": [], "summary": {"hosts_up": 0, "open_ports": 0}},
        "error": None,
        "approval": None,
        "deduplicated_from": None,
        "evidence_file": ev_path,
        "artifacts": [
            {
                "kind": "stdout",
                "path": ev_path,
                "sha256": "a" * 64,
                "bytes": 42,
            }
        ],
        "metadata": {
            "duration_ms": 1200,
            "opsec": "MODERATE",
            "profile": "quick",
            "image": "neuropwn/nmap:7.95-r1",
            "truncated": False,
            "mock": False,
            "manifest_hash": "b" * 64,
            "started_at": "2026-01-05T10:15:00Z",
            "untrusted_output": True,
        },
    }
    base.update(overrides)
    return base


def test_committed_configs_validate() -> None:
    """Committed tools.jsonl, scope.example.json, and policies.json must validate."""
    manifest = ToolManifest.model_validate(_load_first_manifest())
    assert manifest.name == "run_nmap"
    assert manifest.kind == ToolKind.DOCKER
    assert manifest.profiles is not None
    assert "quick" in manifest.profiles

    scope = load_scope(CONFIG_DIR / "scope.example.json")
    assert scope.engagement_id == "neuropwn-local-lab"

    policies = Policies.model_validate(_load_policies())
    assert policies.docker.network_mode == "bridge"


def test_status_and_error_code_counts_and_mapping() -> None:
    """MASTER 5.8 defines exactly 9 statuses and 21 mapped error codes."""
    assert len(Status) == 9
    assert len(ErrorCode) == 21
    assert set(STATUS_FOR_CODE.keys()) == set(ErrorCode)


def test_execution_result_json_round_trip() -> None:
    """ExecutionResult survives JSON serialization and deserialization intact."""
    result = ExecutionResult.model_validate(_valid_result_dict())
    raw_json = result.model_dump_json()
    restored = ExecutionResult.model_validate_json(raw_json)
    assert restored == result


def test_supporting_internal_contracts_validate() -> None:
    """ExecutionRequest, AuditRecord, ExecutionJob, and ExecutorOutput validate."""
    req = ExecutionRequest(
        execution_id="exec-20260105T101500Z-1a2b3c4d",
        engagement_id="lab-001",
        tool="run_nmap",
        kind=ToolKind.DOCKER,
        inputs={"target": "127.0.0.1", "profile": "quick"},
        fingerprint="c" * 64,
        requested_at="2026-01-05T10:15:00Z",
        caller="mcp",
    )
    audit = AuditRecord(
        ts="2026-01-05T10:15:01Z",
        execution_id=req.execution_id,
        engagement_id=req.engagement_id,
        tool=req.tool,
        kind=req.kind,
        caller=req.caller,
        inputs=req.inputs,
        fingerprint=req.fingerprint,
        status=Status.SUCCESS,
        error_code=None,
        opsec=OpsecLevel.MODERATE,
        profile="quick",
        image="neuropwn/nmap:7.95-r1",
        manifest_hash="d" * 64,
        resolved_ips=["127.0.0.1"],
        duration_ms=100,
        mock=True,
    )
    manifest = ToolManifest.model_validate(_valid_docker_manifest())
    job = ExecutionJob(
        execution_id=req.execution_id,
        engagement_id=req.engagement_id,
        manifest=manifest,
        profile=None,
        argv=["-t", "127.0.0.1"],
        inputs={"target": "127.0.0.1"},
        limits=Limits(timeout_s=60),
        out_dir=None,
        rate=5,
    )
    out = ExecutorOutput(stdout="{}", duration_ms=15)
    assert audit.status == Status.SUCCESS
    assert job.rate == 5
    assert out.exit_code == 0

    approval_res = ExecutionResult(
        execution_id="exec-20260105T101500Z-1a2b3c4d",
        engagement_id="lab-001",
        tool="run_nmap",
        status=Status.APPROVAL_REQUIRED,
        success=False,
        data=None,
        error=ErrorInfo(code=ErrorCode.APPROVAL_REQUIRED, message="Human approval needed"),
        approval=ApprovalInfo(
            approval_id="appr-1234abcd",
            state=ApprovalState.PENDING,
            expires_at="2026-01-05T10:30:00Z",
        ),
        evidence_file=None,
        artifacts=[],
        metadata=ResultMetadata(
            duration_ms=1,
            opsec=OpsecLevel.LOUD,
            manifest_hash="b" * 64,
            started_at="2026-01-05T10:15:00Z",
        ),
    )
    assert approval_res.approval is not None
    assert Artifact(
        kind="stdout",
        path="evidence/lab-001/exec-20260105T101500Z-1a2b3c4d/stdout.txt",
        sha256="e" * 64,
        bytes=0,
    ).bytes == 0


def test_generated_schemas_match_disk() -> None:
    """Committed generated schema (tool_manifest.json) must match model."""
    expected = render_schemas()
    assert list(expected.keys()) == ["tool_manifest.json"]
    for filename, expected_text in expected.items():
        disk_path = SCHEMAS_DIR / filename
        assert disk_path.exists(), (
            f"Missing schema {disk_path}; run scripts/export_schemas.py"
        )
        actual_text = disk_path.read_text(encoding="utf-8")
        assert actual_text == expected_text, (
            f"Schema {filename} is out of date; run scripts/export_schemas.py"
        )


def test_authored_contract_files_exist_and_are_valid_json() -> None:
    """The three hand-authored contract JSON files exist and parse as JSON objects."""
    for filename in ("execution_request.json", "execution_result.json", "examples.json"):
        disk_path = SCHEMAS_DIR / filename
        assert disk_path.exists(), f"Missing authored contract file: {disk_path}"
        parsed = json.loads(disk_path.read_text(encoding="utf-8"))
        assert isinstance(parsed, dict) and len(parsed) > 0


# --- 20 Required Negative Contract Cases (P01) ---


def test_negative_1_unknown_field() -> None:
    data = _valid_docker_manifest()
    data["unexpected_extra"] = True
    with pytest.raises(ValidationError):
        ToolManifest.model_validate(data)


def test_negative_2_bad_tool_name() -> None:
    data = _valid_docker_manifest()
    data["name"] = "Bad-Tool"
    with pytest.raises(ValidationError):
        ToolManifest.model_validate(data)


def test_negative_3_latest_image_tag() -> None:
    data = _valid_docker_manifest()
    data["image"] = "neuropwn/nmap:latest"
    with pytest.raises(ValidationError):
        ToolManifest.model_validate(data)


def test_negative_4_missing_image_tag() -> None:
    data = _valid_docker_manifest()
    data["image"] = "neuropwn/nmap"
    with pytest.raises(ValidationError):
        ToolManifest.model_validate(data)


def test_negative_5_both_argv_and_profiles() -> None:
    data = _valid_docker_manifest()
    data["profiles"] = {
        "quick": {"description": "Quick profile", "argv": ["-t", {"input": "target"}]}
    }
    data["default_profile"] = "quick"
    with pytest.raises(ValidationError):
        ToolManifest.model_validate(data)


def test_negative_6_schema_version_2() -> None:
    data = _valid_docker_manifest()
    data["schema_version"] = 2
    with pytest.raises(ValidationError):
        ToolManifest.model_validate(data)


def test_negative_7_input_name_profile() -> None:
    data = _valid_docker_manifest()
    data["inputs"].append(
        {"name": "profile", "type": "text", "description": "Forbidden input name"}
    )
    with pytest.raises(ValidationError):
        ToolManifest.model_validate(data)


def test_negative_8_int_without_min_max() -> None:
    data = _valid_docker_manifest()
    data["inputs"].append(
        {"name": "threads", "type": "int", "description": "Missing min/max"}
    )
    with pytest.raises(ValidationError):
        ToolManifest.model_validate(data)


def test_negative_9_enum_without_values() -> None:
    data = _valid_docker_manifest()
    data["inputs"].append(
        {"name": "mode", "type": "enum", "description": "Missing enum values"}
    )
    with pytest.raises(ValidationError):
        ToolManifest.model_validate(data)


def test_negative_10_engagement_id_with_path_traversal() -> None:
    scope = _load_scope_example()
    scope["engagement_id"] = "../etc"
    with pytest.raises(ValidationError):
        ScopeConfig.model_validate(scope)


def test_negative_11_token_input_as_int() -> None:
    data = _valid_docker_manifest()
    data["argv"] = [{"input": 5}]
    with pytest.raises(ValidationError):
        ToolManifest.model_validate(data)


def test_negative_12_token_with_two_keys() -> None:
    data = _valid_docker_manifest()
    data["argv"] = [{"input": "target", "rate": True}]
    with pytest.raises(ValidationError):
        ToolManifest.model_validate(data)


def test_negative_13_empty_literal_token() -> None:
    data = _valid_docker_manifest()
    data["argv"] = ["", {"input": "target"}]
    with pytest.raises(ValidationError):
        ToolManifest.model_validate(data)


def test_negative_14_output_mode_file_without_file_name() -> None:
    data = _valid_docker_manifest()
    data["output"] = {"mode": "file", "format": "json", "parser": "json"}
    with pytest.raises(ValidationError):
        ToolManifest.model_validate(data)


def test_negative_15_middle_wildcard_in_allowed_target() -> None:
    scope = _load_scope_example()
    scope["allowed_targets"] = ["a.*.example.com"]
    with pytest.raises(ValidationError):
        ScopeConfig.model_validate(scope)


def test_negative_16_negative_max_rate_rps() -> None:
    scope = _load_scope_example()
    scope["max_rate_rps"] = -5
    with pytest.raises(ValidationError):
        ScopeConfig.model_validate(scope)


def test_negative_17_invalid_docker_network_mode() -> None:
    policies = copy.deepcopy(_load_policies())
    policies["docker"]["network_mode"] = "container:x"
    with pytest.raises(ValidationError):
        Policies.model_validate(policies)


def test_negative_18_bad_execution_id_format() -> None:
    res = _valid_result_dict(execution_id="exec-bad")
    with pytest.raises(ValidationError):
        ExecutionResult.model_validate(res)


def test_negative_19_status_not_in_enum() -> None:
    res = _valid_result_dict(status="unknown_status")
    with pytest.raises(ValidationError):
        ExecutionResult.model_validate(res)


def test_negative_20_error_present_with_success_true() -> None:
    res = _valid_result_dict(
        success=True,
        error={"code": "INTERNAL_ERROR", "message": "Should fail", "retryable": False},
    )
    with pytest.raises(ValidationError):
        ExecutionResult.model_validate(res)


@pytest.mark.live
def test_live_marker_is_skipped_by_default() -> None:
    """Smoke check verifying live marker hook skips unless NEUROPWN_LIVE_TESTS=1.

    The conftest hook skips this item when the variable is unset. When live tests
    are explicitly enabled the hook is intentionally disabled, so this test must
    pass instead of failing on the deliberate assertion below.
    """
    if os.getenv("NEUROPWN_LIVE_TESTS") == "1":
        return
    raise AssertionError("Live marker test should have been skipped")
