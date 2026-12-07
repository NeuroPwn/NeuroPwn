"""Tests for S4 validators V17-V19, profile_alias checks, and network='none' offline tools."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from mcp_server.core.artifact_manager import ArtifactManager
from mcp_server.core.audit_logger import AuditLogger
from mcp_server.core.errors import ErrorCode, Status
from mcp_server.core.execution_service import ExecutionService
from mcp_server.core.manifest_loader import LoadedTool
from mcp_server.core.manifest_validator import validate_tool
from mcp_server.core.models import (
    ExecutionJob,
    ExecutorOutput,
    Policies,
    ScopeConfig,
    ToolManifest,
)
from mcp_server.core.registry import Registry
from mcp_server.core.result_normalizer import ResultNormalizer
from mcp_server.core.state_store import StateStore

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
CONFIG_DIR = REPO_ROOT / "mcp_server" / "config"
LEGACY_SCOPE_PATH = REPO_ROOT / "mcp_server" / "tests" / "fixtures" / "scope_legacy.json"


def _policies() -> Policies:
    return Policies.model_validate(
        json.loads((CONFIG_DIR / "policies.json").read_text(encoding="utf-8"))
    )


def _loaded(manifest_dict: dict[str, Any], line_no: int = 7) -> LoadedTool:
    manifest = ToolManifest.model_validate(manifest_dict)
    raw = json.dumps(manifest_dict, sort_keys=True)
    return LoadedTool(
        manifest=manifest,
        line_no=line_no,
        raw_canonical_json=raw,
        manifest_hash="a" * 64,
    )


def _base_docker(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "schema_version": 1,
        "name": "sample_new_tool",
        "description": "Test-only tool for S4 manifest validator rules V17-V19.",
        "kind": "docker",
        "opsec": "QUIET",
        "image": "neuropwn/sample:1.0",
        "entrypoint": "sample",
        "inputs": [
            {"name": "target", "type": "target", "description": "Host", "required": True},
        ],
        "argv": [{"input": "target"}],
        "output": {"mode": "stdout", "format": "text", "parser": "text"},
    }
    base.update(overrides)
    return base


def test_v17_body_must_follow_dash_flag_and_flags_must_start_with_dash() -> None:
    policies = _policies()

    # 1. Body without preceding literal flag -> V17
    m_bare_body = _loaded(
        _base_docker(
            inputs=[
                {"name": "target", "type": "target", "description": "Host", "required": True},
                {"name": "body", "type": "body", "description": "Body"},
            ],
            argv=[{"input": "body"}, {"input": "target"}],
        )
    )
    issues = validate_tool(m_bare_body, policies)
    assert any("V17" in iss.message and "line 7" in iss.message for iss in issues)

    # 2. Body preceded by non-dash literal -> V17
    m_nodash_body = _loaded(
        _base_docker(
            inputs=[
                {"name": "target", "type": "target", "description": "Host", "required": True},
                {"name": "body", "type": "body", "description": "Body"},
            ],
            argv=["data", {"input": "body"}, {"input": "target"}],
        )
    )
    assert any("V17" in iss.message for iss in validate_tool(m_nodash_body, policies))

    # 3. Body inside when.then without preceding dash literal -> V17
    m_when_body = _loaded(
        _base_docker(
            inputs=[
                {"name": "target", "type": "target", "description": "Host", "required": True},
                {"name": "body", "type": "body", "description": "Body"},
            ],
            argv=[{"when": "body", "then": [{"input": "body"}]}, {"input": "target"}],
        )
    )
    assert any("V17" in iss.message for iss in validate_tool(m_when_body, policies))

    # 4. each/headers flag not starting with '-' -> V17
    m_bad_each_flag = _loaded(
        _base_docker(
            inputs=[
                {"name": "target", "type": "target", "description": "Host", "required": True},
                {
                    "name": "tags",
                    "type": "enum_list",
                    "values": ["a", "b"],
                    "description": "Tags",
                },
            ],
            argv=[{"each": "tags", "flag": "tag"}, {"input": "target"}],
        )
    )
    assert any("V17" in iss.message for iss in validate_tool(m_bad_each_flag, policies))

    m_bad_hdr_flag = _loaded(
        _base_docker(
            inputs=[
                {"name": "target", "type": "target", "description": "Host", "required": True},
                {"name": "headers", "type": "headers", "description": "Headers"},
            ],
            argv=[{"headers": "headers", "flag": "H"}, {"input": "target"}],
        )
    )
    assert any("V17" in iss.message for iss in validate_tool(m_bad_hdr_flag, policies))

    # 5. pin_ip on body -> V17
    m_pin_body = _loaded(
        _base_docker(
            inputs=[
                {"name": "target", "type": "target", "description": "Host", "required": True},
                {"name": "body", "type": "body", "description": "Body"},
            ],
            argv=["--data-raw", {"input": "body", "pin_ip": True}, {"input": "target"}],
        )
    )
    assert any("V17" in iss.message for iss in validate_tool(m_pin_body, policies))


def test_v18_structured_token_type_mismatches() -> None:
    policies = _policies()

    # 1. join on non-enum_list -> V18
    m_join_text = _loaded(
        _base_docker(
            inputs=[
                {"name": "target", "type": "target", "description": "Host", "required": True},
                {"name": "note", "type": "text", "description": "Note"},
            ],
            argv=["-n", {"input": "note", "join": ","}, {"input": "target"}],
        )
    )
    assert any("V18" in iss.message for iss in validate_tool(m_join_text, policies))

    # 2. each on non-enum_list -> V18
    m_each_text = _loaded(
        _base_docker(
            inputs=[
                {"name": "target", "type": "target", "description": "Host", "required": True},
                {"name": "note", "type": "text", "description": "Note"},
            ],
            argv=[{"each": "note", "flag": "-n"}, {"input": "target"}],
        )
    )
    assert any("V18" in iss.message for iss in validate_tool(m_each_text, policies))

    # 3. headers token on non-headers input -> V18
    m_hdr_text = _loaded(
        _base_docker(
            inputs=[
                {"name": "target", "type": "target", "description": "Host", "required": True},
                {"name": "note", "type": "text", "description": "Note"},
            ],
            argv=[{"headers": "note", "flag": "-H"}, {"input": "target"}],
        )
    )
    assert any("V18" in iss.message for iss in validate_tool(m_hdr_text, policies))

    # 4. Plain {"input": ...} on enum_list -> V18
    m_plain_enum_list = _loaded(
        _base_docker(
            inputs=[
                {"name": "target", "type": "target", "description": "Host", "required": True},
                {"name": "sev", "type": "enum_list", "values": ["high"], "description": "Sev"},
            ],
            argv=["-s", {"input": "sev"}, {"input": "target"}],
        )
    )
    assert any("V18" in iss.message for iss in validate_tool(m_plain_enum_list, policies))

    # 5. Plain {"input": ...} on headers -> V18
    m_plain_headers = _loaded(
        _base_docker(
            inputs=[
                {"name": "target", "type": "target", "description": "Host", "required": True},
                {"name": "headers", "type": "headers", "description": "Headers"},
            ],
            argv=["-H", {"input": "headers"}, {"input": "target"}],
        )
    )
    assert any("V18" in iss.message for iss in validate_tool(m_plain_headers, policies))


def test_v19_bool_input_only_allowed_in_when() -> None:
    policies = _policies()

    # Bool used directly in {"input": ...} -> V19
    m_direct_bool = _loaded(
        _base_docker(
            inputs=[
                {"name": "target", "type": "target", "description": "Host", "required": True},
                {"name": "flag", "type": "bool", "description": "Flag"},
            ],
            argv=[{"input": "flag"}, {"input": "target"}],
        )
    )
    assert any("V19" in iss.message for iss in validate_tool(m_direct_bool, policies))

    # Bool inside when.then -> V19
    m_then_bool = _loaded(
        _base_docker(
            inputs=[
                {"name": "target", "type": "target", "description": "Host", "required": True},
                {"name": "flag", "type": "bool", "description": "Flag"},
            ],
            argv=[{"when": "flag", "then": [{"input": "flag"}]}, {"input": "target"}],
        )
    )
    assert any("V19" in iss.message for iss in validate_tool(m_then_bool, policies))

    # Bool ONLY as when condition -> valid (0 issues)
    m_ok_bool = _loaded(
        _base_docker(
            inputs=[
                {"name": "target", "type": "target", "description": "Host", "required": True},
                {"name": "flag", "type": "bool", "description": "Flag"},
            ],
            argv=[{"when": "flag", "then": ["--verbose"]}, {"input": "target"}],
        )
    )
    assert validate_tool(m_ok_bool, policies) == []


def test_profile_alias_manifest_validation_errors() -> None:
    # profile_alias without profiles -> rejected
    with pytest.raises(ValidationError):
        ToolManifest.model_validate(_base_docker(profile_alias="method"))

    # profile_alias colliding with declared input -> rejected
    with pytest.raises(ValidationError):
        ToolManifest.model_validate(
            {
                "schema_version": 1,
                "name": "collide_tool",
                "description": "Test profile_alias collision with declared input name.",
                "kind": "docker",
                "opsec": "QUIET",
                "image": "neuropwn/collide:1.0",
                "entrypoint": "collide",
                "profile_alias": "target",
                "default_profile": "GET",
                "inputs": [
                    {"name": "target", "type": "target", "description": "Host", "required": True}
                ],
                "profiles": {"GET": {"description": "Get profile", "argv": [{"input": "target"}]}},
                "output": {"mode": "stdout", "format": "text", "parser": "text"},
            }
        )


def test_network_none_waives_v12_and_runs_offline_pipeline(tmp_path: Path) -> None:
    """network='none' waives V12, skips scope/passive_first/allowed_ports, still audits/redacts."""
    policies = _policies()

    token_input = [
        {"name": "token", "type": "text", "description": "JWT token", "required": True}
    ]
    # Without network='none', no target/url fails V12
    m_bridge_no_target = _loaded(
        _base_docker(
            name="bad_offline",
            inputs=token_input,
            argv=["--token", {"input": "token"}],
        )
    )
    assert any("V12" in iss.message for iss in validate_tool(m_bridge_no_target, policies))

    # With network='none', V12 is waived -> 0 issues
    m_offline = _loaded(
        _base_docker(
            name="run_jwt_offline",
            opsec="MODERATE",
            network="none",
            inputs=token_input,
            argv=["--token", {"input": "token"}],
        )
    )
    assert validate_tool(m_offline, policies) == []

    # Run full ExecutionService pipeline with passive_first=True AND allowed_ports=['80']
    raw_scope = json.loads(LEGACY_SCOPE_PATH.read_text(encoding="utf-8"))
    raw_scope["allowed_tools"] = ["run_jwt_offline"]
    raw_scope["passive_first"] = True
    raw_scope["allowed_ports"] = ["80"]
    scope = ScopeConfig.model_validate(raw_scope)

    seen_jobs: list[ExecutionJob] = []

    class _FakeExec:
        def run(self, job: ExecutionJob) -> ExecutorOutput:
            seen_jobs.append(job)
            return ExecutorOutput(stdout="decoded claims ok", stderr="", exit_code=0, duration_ms=5)

    storage = tmp_path / "storage"
    store = StateStore(storage / "state.db", clock=lambda: datetime(2026, 12, 6, 12, 0, tzinfo=UTC))
    svc = ExecutionService(
        registry=Registry([m_offline]),
        executors={"docker": _FakeExec()},
        scope_loader=lambda: scope,
        policies_loader=lambda: policies,
        state_store=store,
        audit=AuditLogger(storage / "audit.jsonl"),
        artifacts=ArtifactManager(storage, policies),
        normalizer=ResultNormalizer(),
        mock_mode=False,
    )
    try:
        res = svc.execute("run_jwt_offline", {"token": "secret_jwt_value_999"})
        assert res.status == Status.SUCCESS
        assert len(seen_jobs) == 1
        assert seen_jobs[0].argv == ["--token", "secret_jwt_value_999"]
        # Audit log must exist and redact 'token'
        audit_text = (storage / "audit.jsonl").read_text(encoding="utf-8")
        assert "secret_jwt_value_999" not in audit_text
        assert "[REDACTED]" in audit_text

        # Disallowed offline tool is still denied by allowed_tools
        scope_empty = scope.model_copy(update={"allowed_tools": []})
        svc.scope_loader = lambda: scope_empty
        res_denied = svc.execute("run_jwt_offline", {"token": "abc123"})
        assert res_denied.status == Status.DENIED
        assert res_denied.error is not None and res_denied.error.code == ErrorCode.TOOL_NOT_ALLOWED
    finally:
        store.close()
