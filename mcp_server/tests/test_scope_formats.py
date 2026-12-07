"""Tests for S3 (Amendment A2 + A6 field): dual-format scope loading, mcp block, passive_first."""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import shutil
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from mcp_server.core.artifact_manager import ArtifactManager
from mcp_server.core.audit_logger import AuditLogger
from mcp_server.core.errors import ErrorCode, ScopeDenied, Status
from mcp_server.core.execution_service import ExecutionService, MockExecutor
from mcp_server.core.manifest_loader import load_manifest_file
from mcp_server.core.models import (
    OpsecLevel,
    Policies,
    ScopeConfigError,
    load_scope,
    load_scope_file,
    parse_scope_dict,
)
from mcp_server.core.registry import Registry
from mcp_server.core.result_normalizer import ResultNormalizer
from mcp_server.core.scope_checker import ScopeChecker, parse_target
from mcp_server.core.state_store import StateStore
from mcp_server.main import main as cli_main

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
SHIPPED_CONFIG = REPO_ROOT / "mcp_server" / "config"
MOCK_FIXTURES_DIR = REPO_ROOT / "mcp_server" / "tests" / "fixtures" / "mock"
TEAM_SAMPLE_PATH = REPO_ROOT / "docs" / "team_scope_sample.json"
DEMO_SCOPE_PATH = REPO_ROOT / "docs" / "scope_demo.json"
LEGACY_FIXTURE_PATH = REPO_ROOT / "mcp_server" / "tests" / "fixtures" / "scope_legacy.json"


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _offline_resolver(host: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    if host in {"localhost", "127.0.0.1"}:
        return [ipaddress.ip_address("127.0.0.1")]
    if host.endswith(".gov") or host.endswith(".mil"):
        return [ipaddress.ip_address("198.51.100.10")]
    return [ipaddress.ip_address("93.184.216.34")]


def _team_dict(**overrides: Any) -> dict[str, Any]:
    base = _load_json(TEAM_SAMPLE_PATH)
    base.update(overrides)
    return base


def test_real_team_sample_loads_and_maps_all_fields() -> None:
    """Real docs/team_scope_sample.json loads and every key lands in the right internal field."""
    loaded = load_scope_file(TEAM_SAMPLE_PATH)
    assert loaded.format == "team"
    assert loaded.has_mcp_block is False
    scope = loaded.scope
    assert scope.engagement_id == "neuropwn-local-lab"
    assert scope.allowed_targets == ["localhost", "127.0.0.1"]
    assert scope.excluded_targets == ["169.254.169.254", "*.gov", "*.mil"]
    assert scope.max_rate_rps == 10
    assert scope.no_destructive_actions is True
    assert scope.passive_first is True
    assert scope.approval.required_for_opsec == [OpsecLevel.LOUD]
    assert scope.approval.ttl_seconds == 900
    assert scope.blocked_http_methods_without_approval == ["PUT", "DELETE", "PATCH"]
    assert scope.allowed_tools == []
    assert scope.allowed_ports is None
    assert scope.allow_private_ips is False
    assert set(loaded.ignored_keys) == {
        "target",
        "rules.no_dos",
        "rules.require_scope_check",
        "rules.require_user_approval",
    }
    assert loaded.unknown_keys == ()


def test_legacy_fixture_and_shipped_example_both_load() -> None:
    """Legacy fixture still loads and shipped scope.example.json is team format with mcp block."""
    legacy = load_scope_file(LEGACY_FIXTURE_PATH)
    assert legacy.format == "legacy"
    assert legacy.scope.engagement_id == "lab-001"
    assert legacy.scope.blocked_http_methods_without_approval == ["PUT", "DELETE", "PATCH"]

    example = load_scope_file(SHIPPED_CONFIG / "scope.example.json")
    assert example.format == "team"
    assert example.has_mcp_block is True
    assert "run_nmap" in example.scope.allowed_tools


def test_format_detection_both_or_neither_rejected() -> None:
    """in_scope => team, allowed_targets => legacy, both or neither => config error."""
    both = _team_dict(allowed_targets=["127.0.0.1"])
    with pytest.raises(ScopeConfigError):
        parse_scope_dict(both)

    neither = {"engagement": "lab-01", "rules": {"max_rate_rps": 5}}
    with pytest.raises(ScopeConfigError):
        parse_scope_dict(neither)


@pytest.mark.parametrize(
    ("raw_eng", "expected"),
    [
        ("My Lab 01", "my-lab-01"),
        ("NeuroPwn_Prod", "neuropwn_prod"),
        ("Lab@2026!", "lab-2026-"),
        ("  Trimmed Lab  ", "trimmed-lab"),
    ],
)
def test_engagement_slug_valid_cases(raw_eng: str, expected: str) -> None:
    res = parse_scope_dict(_team_dict(engagement=raw_eng))
    assert res.scope.engagement_id == expected


@pytest.mark.parametrize(
    "bad_eng",
    [
        "",
        "   ",
        "a",
        "-leading-dash",
        "@leading-symbol",
        "a" * 42,
        123,
    ],
)
def test_engagement_slug_invalid_cases(bad_eng: Any) -> None:
    with pytest.raises(ScopeConfigError):
        parse_scope_dict(_team_dict(engagement=bad_eng))


def test_rules_validation_opsec_methods_and_max_rate_rps() -> None:
    """Bad opsec, method normalization/defaults, and strict integer max_rate_rps."""
    # Bad opsec
    bad_opsec = _team_dict()
    bad_opsec["rules"] = {**bad_opsec["rules"], "require_approval_for_opsec": ["EXTREME"]}
    with pytest.raises(ScopeConfigError):
        parse_scope_dict(bad_opsec)

    # Blocked HTTP methods normalization & dedup
    norm_methods = _team_dict()
    norm_methods["rules"] = {
        **norm_methods["rules"],
        "blocked_http_methods_without_approval": ["put", "DELETE", " patch ", "PUT"],
    }
    res = parse_scope_dict(norm_methods)
    assert res.scope.blocked_http_methods_without_approval == ["PUT", "DELETE", "PATCH"]

    # Default when omitted
    omitted_methods = _team_dict()
    rules_no_methods = dict(omitted_methods["rules"])
    rules_no_methods.pop("blocked_http_methods_without_approval")
    omitted_methods["rules"] = rules_no_methods
    assert parse_scope_dict(omitted_methods).scope.blocked_http_methods_without_approval == [
        "PUT",
        "DELETE",
        "PATCH",
    ]

    # max_rate_rps strict int >= 1
    for bad_rate in ("10", 0, -5, True, False, 1.5, None):
        bad = _team_dict()
        bad["rules"] = {**bad["rules"], "max_rate_rps": bad_rate}
        with pytest.raises(ScopeConfigError):
            parse_scope_dict(bad)


def test_ignored_keys_log_exactly_once_and_do_not_weaken_enforcement(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Ignored keys produce one info log note; require_scope_check: false still enforces scope."""
    data = _team_dict()
    data["rules"] = {
        **data["rules"],
        "require_scope_check": False,
        "require_user_approval": False,
        "no_dos": False,
    }
    with caplog.at_level(logging.INFO, logger="mcp_server.core.models"):
        loaded = parse_scope_dict(data)

    ignored_logs = [rec for rec in caplog.records if "ignored team keys" in rec.message.lower()]
    assert len(ignored_logs) == 1

    # Scope enforcement is STILL active despite require_scope_check=false
    checker = ScopeChecker(loaded.scope, resolver=_offline_resolver)
    with pytest.raises(ScopeDenied) as exc_info:
        checker.check(parse_target("8.8.8.8"))
    assert exc_info.value.code == ErrorCode.SCOPE_DENIED


def test_unknown_keys_logged_and_reported_by_check(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unknown keys outside mcp do not crash; they are warned in logs and listed in --check."""
    data = _team_dict(team_extra_flag="hello")
    data["rules"] = {**data["rules"], "future_rule": 42}
    with caplog.at_level(logging.WARNING, logger="mcp_server.core.models"):
        loaded = parse_scope_dict(data)
    assert "team_extra_flag" in loaded.unknown_keys
    assert "rules.future_rule" in loaded.unknown_keys
    assert any("unknown keys" in rec.message.lower() for rec in caplog.records)

    cfg = tmp_path / "cfg"
    cfg.mkdir()
    shutil.copy(SHIPPED_CONFIG / "policies.json", cfg / "policies.json")
    shutil.copy(SHIPPED_CONFIG / "tools.jsonl", cfg / "tools.jsonl")
    scope_path = cfg / "scope.json"
    scope_path.write_text(json.dumps(data), encoding="utf-8")

    monkeypatch.setenv("NEUROPWN_CONFIG_DIR", str(cfg))
    monkeypatch.delenv("NEUROPWN_SCOPE_FILE", raising=False)
    rc = cli_main(["--check"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "format=team" in out
    assert "team_extra_flag" in out
    assert "rules.future_rule" in out


def test_mcp_block_defaults_bounds_and_unknown_key_error() -> None:
    """Strict mcp block rejects unknown keys and bad TTLs, and defaults fail closed."""
    with pytest.raises(ScopeConfigError):
        parse_scope_dict(_team_dict(mcp={"allowed_tools": ["run_nmap"], "unknown_key": 1}))

    for bad_ttl in (59, 86401, True, "900"):
        with pytest.raises(ScopeConfigError):
            parse_scope_dict(_team_dict(mcp={"approval_ttl_seconds": bad_ttl}))

    ok = parse_scope_dict(
        _team_dict(
            mcp={
                "allowed_tools": ["run_nmap"],
                "allowed_ports": ["80", "443", "3000"],
                "allow_private_ips": True,
                "approval_ttl_seconds": 600,
            }
        )
    )
    assert ok.scope.allowed_tools == ["run_nmap"]
    assert ok.scope.allowed_ports == ["80", "443", "3000"]
    assert ok.scope.allow_private_ips is True
    assert ok.scope.approval.ttl_seconds == 600


def test_scope_rules_wildcards_exclusions_and_localhost_127() -> None:
    """*.gov, *.mil, 169.254.169.254 denied; localhost and 127.0.0.1 both pass."""
    scope = load_scope(TEAM_SAMPLE_PATH)
    checker = ScopeChecker(scope, resolver=_offline_resolver)

    assert list(checker.check(parse_target("localhost")).ips) == [ipaddress.ip_address("127.0.0.1")]
    assert list(checker.check(parse_target("127.0.0.1")).ips) == [ipaddress.ip_address("127.0.0.1")]

    for blocked in ("169.254.169.254", "portal.gov", "sub.army.mil", "8.8.8.8"):
        with pytest.raises(ScopeDenied):
            checker.check(parse_target(blocked))


def test_bad_scope_files_return_scope_config_error_and_server_survives(tmp_path: Path) -> None:
    """Missing file, invalid JSON, BOM, and non-object JSON fail closed with SCOPE_CONFIG_ERROR."""
    policies = Policies.model_validate(_load_json(SHIPPED_CONFIG / "policies.json"))
    loaded_tools, issues = load_manifest_file(SHIPPED_CONFIG / "tools.jsonl")
    assert not issues
    registry = Registry(loaded_tools)

    scope_path = tmp_path / "scope.json"
    storage = tmp_path / "storage"
    store = StateStore(storage / "state.db", clock=lambda: datetime(2026, 12, 6, 12, 0, tzinfo=UTC))
    svc = ExecutionService(
        registry=registry,
        executors={"docker": MockExecutor(MOCK_FIXTURES_DIR)},
        scope_loader=lambda: load_scope(scope_path),
        policies_loader=lambda: policies,
        state_store=store,
        audit=AuditLogger(storage / "audit.jsonl"),
        artifacts=ArtifactManager(storage, policies),
        normalizer=ResultNormalizer(),
        resolver=_offline_resolver,
        mock_mode=True,
    )
    try:
        # 1. Missing file
        r_missing = svc.execute("run_nmap", {"target": "127.0.0.1"})
        assert r_missing.status == Status.ERROR
        assert r_missing.error is not None and r_missing.error.code == ErrorCode.SCOPE_CONFIG_ERROR

        # 2. Invalid JSON
        scope_path.write_text("{not json", encoding="utf-8")
        r_bad_json = svc.execute("run_nmap", {"target": "127.0.0.1"})
        assert r_bad_json.status == Status.ERROR
        assert r_bad_json.error is not None
        assert r_bad_json.error.code == ErrorCode.SCOPE_CONFIG_ERROR

        # 3. UTF-8 BOM
        scope_path.write_bytes(b"\xef\xbb\xbf" + DEMO_SCOPE_PATH.read_bytes())
        r_bom = svc.execute("run_nmap", {"target": "127.0.0.1"})
        assert r_bom.status == Status.ERROR
        assert r_bom.error is not None and r_bom.error.code == ErrorCode.SCOPE_CONFIG_ERROR

        # 4. Wrong top-level type (list instead of object)
        scope_path.write_text('["not", "an", "object"]', encoding="utf-8")
        r_list = svc.execute("run_nmap", {"target": "127.0.0.1"})
        assert r_list.status == Status.ERROR
        assert r_list.error is not None and r_list.error.code == ErrorCode.SCOPE_CONFIG_ERROR

        # 5. Server survives and re-reads valid scope file on next call
        shutil.copy(DEMO_SCOPE_PATH, scope_path)
        r_ok = svc.execute("run_nmap", {"target": "127.0.0.1"})
        assert r_ok.status == Status.SUCCESS
    finally:
        store.close()


def test_passive_first_trap_denies_moderate_and_warns_in_check(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Team sample + mcp.allowed_tools=['run_nmap'] with passive_first=true => POLICY_DENIED."""
    policies = Policies.model_validate(_load_json(SHIPPED_CONFIG / "policies.json"))
    loaded_tools, issues = load_manifest_file(SHIPPED_CONFIG / "tools.jsonl")
    assert not issues
    registry = Registry(loaded_tools)

    team_with_mcp = _team_dict(mcp={"allowed_tools": ["run_nmap"]})
    scope_path = tmp_path / "scope_passive.json"
    scope_path.write_text(json.dumps(team_with_mcp), encoding="utf-8")

    storage = tmp_path / "storage"
    store = StateStore(storage / "state.db", clock=lambda: datetime(2026, 12, 6, 12, 0, tzinfo=UTC))
    svc = ExecutionService(
        registry=registry,
        executors={"docker": MockExecutor(MOCK_FIXTURES_DIR)},
        scope_loader=lambda: load_scope(scope_path),
        policies_loader=lambda: policies,
        state_store=store,
        audit=AuditLogger(storage / "audit.jsonl"),
        artifacts=ArtifactManager(storage, policies),
        normalizer=ResultNormalizer(),
        resolver=_offline_resolver,
        mock_mode=True,
    )
    try:
        r_denied = svc.execute("run_nmap", {"target": "127.0.0.1"})
        assert r_denied.status == Status.DENIED
        assert r_denied.error is not None and r_denied.error.code == ErrorCode.POLICY_DENIED
    finally:
        store.close()

    # --check must print the passive_first warning (and empty allowed_tools warning on raw sample)
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    shutil.copy(SHIPPED_CONFIG / "policies.json", cfg / "policies.json")
    shutil.copy(SHIPPED_CONFIG / "tools.jsonl", cfg / "tools.jsonl")

    monkeypatch.setenv("NEUROPWN_CONFIG_DIR", str(cfg))
    monkeypatch.setenv("NEUROPWN_SCOPE_FILE", str(TEAM_SAMPLE_PATH))
    rc = cli_main(["--check"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "scope has no mcp.allowed_tools: no tools are exposed" in out
    assert "all MODERATE/LOUD tools will be denied until a QUIET tool succeeds" in out


@pytest.mark.anyio
async def test_mcp_stdio_with_team_sample_and_demo_scope_via_env_var(tmp_path: Path) -> None:
    """NEUROPWN_SCOPE_FILE works end-to-end: raw sample exposes no tools; demo scope runs nmap."""
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    shutil.copy(SHIPPED_CONFIG / "policies.json", cfg / "policies.json")
    shutil.copy(SHIPPED_CONFIG / "tools.jsonl", cfg / "tools.jsonl")

    # 1. Unmodified team sample -> tools/list shows only neuropwn_status; run_nmap TOOL_NOT_ALLOWED
    env_raw = os.environ.copy()
    env_raw["NEUROPWN_CONFIG_DIR"] = str(cfg)
    env_raw["NEUROPWN_STORAGE_DIR"] = str(tmp_path / "storage_raw")
    env_raw["NEUROPWN_SCOPE_FILE"] = str(TEAM_SAMPLE_PATH)
    env_raw["NEUROPWN_LOG_LEVEL"] = "WARNING"

    params_raw = StdioServerParameters(
        command=sys.executable,
        args=["-m", "mcp_server.main", "--mock", "--transport", "stdio"],
        env=env_raw,
        cwd=str(REPO_ROOT),
    )
    async with stdio_client(params_raw) as (read_s, write_s):
        async with ClientSession(read_s, write_s) as session:
            await session.initialize()
            listed = await session.list_tools()
            assert [t.name for t in listed.tools] == ["neuropwn_status"]

            status_res = await session.call_tool("neuropwn_status", {})
            status_obj = json.loads(status_res.content[0].text)
            warnings = status_obj["scope"]["warnings"]
            assert any("no mcp.allowed_tools" in w for w in warnings)
            assert any("MODERATE/LOUD" in w for w in warnings)

            denied_res = await session.call_tool("run_nmap", {"target": "127.0.0.1"})
            denied_obj = json.loads(denied_res.content[0].text)
            assert denied_obj["status"] == "denied"
            assert denied_obj["error"]["code"] == "TOOL_NOT_ALLOWED"

    # 2. docs/scope_demo.json -> run_nmap in scope succeeds, out of scope denied
    env_demo = os.environ.copy()
    env_demo["NEUROPWN_CONFIG_DIR"] = str(cfg)
    env_demo["NEUROPWN_STORAGE_DIR"] = str(tmp_path / "storage_demo")
    env_demo["NEUROPWN_SCOPE_FILE"] = str(DEMO_SCOPE_PATH)
    env_demo["NEUROPWN_LOG_LEVEL"] = "WARNING"

    params_demo = StdioServerParameters(
        command=sys.executable,
        args=["-m", "mcp_server.main", "--mock", "--transport", "stdio"],
        env=env_demo,
        cwd=str(REPO_ROOT),
    )
    async with stdio_client(params_demo) as (read_s, write_s):
        async with ClientSession(read_s, write_s) as session:
            await session.initialize()
            listed = await session.list_tools()
            assert [t.name for t in listed.tools] == ["neuropwn_status", "run_nmap", "run_curl"]

            ok_res = await session.call_tool("run_nmap", {"target": "127.0.0.1"})
            ok_obj = json.loads(ok_res.content[0].text)
            assert ok_obj["status"] == "success"
            assert ok_obj["engagement_id"] == "neuropwn-local-lab"

            oos_res = await session.call_tool("run_nmap", {"target": "8.8.8.8"})
            oos_obj = json.loads(oos_res.content[0].text)
            assert oos_obj["status"] == "denied"
            assert oos_obj["error"]["code"] == "SCOPE_DENIED"
