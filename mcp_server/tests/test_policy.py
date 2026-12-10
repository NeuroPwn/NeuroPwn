"""Tests for PolicyManager (allowlist, clamping, ports-honoring, passive_first, approvals)."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from mcp_server.core.errors import ErrorCode, PolicyDenied, Status
from mcp_server.core.models import ApprovalMode, OpsecLevel, Policies, ScopeConfig, ToolManifest
from mcp_server.core.policy_manager import PolicyManager
from mcp_server.core.state_store import StateStore

CONFIG_DIR = Path(__file__).resolve().parent.parent / "config"
_FIXED_POLICY_NOW = datetime(2026, 12, 8, tzinfo=UTC)


def _policies(**overrides: object) -> Policies:
    raw = json.loads((CONFIG_DIR / "policies.json").read_text(encoding="utf-8"))
    raw.update(overrides)
    return Policies.model_validate(raw)


LEGACY_SCOPE_PATH = Path(__file__).resolve().parent / "fixtures" / "scope_legacy.json"


def _scope(**overrides: object) -> ScopeConfig:
    raw = json.loads(LEGACY_SCOPE_PATH.read_text(encoding="utf-8"))
    raw.update(overrides)
    return ScopeConfig.model_validate(raw)


def _nmap_manifest() -> ToolManifest:
    line = next(
        ln
        for ln in (CONFIG_DIR / "tools.jsonl").read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    )
    return ToolManifest.model_validate_json(line)


def _quiet_dns_manifest() -> ToolManifest:
    return ToolManifest.model_validate(
        {
            "schema_version": 1,
            "name": "dns_lookup",
            "description": "Passive DNS lookup without touching target ports.",
            "kind": "docker",
            "opsec": "QUIET",
            "ports_agnostic": True,
            "image": "neuropwn/dns:1.0",
            "entrypoint": "dig",
            "inputs": [{"name": "target", "type": "target", "description": "Host"}],
            "argv": [{"input": "target"}],
            "output": {"mode": "stdout", "format": "text", "parser": "text"},
        }
    )


def test_policy_tool_not_allowed(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state.db")
    try:
        pm = PolicyManager(_scope(allowed_tools=["run_nmap"]), _policies(), store)
        pm.check_tool_allowed("run_nmap")
        with pytest.raises(PolicyDenied) as exc:
            pm.check_tool_allowed("ffuf_fuzz")
        assert exc.value.code == ErrorCode.TOOL_NOT_ALLOWED
    finally:
        store.close()


def test_policy_effective_overrides_and_timeout_clamping(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state.db")
    try:
        policies = _policies(
            ceilings={
                "timeout_s": 500,
                "memory_mb": 1024,
                "cpus": 2.0,
                "pids": 512,
                "max_output_bytes": 5000000,
            }
        )
        pm = PolicyManager(_scope(), policies, store)
        nmap = _nmap_manifest()

        eff_quick = pm.effective(nmap, "quick")
        assert eff_quick.opsec == OpsecLevel.MODERATE
        assert eff_quick.approval == ApprovalMode.NONE
        assert eff_quick.timeout_s == 300

        eff_full = pm.effective(nmap, "full_tcp")
        assert eff_full.opsec == OpsecLevel.LOUD
        assert eff_full.approval == ApprovalMode.REQUIRED
        assert eff_full.timeout_s == 500  # clamped from 900 to ceiling 500
    finally:
        store.close()


def test_policy_destructive_blocked(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state.db")
    try:
        pm = PolicyManager(_scope(no_destructive_actions=True), _policies(), store)
        destructive_tool = ToolManifest.model_validate(
            {
                "schema_version": 1,
                "name": "destructive_test",
                "description": "Destructive test manifest for policy unit tests.",
                "kind": "docker",
                "opsec": "LOUD",
                "approval": "required",
                "destructive": True,
                "image": "neuropwn/test:1.0",
                "entrypoint": "test",
                "inputs": [{"name": "target", "type": "target", "description": "Host"}],
                "argv": [{"rate": True}, {"input": "target"}],
                "output": {"mode": "stdout", "format": "text", "parser": "text"},
            }
        )
        with pytest.raises(PolicyDenied) as exc:
            pm.evaluate(destructive_tool, None, {"target": "127.0.0.1"}, "127.0.0.1")
        assert exc.value.code == ErrorCode.POLICY_DENIED
    finally:
        store.close()


def test_policy_passive_first_before_and_after_quiet_success(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state.db")
    try:
        pm = PolicyManager(_scope(passive_first=True), _policies(), store)
        nmap = _nmap_manifest()
        dns = _quiet_dns_manifest()

        # QUIET tool runs without prior quiet history
        dec_quiet = pm.evaluate(dns, None, {"target": "juice.lab.test"}, "juice.lab.test")
        assert dec_quiet.requires_approval is False

        # MODERATE tool blocked before QUIET success
        with pytest.raises(PolicyDenied) as exc:
            pm.evaluate(nmap, "quick", {"target": "juice.lab.test"}, "juice.lab.test")
        assert exc.value.code == ErrorCode.POLICY_DENIED

        # Record QUIET success for juice.lab.test
        store.record_execution(
            execution_id="exec-20260105T100000Z-11111111",
            engagement_id="lab-001",
            tool="dns_lookup",
            fingerprint="f" * 64,
            status=Status.SUCCESS,
            error_code=None,
            target_key="juice.lab.test",
            opsec=OpsecLevel.QUIET,
            started_at="2026-01-05T10:00:00Z",
            finished_at="2026-01-05T10:00:01Z",
            duration_ms=50,
            result_path="results/lab-001/exec-20260105T100000Z-11111111.json",
        )

        # Now MODERATE tool passes passive_first
        dec_mod = pm.evaluate(nmap, "quick", {"target": "juice.lab.test"}, "juice.lab.test")
        assert dec_mod.requires_approval is False
    finally:
        store.close()


def test_policy_ports_honoring_and_ports_agnostic(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state.db")
    try:
        pm = PolicyManager(_scope(allowed_ports=["80", "443"]), _policies(), store)
        nmap = _nmap_manifest()
        dns = _quiet_dns_manifest()

        # 'quick' profile does not use port_list input -> denied when allowed_ports is set
        with pytest.raises(PolicyDenied) as exc:
            pm.evaluate(nmap, "quick", {"target": "127.0.0.1"}, "127.0.0.1")
        assert exc.value.code == ErrorCode.POLICY_DENIED

        # 'basic' profile uses 'ports' port_list input -> allowed
        dec_basic = pm.evaluate(
            nmap,
            "basic",
            {"target": "127.0.0.1", "ports": "80,443"},
            "127.0.0.1",
        )
        assert dec_basic.requires_approval is False

        # ports_agnostic tool -> allowed
        dec_dns = pm.evaluate(dns, None, {"target": "127.0.0.1"}, "127.0.0.1")
        assert dec_dns.requires_approval is False
    finally:
        store.close()


def test_policy_approval_requirement_sources(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state.db")
    try:
        pm = PolicyManager(
            _scope(approval={"required_for_opsec": ["LOUD"], "ttl_seconds": 900}),
            _policies(),
            store,
        )
        nmap = _nmap_manifest()

        # Profile setting approval=required and opsec=LOUD
        assert pm.evaluate(nmap, "full_tcp", {"target": "127.0.0.1"}, "127.0.0.1").requires_approval

        # Manifest approval=required even when opsec=QUIET
        manifest_appr = ToolManifest.model_validate(
            {
                "schema_version": 1,
                "name": "quiet_req",
                "description": "Quiet tool that still requires human approval.",
                "kind": "docker",
                "opsec": "QUIET",
                "approval": "required",
                "image": "neuropwn/test:1.0",
                "entrypoint": "test",
                "inputs": [{"name": "target", "type": "target", "description": "Host"}],
                "argv": [{"input": "target"}],
                "output": {"mode": "stdout", "format": "text", "parser": "text"},
            }
        )
        assert (
            pm.evaluate(manifest_appr, None, {"target": "127.0.0.1"}, "127.0.0.1")
            .requires_approval
            is True
        )

        # OPSEC in scope.approval.required_for_opsec without manifest approval=required
        loud_no_manifest_req = ToolManifest.model_validate(
            {
                "schema_version": 1,
                "name": "loud_tool",
                "description": "Loud tool triggered by opsec approval rule.",
                "kind": "docker",
                "opsec": "LOUD",
                "approval": "none",
                "image": "neuropwn/test:1.0",
                "entrypoint": "test",
                "inputs": [{"name": "target", "type": "target", "description": "Host"}],
                "argv": [{"rate": True}, {"input": "target"}],
                "output": {"mode": "stdout", "format": "text", "parser": "text"},
            }
        )
        assert (
            pm.evaluate(loud_no_manifest_req, None, {"target": "127.0.0.1"}, "127.0.0.1")
            .requires_approval
            is True
        )
    finally:
        store.close()


def test_no_dos_rate_bounds_and_blocks(tmp_path: Path) -> None:
    """no_dos is enforced: bounded rates, active limiter input, out-of-bounds blocked."""
    from mcp_server.core.rate_limiter import NO_DOS_MAX_RATE_RPS, effective_rate

    # Under no_dos (safe default True) the effective rate is bounded.
    bounded = _scope(max_rate_rps=10_000)
    assert bounded.no_dos is True
    assert effective_rate(bounded) == NO_DOS_MAX_RATE_RPS
    assert effective_rate(_scope(max_rate_rps=5)) == 5

    # A tool limit can only lower the rate further (limiter stays active, >= 1).
    assert effective_rate(_scope(max_rate_rps=10_000), limit=3) == 3
    assert effective_rate(_scope(max_rate_rps=10_000), limit=0) == 1

    # With no_dos explicitly disabled the raw rate is used.
    unbounded = _scope(max_rate_rps=10_000, no_dos=False)
    assert effective_rate(unbounded) == 10_000

    store = StateStore(tmp_path / "state.db", clock=lambda: _FIXED_POLICY_NOW)
    try:
        pm_on = PolicyManager(bounded, _policies(), store)
        # Safe bounds are allowed; disabling or exceeding them is blocked.
        pm_on.check_no_dos_rate(1)
        pm_on.check_no_dos_rate(NO_DOS_MAX_RATE_RPS)
        for bad_rate in (0, -1, NO_DOS_MAX_RATE_RPS + 1, 10_000):
            with pytest.raises(PolicyDenied) as exc_info:
                pm_on.check_no_dos_rate(bad_rate)
            assert exc_info.value.code == ErrorCode.POLICY_DENIED

        # With no_dos disabled the guard does not apply.
        pm_off = PolicyManager(unbounded, _policies(), store)
        pm_off.check_no_dos_rate(10_000)
    finally:
        store.close()
