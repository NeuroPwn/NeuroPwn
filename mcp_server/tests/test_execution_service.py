"""Offline pipeline tests for ExecutionService, ResultNormalizer, and MockExecutor."""

from __future__ import annotations

import json
import threading
import time
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address
from pathlib import Path

from mcp_server.core.approval_manager import ApprovalManager
from mcp_server.core.artifact_manager import ArtifactManager
from mcp_server.core.audit_logger import AuditLogger
from mcp_server.core.errors import ErrorCode, Status
from mcp_server.core.execution_service import ExecutionService, MockExecutor
from mcp_server.core.fingerprint import compute as compute_fp
from mcp_server.core.manifest_loader import load_manifest_file
from mcp_server.core.manifest_validator import validate_loaded_tools
from mcp_server.core.models import (
    ExecutionJob,
    ExecutorOutput,
    Policies,
    ScopeConfig,
)
from mcp_server.core.registry import Registry
from mcp_server.core.result_normalizer import ResultNormalizer
from mcp_server.core.state_store import StateStore
from mcp_server.integrations import AdapterEntry

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
CONFIG_DIR = REPO_ROOT / "mcp_server" / "config"
MOCK_FIXTURES_DIR = REPO_ROOT / "mcp_server" / "tests" / "fixtures" / "mock"


class FakeExecutor:
    """In-memory programmable executor counting calls."""

    def __init__(self, handler=None) -> None:
        self.calls: list[ExecutionJob] = []
        self._handler = handler

    def run(self, job: ExecutionJob) -> ExecutorOutput:
        self.calls.append(job)
        if self._handler is not None:
            return self._handler(job)
        return ExecutorOutput(stdout='{"ok": true}', stderr="", exit_code=0, duration_ms=10)


def _load_policies(**overrides: object) -> Policies:
    raw = json.loads((CONFIG_DIR / "policies.json").read_text(encoding="utf-8"))
    raw.update(overrides)
    return Policies.model_validate(raw)


LEGACY_SCOPE_PATH = Path(__file__).resolve().parent / "fixtures" / "scope_legacy.json"


def _load_scope(**overrides: object) -> ScopeConfig:
    raw = json.loads(LEGACY_SCOPE_PATH.read_text(encoding="utf-8"))
    raw.update(overrides)
    return ScopeConfig.model_validate(raw)


def _make_manifest_jsonl(tmp_path: Path, extra_lines: list[dict] | None = None) -> Path:
    tmp_path.mkdir(parents=True, exist_ok=True)
    lines = [
        line
        for line in (CONFIG_DIR / "tools.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    for item in extra_lines or []:
        lines.append(json.dumps(item))
    p = tmp_path / "tools.jsonl"
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return p


def _build_service(
    tmp_path: Path,
    *,
    executors: dict,
    scope_fn=None,
    policies_fn=None,
    extra_tools: list[dict] | None = None,
    adapters: dict | None = None,
    clock=None,
    monotonic_clock=None,
    mock_mode: bool = False,
):
    policies = (policies_fn or _load_policies)()
    manifest_path = _make_manifest_jsonl(tmp_path, extra_tools)
    loaded, load_issues = load_manifest_file(manifest_path)
    valid, val_issues = validate_loaded_tools(
        loaded,
        policies,
        adapters=adapters or {},
    )
    assert load_issues == []
    assert val_issues == []
    registry = Registry(valid, [])

    storage = tmp_path / "storage"
    store = StateStore(storage / "state" / "state.db", clock=clock)
    audit = AuditLogger(storage / "audit_logs" / "audit.jsonl")
    artifacts = ArtifactManager(storage, policies)
    normalizer = ResultNormalizer()

    svc = ExecutionService(
        registry=registry,
        executors=executors,
        scope_loader=scope_fn or _load_scope,
        policies_loader=policies_fn or _load_policies,
        state_store=store,
        audit=audit,
        artifacts=artifacts,
        normalizer=normalizer,
        clock=clock,
        monotonic_clock=monotonic_clock or time.monotonic,
        resolver=lambda h: {IPv4Address("93.184.216.34")} if "lab" in h else set(),
        mock_mode=mock_mode,
    )
    return svc, store, audit, storage


def test_pipeline_happy_path_and_data_hygiene(tmp_path: Path) -> None:
    json_tool = {
        "schema_version": 1,
        "name": "json_scan",
        "description": "JSON docker tool for pipeline hygiene testing.",
        "kind": "docker",
        "enabled": True,
        "opsec": "QUIET",
        "image": "neuropwn/jsonscan:1.0",
        "entrypoint": "jscan",
        "inputs": [{"name": "target", "type": "target", "description": "Host", "required": True}],
        "argv": [{"input": "target", "pin_ip": True}],
        "output": {"mode": "stdout", "format": "json", "parser": "json"},
    }

    def _run(job: ExecutionJob) -> ExecutorOutput:
        assert job.argv == ["127.0.0.1"]
        payload = {
            "banner": "\x1b[31mHELLO\x1b[0m\x07 " + ("Z" * 400),
            "Authorization": "Bearer secret-jwt",
            "findings": list(range(600)),
        }
        return ExecutorOutput(stdout=json.dumps(payload), stderr="", exit_code=0, duration_ms=15)

    fake = FakeExecutor(_run)
    svc, store, audit, storage = _build_service(
        tmp_path,
        executors={"docker": fake},
        extra_tools=[json_tool],
        scope_fn=lambda: _load_scope(allowed_tools=["run_nmap", "json_scan"]),
    )
    try:
        res = svc.execute("json_scan", {"target": "127.0.0.1"})
        assert res.success is True
        assert res.status == Status.SUCCESS
        assert res.metadata.truncated is True
        assert res.metadata.untrusted_output is True
        obj = res.data["object"]
        assert "\x1b" not in obj["banner"]
        assert "\x07" not in obj["banner"]
        assert len(obj["banner"]) == 300
        assert obj["Authorization"] == "[REDACTED]"
        assert len(obj["findings"]) == 500
        assert obj["_truncated_items"] == 100

        audit_path = storage / "audit_logs" / "audit.jsonl"
        audit_lines = audit_path.read_text(encoding="utf-8").splitlines()
        assert len(audit_lines) == 1
        assert len(fake.calls) == 1
    finally:
        store.close()


def test_pipeline_order_matches_master_5_10(tmp_path: Path) -> None:
    """Record exact collaborator invocation order to prove MASTER 5.10 sequence."""
    events: list[str] = []

    class TracingRegistry(Registry):
        def get(self, name: str):
            events.append("1.registry.get")
            return super().get(name)

    json_tool = {
        "schema_version": 1,
        "name": "order_tool",
        "description": "Tool verifying collaborator execution order.",
        "kind": "docker",
        "opsec": "QUIET",
        "image": "neuropwn/order:1.0",
        "entrypoint": "order",
        "inputs": [{"name": "target", "type": "target", "description": "Host", "required": True}],
        "argv": [{"input": "target"}],
        "output": {"mode": "stdout", "format": "json", "parser": "json"},
    }
    policies = _load_policies()
    manifest_path = _make_manifest_jsonl(tmp_path, [json_tool])
    loaded, _ = load_manifest_file(manifest_path)
    valid, _ = validate_loaded_tools(loaded, policies)
    reg = TracingRegistry(valid, [])

    storage = tmp_path / "storage"
    real_store = StateStore(storage / "state" / "state.db")
    real_audit = AuditLogger(storage / "audit_logs" / "audit.jsonl")
    real_artifacts = ArtifactManager(storage, policies)
    real_norm = ResultNormalizer()

    class TracingStore:
        def __getattr__(self, name: str):
            return getattr(real_store, name)

        def find_recent_success(self, eng: str, fp: str, w: int):
            events.append("6.state.dedup")
            return real_store.find_recent_success(eng, fp, w)

        def record_execution(self, **kwargs):
            events.append("12.state.record_execution")
            return real_store.record_execution(**kwargs)

    class TracingArtifacts:
        def __getattr__(self, name: str):
            return getattr(real_artifacts, name)

        def store_result(self, result):
            events.append("11.artifacts.store_result")
            return real_artifacts.store_result(result)

    class TracingAudit:
        def write(self, rec):
            events.append("13.audit.write")
            return real_audit.write(rec)

    class TracingNormalizer:
        def __getattr__(self, name: str):
            return getattr(real_norm, name)

        def normalize_data(self, data, resp_policy):
            events.append("10.normalizer.normalize_data")
            return real_norm.normalize_data(data, resp_policy)

    def _scope_loader():
        events.append("2.scope_loader")
        return _load_scope(allowed_tools=["order_tool"])

    def _policies_loader():
        events.append("2.policies_loader")
        return policies

    def _resolver(host: str):
        events.append("4.scope_resolver")
        return {IPv4Address("93.184.216.34")}

    def _exec_run(_job: ExecutionJob) -> ExecutorOutput:
        events.append("9.executor.run")
        return ExecutorOutput(stdout='{"ok": true}', duration_ms=5)

    svc = ExecutionService(
        registry=reg,
        executors={"docker": FakeExecutor(_exec_run)},
        scope_loader=_scope_loader,
        policies_loader=_policies_loader,
        state_store=TracingStore(),  # type: ignore[arg-type]
        audit=TracingAudit(),  # type: ignore[arg-type]
        artifacts=TracingArtifacts(),  # type: ignore[arg-type]
        normalizer=TracingNormalizer(),  # type: ignore[arg-type]
        resolver=_resolver,
    )
    try:
        res = svc.execute("order_tool", {"target": "juice.lab.test"})
        assert res.success is True
        assert events == [
            "1.registry.get",
            "2.scope_loader",
            "2.policies_loader",
            "4.scope_resolver",
            "6.state.dedup",
            "9.executor.run",
            "10.normalizer.normalize_data",
            "11.artifacts.store_result",
            "12.state.record_execution",
            "13.audit.write",
        ]
    finally:
        real_store.close()


def test_all_denial_paths_skip_executor_and_write_audit_state_result(tmp_path: Path) -> None:
    disabled_tool = {
        "schema_version": 1,
        "name": "disabled_tool",
        "description": "Disabled tool for denial testing.",
        "kind": "docker",
        "enabled": False,
        "opsec": "QUIET",
        "image": "neuropwn/d:1.0",
        "entrypoint": "d",
        "inputs": [{"name": "target", "type": "target", "description": "Host"}],
        "argv": [{"input": "target"}],
        "output": {"mode": "stdout", "format": "json", "parser": "json"},
    }
    fake = FakeExecutor()

    # 1. UNKNOWN_TOOL, TOOL_DISABLED, INVALID_INPUT, SCOPE_DENIED, PORT_DENIED, POLICY_DENIED
    svc, store, _audit, storage = _build_service(
        tmp_path,
        executors={"docker": fake},
        extra_tools=[disabled_tool],
        scope_fn=lambda: _load_scope(
            allowed_tools=["run_nmap"],
            allowed_ports=["80"],
            passive_first=True,
        ),
    )
    try:
        r_unknown = svc.execute("no_such_tool", {"target": "127.0.0.1"})
        assert r_unknown.status == Status.INVALID_INPUT
        assert r_unknown.error is not None and r_unknown.error.code == ErrorCode.UNKNOWN_TOOL

        r_disabled = svc.execute("disabled_tool", {"target": "127.0.0.1"})
        assert r_disabled.status == Status.DENIED
        assert r_disabled.error is not None and r_disabled.error.code == ErrorCode.TOOL_DISABLED

        r_bad_input = svc.execute("run_nmap", {"target": "-oN"})
        assert r_bad_input.status == Status.INVALID_INPUT
        assert r_bad_input.error is not None and r_bad_input.error.code == ErrorCode.INVALID_INPUT

        r_scope = svc.execute(
            "run_nmap", {"target": "8.8.8.8", "profile": "basic", "ports": "80"}
        )
        assert r_scope.status == Status.DENIED
        assert r_scope.error is not None and r_scope.error.code == ErrorCode.SCOPE_DENIED

        r_port = svc.execute(
            "run_nmap", {"target": "127.0.0.1", "profile": "basic", "ports": "22"}
        )
        assert r_port.status == Status.DENIED
        assert r_port.error is not None and r_port.error.code == ErrorCode.PORT_DENIED

        r_policy = svc.execute(
            "run_nmap", {"target": "127.0.0.1", "profile": "basic", "ports": "80"}
        )
        assert r_policy.status == Status.DENIED
        assert r_policy.error is not None and r_policy.error.code == ErrorCode.POLICY_DENIED

        assert len(fake.calls) == 0
        audit_path = storage / "audit_logs" / "audit.jsonl"
        audit_lines = audit_path.read_text(encoding="utf-8").splitlines()
        assert len(audit_lines) == 6
        for res in (r_unknown, r_disabled, r_bad_input, r_scope, r_port, r_policy):
            res_file = storage / "results" / res.engagement_id / f"{res.execution_id}.json"
            assert res_file.exists()
    finally:
        store.close()


def test_scope_config_error_fails_closed_and_audits(tmp_path: Path) -> None:
    fake = FakeExecutor()

    def _broken_scope():
        raise FileNotFoundError("missing scope.json")

    svc, store, _audit, storage = _build_service(
        tmp_path,
        executors={"docker": fake},
        scope_fn=_broken_scope,
    )
    try:
        res = svc.execute("run_nmap", {"target": "127.0.0.1"})
        assert res.status == Status.ERROR
        assert res.error is not None
        assert res.error.code == ErrorCode.SCOPE_CONFIG_ERROR
        assert "missing scope.json" not in res.error.message
        assert len(fake.calls) == 0
        assert (storage / "audit_logs" / "audit.jsonl").exists()
    finally:
        store.close()


def test_dedup_hit_and_window_expiry(tmp_path: Path) -> None:
    now = [datetime(2026, 1, 5, 10, 0, 0, tzinfo=UTC)]
    json_tool = {
        "schema_version": 1,
        "name": "dedup_tool",
        "description": "JSON tool for dedup testing.",
        "kind": "docker",
        "opsec": "QUIET",
        "image": "neuropwn/dedup:1.0",
        "entrypoint": "dedup",
        "inputs": [{"name": "target", "type": "target", "description": "Host"}],
        "argv": [{"input": "target"}],
        "output": {"mode": "stdout", "format": "json", "parser": "json"},
    }
    fake = FakeExecutor(lambda _j: ExecutorOutput(stdout='{"found": 42}', duration_ms=5))
    svc, store, _audit, _storage = _build_service(
        tmp_path,
        executors={"docker": fake},
        extra_tools=[json_tool],
        scope_fn=lambda: _load_scope(allowed_tools=["dedup_tool"]),
        policies_fn=lambda: _load_policies(dedup={"enabled": True, "window_seconds": 60}),
        clock=lambda: now[0],
    )
    try:
        r1 = svc.execute("dedup_tool", {"target": "127.0.0.1"})
        assert r1.status == Status.SUCCESS
        assert len(fake.calls) == 1

        # Second call within 60s returns deduplicated without executing
        now[0] += timedelta(seconds=30)
        r2 = svc.execute("dedup_tool", {"target": "127.0.0.1"})
        assert r2.status == Status.DEDUPLICATED
        assert r2.success is True
        assert r2.deduplicated_from == r1.execution_id
        assert r2.data == r1.data
        assert len(fake.calls) == 1

        # After expiry window (>60s), executes again
        now[0] += timedelta(seconds=35)
        r3 = svc.execute("dedup_tool", {"target": "127.0.0.1"})
        assert r3.status == Status.SUCCESS
        assert len(fake.calls) == 2
    finally:
        store.close()


def test_approval_full_cycle_and_single_use(tmp_path: Path) -> None:
    now = [datetime(2026, 1, 5, 10, 0, 0, tzinfo=UTC)]
    loud_tool = {
        "schema_version": 1,
        "name": "loud_tool",
        "description": "LOUD tool requiring human approval.",
        "kind": "docker",
        "opsec": "LOUD",
        "approval": "required",
        "image": "neuropwn/loud:1.0",
        "entrypoint": "loud",
        "inputs": [{"name": "target", "type": "target", "description": "Host"}],
        "argv": [{"rate": True}, {"input": "target"}],
        "output": {"mode": "stdout", "format": "json", "parser": "json"},
    }
    fake = FakeExecutor(lambda _j: ExecutorOutput(stdout='{"ok": 1}', duration_ms=5))
    svc, store, _audit, _storage = _build_service(
        tmp_path,
        executors={"docker": fake},
        extra_tools=[loud_tool],
        scope_fn=lambda: _load_scope(allowed_tools=["loud_tool"]),
        policies_fn=lambda: _load_policies(dedup={"enabled": False, "window_seconds": 0}),
        clock=lambda: now[0],
    )
    try:
        r1 = svc.execute("loud_tool", {"target": "127.0.0.1"})
        assert r1.status == Status.APPROVAL_REQUIRED
        assert r1.approval is not None
        assert len(fake.calls) == 0

        mgr = ApprovalManager(store, _load_scope(), clock=lambda: now[0])
        mgr.approve(r1.approval.approval_id, decided_by="aly")

        r2 = svc.execute("loud_tool", {"target": "127.0.0.1"})
        assert r2.status == Status.SUCCESS
        assert r2.approval is None
        assert len(fake.calls) == 1

        # Third call with dedup disabled must require a new approval (one-time consume)
        r3 = svc.execute("loud_tool", {"target": "127.0.0.1"})
        assert r3.status == Status.APPROVAL_REQUIRED
        assert r3.approval is not None and r3.approval.approval_id != r1.approval.approval_id
        assert len(fake.calls) == 1

        # Also test explicit deny path
        fp = compute_fp("lab-001", "loud_tool", {"target": "127.0.0.1"})
        assert len(fp) == 64
        mgr.deny(r3.approval.approval_id, decided_by="aly")
        r4 = svc.execute("loud_tool", {"target": "127.0.0.1"})
        assert r4.status == Status.DENIED
        assert r4.error is not None and r4.error.code == ErrorCode.APPROVAL_DENIED
        assert len(fake.calls) == 1
    finally:
        store.close()


def test_executor_failures_timeout_parse_error_busy_and_missing_docker(tmp_path: Path) -> None:
    json_tool = {
        "schema_version": 1,
        "name": "err_tool",
        "description": "Tool testing execution errors and recovery.",
        "kind": "docker",
        "opsec": "QUIET",
        "image": "neuropwn/err:1.0",
        "entrypoint": "err",
        "inputs": [{"name": "target", "type": "target", "description": "Host"}],
        "argv": [{"input": "target"}],
        "output": {"mode": "stdout", "format": "json", "parser": "json"},
    }

    # 1. Missing docker executor -> DOCKER_UNAVAILABLE
    svc_no_docker, store_nd, _, _ = _build_service(
        tmp_path / "nd",
        executors={},
        extra_tools=[json_tool],
        scope_fn=lambda: _load_scope(allowed_tools=["err_tool"]),
    )
    try:
        r_nd = svc_no_docker.execute("err_tool", {"target": "127.0.0.1"})
        assert r_nd.status == Status.ERROR
        assert r_nd.error is not None and r_nd.error.code == ErrorCode.DOCKER_UNAVAILABLE
        assert "docker executor not installed" in r_nd.error.message
    finally:
        store_nd.close()

    # 2. Exception, non-zero exit, timeout, parser failure, busy gate
    mode = ["exc"]
    gate_started = threading.Event()
    gate_release = threading.Event()

    def _handler(_job: ExecutionJob) -> ExecutorOutput:
        if mode[0] == "exc":
            raise RuntimeError("C:\\secret\\host\\path traceback boom")
        if mode[0] == "nonzero":
            return ExecutorOutput(
                stdout="", stderr="fatal error secret=123", exit_code=2, duration_ms=10
            )
        if mode[0] == "timeout":
            return ExecutorOutput(
                stdout="", stderr="", exit_code=124, timed_out=True, duration_ms=500
            )
        if mode[0] == "bad_parse":
            return ExecutorOutput(
                stdout="{broken", stderr="", exit_code=0, truncated=True, duration_ms=10
            )
        if mode[0] == "slow_busy":
            gate_started.set()
            gate_release.wait(timeout=2.0)
            return ExecutorOutput(stdout='{"ok": 1}', exit_code=0, duration_ms=10)
        return ExecutorOutput(stdout='{"ok": 1}', exit_code=0, duration_ms=10)

    svc, store, _, storage = _build_service(
        tmp_path / "errs",
        executors={"docker": FakeExecutor(_handler)},
        extra_tools=[json_tool],
        scope_fn=lambda: _load_scope(allowed_tools=["err_tool"]),
        policies_fn=lambda: _load_policies(
            queue_timeout_s=0, dedup={"enabled": False, "window_seconds": 0}
        ),
    )
    try:
        r_exc = svc.execute("err_tool", {"target": "127.0.0.1"})
        assert r_exc.status == Status.ERROR
        assert r_exc.error is not None and r_exc.error.code == ErrorCode.INTERNAL_ERROR
        assert "C:\\secret" not in r_exc.error.message

        mode[0] = "nonzero"
        r_nz = svc.execute("err_tool", {"target": "127.0.0.1"})
        assert r_nz.status == Status.TOOL_FAILED
        assert r_nz.error is not None and r_nz.error.code == ErrorCode.TOOL_FAILED
        assert r_nz.evidence_file is not None
        assert len(r_nz.artifacts) == 2
        stderr_art = next(a for a in r_nz.artifacts if a.kind == "stderr")
        assert "123" not in (storage / stderr_art.path).read_text(encoding="utf-8")

        mode[0] = "timeout"
        r_to = svc.execute("err_tool", {"target": "127.0.0.1"})
        assert r_to.status == Status.TIMEOUT
        assert r_to.error is not None and r_to.error.code == ErrorCode.TIMEOUT
        assert r_to.error.retryable is True

        mode[0] = "bad_parse"
        r_pf = svc.execute("err_tool", {"target": "127.0.0.1"})
        assert r_pf.status == Status.TOOL_FAILED
        assert r_pf.error is not None and r_pf.error.code == ErrorCode.PARSE_FAILED
        assert len(r_pf.artifacts) == 1  # raw stdout stored even on parse failure

        mode[0] = "slow_busy"
        holder = threading.Thread(target=svc.execute, args=("err_tool", {"target": "127.0.0.1"}))
        holder.start()
        assert gate_started.wait(timeout=1.5)
        r_busy = svc.execute("err_tool", {"target": "127.0.0.1"})
        gate_release.set()
        holder.join()
        assert r_busy.status == Status.BUSY
        assert r_busy.error is not None and r_busy.error.code == ErrorCode.BUSY
    finally:
        store.close()


def test_mock_mode_keeps_scope_policy_and_audit_active(tmp_path: Path) -> None:
    burp_tool = {
        "schema_version": 1,
        "name": "burp_proxy_history",
        "description": "Read mock proxy history for in-scope host.",
        "kind": "host_adapter",
        "opsec": "QUIET",
        "adapter": "burp",
        "operation": "proxy_history",
        "ports_agnostic": True,
        "inputs": [{"name": "target", "type": "target", "description": "Host", "required": True}],
    }
    mock_exec = MockExecutor(MOCK_FIXTURES_DIR)
    svc, store, _audit, storage = _build_service(
        tmp_path,
        executors={"docker": mock_exec, "burp": mock_exec},
        extra_tools=[burp_tool],
        adapters={"burp": AdapterEntry(name="burp", description="Burp")},
        mock_mode=True,
    )
    try:
        r_nmap = svc.execute("run_nmap", {"target": "127.0.0.1", "profile": "quick"})
        assert r_nmap.status == Status.SUCCESS
        assert r_nmap.metadata.mock is True
        assert r_nmap.data["summary"]["open_ports"] == 1

        # Out-of-scope still denied even in mock mode
        r_oos = svc.execute("run_nmap", {"target": "8.8.8.8"})
        assert r_oos.status == Status.DENIED

        # Mock fixture for burp works too
        r_burp = svc.execute("burp_proxy_history", {"target": "127.0.0.1"})
        assert r_burp.status == Status.SUCCESS
        assert r_burp.data["count"] == 1

        audit_path = storage / "audit_logs" / "audit.jsonl"
        audit_lines = audit_path.read_text(encoding="utf-8").splitlines()
        assert len(audit_lines) == 3
    finally:
        store.close()
