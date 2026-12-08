"""Contract conformance tests for S2 (Amendment A1) against authored JSON Schemas."""

from __future__ import annotations

import ipaddress
import json
import os
import shutil
import sys
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from pydantic import ValidationError

from mcp_server.core.approval_manager import ApprovalManager
from mcp_server.core.artifact_manager import ArtifactManager
from mcp_server.core.audit_logger import AuditLogger
from mcp_server.core.errors import ErrorCode, PipelineStop, Status
from mcp_server.core.execution_service import ExecutionService, MockExecutor
from mcp_server.core.manifest_loader import load_manifest_file
from mcp_server.core.models import (
    ExecutionJob,
    ExecutionResult,
    ExecutorOutput,
    Policies,
    load_scope,
)
from mcp_server.core.registry import Registry
from mcp_server.core.result_normalizer import ResultNormalizer
from mcp_server.core.state_store import StateStore
from mcp_server.core.tool_factory import normalize_inputs, resolve_profile

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
SCHEMAS_DIR = REPO_ROOT / "mcp_server" / "schemas"
SHIPPED_CONFIG = REPO_ROOT / "mcp_server" / "config"
MOCK_FIXTURES_DIR = REPO_ROOT / "mcp_server" / "tests" / "fixtures" / "mock"


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _request_schema() -> dict[str, Any]:
    return _load_json(SCHEMAS_DIR / "execution_request.json")


def _result_schema() -> dict[str, Any]:
    return _load_json(SCHEMAS_DIR / "execution_result.json")


def _examples() -> dict[str, Any]:
    return _load_json(SCHEMAS_DIR / "examples.json")


def _offline_resolver(host: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    if host in {"localhost", "127.0.0.1"}:
        return [ipaddress.ip_address("127.0.0.1")]
    return [ipaddress.ip_address("93.184.216.34")]


class _FakeExecutor:
    def __init__(self, handler: Any) -> None:
        self._handler = handler

    def run(self, job: ExecutionJob) -> ExecutorOutput:
        return self._handler(job)


def _assert_matches_result_schema(
    validator: Draft202012Validator,
    result: ExecutionResult,
    label: str,
) -> dict[str, Any]:
    payload = result.model_dump(mode="json")
    errors = list(validator.iter_errors(payload))
    assert not errors, (
        f"Result for {label!r} failed execution_result.json schema validation: "
        + "; ".join(err.message for err in errors)
    )
    return payload


def test_authored_schemas_pass_draft_2020_12_check() -> None:
    """Both authored contract schemas must be valid Draft 2020-12 JSON Schemas."""
    Draft202012Validator.check_schema(_request_schema())
    Draft202012Validator.check_schema(_result_schema())


def test_examples_json_against_official_jsonschema_validator() -> None:
    """Official jsonschema Draft202012Validator agrees with all examples.json cases."""
    ex = _examples()
    req_validator = Draft202012Validator(_request_schema())
    res_validator = Draft202012Validator(_result_schema())

    valid_reqs = ex["requests"]["valid"]
    invalid_reqs = ex["requests"]["invalid_with_reason"]
    valid_res = ex["results"]["valid"]
    invalid_res = ex["results"]["invalid_with_reason"]

    for name, item in valid_reqs.items():
        errs = list(req_validator.iter_errors(item))
        assert not errs, f"VALID request {name!r} rejected by schema: {[e.message for e in errs]}"

    for name, item in invalid_reqs.items():
        assert not req_validator.is_valid(item), f"INVALID request {name!r} accepted by schema"

    for name, item in valid_res.items():
        errs = list(res_validator.iter_errors(item))
        assert not errs, f"VALID result {name!r} rejected by schema: {[e.message for e in errs]}"

    for name, item in invalid_res.items():
        assert not res_validator.is_valid(item), f"INVALID result {name!r} accepted by schema"

    print(
        f"Official Draft202012Validator checked: "
        f"{len(valid_reqs)} valid + {len(invalid_reqs)} invalid requests, "
        f"{len(valid_res)} valid + {len(invalid_res)} invalid results."
    )


def test_valid_result_examples_round_trip_with_pydantic() -> None:
    """Every VALID result in examples.json validates and round-trips to an equal dict."""
    valid_res = _examples()["results"]["valid"]
    for name, example in valid_res.items():
        model = ExecutionResult.model_validate(example)
        dumped = model.model_dump(mode="json")
        assert dumped == example, f"Round-trip mismatch for VALID result {name!r}"
    print(f"Checked {len(valid_res)} VALID result examples with ExecutionResult.")


def test_invalid_result_examples_rejected_by_pydantic() -> None:
    """Every INVALID result in examples.json must fail ExecutionResult validation."""
    invalid_res = _examples()["results"]["invalid_with_reason"]
    failed_to_raise: list[str] = []
    for name, example in invalid_res.items():
        try:
            ExecutionResult.model_validate(example)
        except ValidationError:
            continue
        failed_to_raise.append(name)
        print(f"FAILED TO RAISE ValidationError for INVALID result: {name!r}")

    print(f"Checked {len(invalid_res)} INVALID result examples with ExecutionResult.")
    assert not failed_to_raise, f"Examples unexpectedly accepted: {failed_to_raise}"


def test_evidence_file_must_match_one_artifact_path() -> None:
    """Model-only invariant: evidence_file must equal path of one listed artifact."""
    example = dict(_examples()["results"]["valid"]["success: nmap found a port"])
    example["evidence_file"] = (
        "evidence/neuropwn-local-lab/exec-20261205T101500Z-1a2b3c4d/other.txt"
    )
    with pytest.raises(ValidationError):
        ExecutionResult.model_validate(example)


_SCHEMA_ONLY_INVALID_REQUESTS = frozenset(
    {
        "ffuf directory scan without FUZZ",
        "ffuf vhost without vhost_domain",
    }
)


def test_request_examples_for_registered_tools_and_list_skipped() -> None:
    """Registered tools accept valid requests and reject invalid ones; skipped tools are listed."""
    loaded, issues = load_manifest_file(SHIPPED_CONFIG / "tools.jsonl")
    assert not issues
    registry = Registry(loaded)

    ex = _examples()["requests"]
    skipped_tools: set[str] = set()
    checked_valid = 0
    checked_invalid = 0

    for name, req in ex["valid"].items():
        tool_name = req["tool"]
        entry = registry.get(tool_name)
        if entry is None:
            skipped_tools.add(tool_name)
            continue
        profile = resolve_profile(entry.manifest, req["arguments"])
        norm = normalize_inputs(entry.manifest, profile, req["arguments"])
        assert isinstance(norm, dict), f"VALID request {name!r} did not normalize to dict"
        checked_valid += 1

    for name, req in ex["invalid_with_reason"].items():
        tool_name = req.get("tool", "")
        entry = registry.get(tool_name)
        if entry is None:
            skipped_tools.add(tool_name)
            continue
        if name in _SCHEMA_ONLY_INVALID_REQUESTS:
            # Contract-invalid under the request JSON Schema's cross-field rules
            # (e.g. ffuf url without FUZZ, vhost without vhost_domain) which
            # normalize_inputs intentionally accepts once wordlist is optional
            # with a default. Invalidity is asserted against the schema by
            # test_examples_json_against_official_jsonschema_validator.
            checked_invalid += 1
            continue
        if set(req.keys()) != {"tool", "arguments"}:
            # Envelope-level violation (e.g. top-level approve or missing arguments).
            if "arguments" not in req:
                with pytest.raises(PipelineStop) as exc_info:
                    profile = resolve_profile(entry.manifest, None)
                    normalize_inputs(entry.manifest, profile, None)
                assert exc_info.value.code == ErrorCode.INVALID_INPUT
            checked_invalid += 1
            continue
        with pytest.raises(PipelineStop) as exc_info:
            profile = resolve_profile(entry.manifest, req["arguments"])
            normalize_inputs(entry.manifest, profile, req["arguments"])
        assert exc_info.value.code == ErrorCode.INVALID_INPUT, (
            f"INVALID request {name!r} raised {exc_info.value.code} instead of INVALID_INPUT"
        )
        checked_invalid += 1

    print(
        f"Request examples checked for registered tools: "
        f"{checked_valid} valid, {checked_invalid} invalid. "
        f"Skipped tools (not yet in tools.jsonl): {sorted(skipped_tools)}"
    )
    assert checked_valid >= 2
    assert checked_invalid >= 7
    assert "run_nmap" not in skipped_tools


def test_real_pipeline_all_nine_statuses_conform_to_schema(tmp_path: Path) -> None:
    """Real ExecutionService results for all 9 statuses validate against execution_result.json."""
    validator = Draft202012Validator(_result_schema())
    policies = Policies.model_validate(_load_json(SHIPPED_CONFIG / "policies.json"))
    scope = load_scope(SHIPPED_CONFIG / "scope.example.json").model_copy(
        update={"allow_private_ips": True, "max_rate_rps": 100}
    )

    loaded, issues = load_manifest_file(SHIPPED_CONFIG / "tools.jsonl")
    assert not issues
    registry = Registry(loaded)

    now = [datetime(2026, 12, 6, 10, 0, 0, tzinfo=UTC)]
    storage_mock = tmp_path / "storage_mock"
    store_mock = StateStore(storage_mock / "state.db", clock=lambda: now[0])
    artifacts_mock = ArtifactManager(storage_mock, policies)
    audit_mock = AuditLogger(storage_mock / "audit.jsonl")

    svc_mock = ExecutionService(
        registry=registry,
        executors={"docker": MockExecutor(MOCK_FIXTURES_DIR)},
        scope_loader=lambda: scope,
        policies_loader=lambda: policies,
        state_store=store_mock,
        audit=audit_mock,
        artifacts=artifacts_mock,
        normalizer=ResultNormalizer(),
        clock=lambda: now[0],
        resolver=_offline_resolver,
        mock_mode=True,
    )

    seen_statuses: set[Status] = set()
    try:
        # 1. success (mock mode -> must write stdout.txt evidence file)
        r_success = svc_mock.execute("run_nmap", {"target": "127.0.0.1", "profile": "quick"})
        assert r_success.status == Status.SUCCESS
        assert r_success.evidence_file is not None
        ev_path = storage_mock / r_success.evidence_file
        assert ev_path.is_file(), f"Mock evidence_file missing on disk: {ev_path}"
        assert json.loads(ev_path.read_text(encoding="utf-8"))["summary"]["open_ports"] == 1
        _assert_matches_result_schema(validator, r_success, "success")
        seen_statuses.add(r_success.status)

        # 2. deduplicated (copies evidence_file & artifacts from original run)
        r_dedup = svc_mock.execute("run_nmap", {"target": "127.0.0.1", "profile": "quick"})
        assert r_dedup.status == Status.DEDUPLICATED
        assert r_dedup.deduplicated_from == r_success.execution_id
        assert r_dedup.evidence_file == r_success.evidence_file
        assert r_dedup.artifacts == r_success.artifacts
        _assert_matches_result_schema(validator, r_dedup, "deduplicated")
        seen_statuses.add(r_dedup.status)

        # 3. invalid_input (bad arg + unknown tool)
        r_inv = svc_mock.execute("run_nmap", {"target": "-iL"})
        assert r_inv.status == Status.INVALID_INPUT
        assert r_inv.data is None and r_inv.evidence_file is None and r_inv.artifacts == []
        _assert_matches_result_schema(validator, r_inv, "invalid_input")
        r_unk = svc_mock.execute("no_such_tool", {"target": "127.0.0.1"})
        assert r_unk.status == Status.INVALID_INPUT
        _assert_matches_result_schema(validator, r_unk, "invalid_input:unknown_tool")
        seen_statuses.add(r_inv.status)

        # 4. denied (out of scope)
        r_denied = svc_mock.execute("run_nmap", {"target": "8.8.8.8", "profile": "quick"})
        assert r_denied.status == Status.DENIED
        assert r_denied.data is None and r_denied.evidence_file is None and r_denied.artifacts == []
        _assert_matches_result_schema(validator, r_denied, "denied")
        seen_statuses.add(r_denied.status)

        # 5. approval_required (full_tcp is LOUD + approval=required)
        r_appr = svc_mock.execute("run_nmap", {"target": "127.0.0.1", "profile": "full_tcp"})
        assert r_appr.status == Status.APPROVAL_REQUIRED
        assert r_appr.approval is not None
        assert r_appr.approval.state.value == "pending"
        assert r_appr.approval.expires_at.endswith("Z")
        assert r_appr.evidence_file is None and r_appr.artifacts == []
        _assert_matches_result_schema(validator, r_appr, "approval_required")
        seen_statuses.add(r_appr.status)

        # Approving and re-running yields success with approval=None
        mgr = ApprovalManager(store_mock, scope, clock=lambda: now[0])
        mgr.approve(r_appr.approval.approval_id, decided_by="tester")
        r_after_appr = svc_mock.execute("run_nmap", {"target": "127.0.0.1", "profile": "full_tcp"})
        assert r_after_appr.status == Status.SUCCESS
        assert r_after_appr.approval is None
        _assert_matches_result_schema(validator, r_after_appr, "success_after_approval")
    finally:
        store_mock.close()

    # Fake executor scenarios for tool_failed, timeout, busy, and error
    mode = ["nonzero"]
    gate_started = threading.Event()
    gate_release = threading.Event()

    def _fake_handler(_job: ExecutionJob) -> ExecutorOutput:
        if mode[0] == "nonzero":
            return ExecutorOutput(stdout="", stderr="scan failed", exit_code=2, duration_ms=10)
        if mode[0] == "timeout":
            return ExecutorOutput(
                stdout="", stderr="", exit_code=124, timed_out=True, duration_ms=500
            )
        if mode[0] == "slow":
            gate_started.set()
            gate_release.wait(timeout=2.0)
            return ExecutorOutput(stdout="", stderr="done", exit_code=1, duration_ms=10)
        return ExecutorOutput(stdout="", stderr="", exit_code=1, duration_ms=1)

    policies_no_dedup = Policies.model_validate(
        {
            **_load_json(SHIPPED_CONFIG / "policies.json"),
            "queue_timeout_s": 0,
            "dedup": {"enabled": False, "window_seconds": 0},
        }
    )
    storage_fake = tmp_path / "storage_fake"
    store_fake = StateStore(storage_fake / "state.db", clock=lambda: now[0])
    svc_fake = ExecutionService(
        registry=registry,
        executors={"docker": _FakeExecutor(_fake_handler)},
        scope_loader=lambda: scope,
        policies_loader=lambda: policies_no_dedup,
        state_store=store_fake,
        audit=AuditLogger(storage_fake / "audit.jsonl"),
        artifacts=ArtifactManager(storage_fake, policies_no_dedup),
        normalizer=ResultNormalizer(),
        clock=lambda: now[0],
        resolver=_offline_resolver,
        mock_mode=False,
    )
    try:
        # 6. tool_failed (even with empty stdout, stdout.txt must be stored)
        mode[0] = "nonzero"
        r_fail = svc_fake.execute("run_nmap", {"target": "127.0.0.1", "profile": "quick"})
        assert r_fail.status == Status.TOOL_FAILED
        assert r_fail.evidence_file is not None
        assert (storage_fake / r_fail.evidence_file).is_file()
        _assert_matches_result_schema(validator, r_fail, "tool_failed")
        seen_statuses.add(r_fail.status)

        # 7. timeout (even with empty stdout, stdout.txt must be stored)
        mode[0] = "timeout"
        r_to = svc_fake.execute("run_nmap", {"target": "127.0.0.1", "profile": "quick"})
        assert r_to.status == Status.TIMEOUT
        assert r_to.evidence_file is not None
        assert (storage_fake / r_to.evidence_file).is_file()
        _assert_matches_result_schema(validator, r_to, "timeout")
        seen_statuses.add(r_to.status)

        # 8. busy
        mode[0] = "slow"
        holder = threading.Thread(
            target=svc_fake.execute,
            args=("run_nmap", {"target": "127.0.0.1", "profile": "quick"}),
        )
        holder.start()
        assert gate_started.wait(timeout=2.0)
        r_busy = svc_fake.execute("run_nmap", {"target": "127.0.0.1", "profile": "quick"})
        gate_release.set()
        holder.join()
        assert r_busy.status == Status.BUSY
        assert r_busy.evidence_file is None and r_busy.artifacts == []
        _assert_matches_result_schema(validator, r_busy, "busy")
        seen_statuses.add(r_busy.status)
    finally:
        store_fake.close()

    # 9. error (no docker executor)
    storage_err = tmp_path / "storage_err"
    store_err = StateStore(storage_err / "state.db", clock=lambda: now[0])
    svc_err = ExecutionService(
        registry=registry,
        executors={},
        scope_loader=lambda: scope,
        policies_loader=lambda: policies_no_dedup,
        state_store=store_err,
        audit=AuditLogger(storage_err / "audit.jsonl"),
        artifacts=ArtifactManager(storage_err, policies_no_dedup),
        normalizer=ResultNormalizer(),
        clock=lambda: now[0],
        resolver=_offline_resolver,
        mock_mode=False,
    )
    try:
        r_err = svc_err.execute("run_nmap", {"target": "127.0.0.1", "profile": "quick"})
        assert r_err.status == Status.ERROR
        assert r_err.error is not None and r_err.error.code == ErrorCode.DOCKER_UNAVAILABLE
        assert r_err.evidence_file is None and r_err.artifacts == []
        _assert_matches_result_schema(validator, r_err, "error")
        seen_statuses.add(r_err.status)
    finally:
        store_err.close()

    assert seen_statuses == set(Status), f"Missing statuses: {set(Status) - seen_statuses}"


@pytest.mark.anyio
async def test_mcp_stdio_mock_call_conforms_to_result_schema_and_writes_evidence(
    tmp_path: Path,
) -> None:
    """Real MCP stdio call in mock mode returns schema-valid JSON with existing evidence_file."""
    cfg_dir = tmp_path / "config"
    storage_dir = tmp_path / "storage"
    cfg_dir.mkdir()
    shutil.copy(SHIPPED_CONFIG / "tools.jsonl", cfg_dir / "tools.jsonl")
    shutil.copy(SHIPPED_CONFIG / "policies.json", cfg_dir / "policies.json")
    scope = _load_json(SHIPPED_CONFIG / "scope.example.json")
    scope["mcp"]["allow_private_ips"] = True
    (cfg_dir / "scope.json").write_text(json.dumps(scope), encoding="utf-8")

    env = os.environ.copy()
    env["NEUROPWN_CONFIG_DIR"] = str(cfg_dir)
    env["NEUROPWN_STORAGE_DIR"] = str(storage_dir)
    env["NEUROPWN_LOG_LEVEL"] = "WARNING"
    env.pop("NEUROPWN_SCOPE_FILE", None)

    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "mcp_server.main", "--mock", "--transport", "stdio"],
        env=env,
        cwd=str(REPO_ROOT),
    )

    validator = Draft202012Validator(_result_schema())
    async with stdio_client(params) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            await session.initialize()
            call_res = await session.call_tool(
                "run_nmap",
                {"target": "127.0.0.1", "profile": "quick"},
            )
            assert call_res.is_error is False
            payload = json.loads(call_res.content[0].text)
            errors = list(validator.iter_errors(payload))
            assert not errors, f"MCP stdio result failed schema: {[e.message for e in errors]}"
            model = ExecutionResult.model_validate(payload)
            assert model.evidence_file is not None
            ev_path = storage_dir / model.evidence_file
            assert ev_path.is_file(), f"Evidence file does not exist on disk: {ev_path}"


def test_docs_external_contract_matches_authored_schema_verbatim() -> None:
    """docs copy of the request schema must mirror the authored schema byte-for-byte."""
    authored = (SCHEMAS_DIR / "execution_request.json").read_bytes()
    mirrored = (
        REPO_ROOT / "docs" / "external_contracts" / "execution_request.json"
    ).read_bytes()
    assert mirrored == authored, (
        "docs/external_contracts/execution_request.json drifted from "
        "mcp_server/schemas/execution_request.json (copy it verbatim)."
    )


_TYPE_REF_BY_INPUT_TYPE = {
    "url": "#/$defs/url",
    "target": "#/$defs/host",
    "port_list": "#/$defs/port_list",
}
_TYPE_NAME_BY_INPUT_TYPE = {
    "text": "string",
    "body": "string",
    "headers": "object",
    "int": "integer",
    "bool": "boolean",
    "float": "number",
}


def test_zero_drift_between_tools_manifest_and_request_schemas() -> None:
    """tools.jsonl and the request schema $defs must agree on every args_* contract."""
    schema = json.loads(
        (SCHEMAS_DIR / "execution_request.json").read_text(encoding="utf-8")
    )
    defs = schema["$defs"]
    loaded, issues = load_manifest_file(SHIPPED_CONFIG / "tools.jsonl")
    assert not issues
    manifests = {entry.manifest.name: entry.manifest for entry in loaded}
    args_defs = {key for key in defs if key.startswith("args_")}
    assert args_defs == {f"args_{name}" for name in manifests}, (
        "args_* <-> registered tool name drift"
    )

    for name, manifest in manifests.items():
        defn = defs[f"args_{name}"]
        props = defn.get("properties", {})
        inputs = {inp.name: inp for inp in manifest.inputs}
        profile_key = (manifest.profile_alias or "profile") if manifest.profiles else None
        expected_props = set(inputs) | ({profile_key} if profile_key else set())
        assert set(props) == expected_props, (
            f"{name}: property drift {sorted(props)} != {sorted(expected_props)}"
        )
        expected_required = {n for n, inp in inputs.items() if inp.required}
        assert set(defn.get("required", [])) == expected_required, (
            f"{name}: required drift"
        )
        assert "oneOf" not in defn, f"{name}: oneOf is not part of the aligned contract"

        for iname, inp in inputs.items():
            prop = props[iname]
            if inp.type in _TYPE_REF_BY_INPUT_TYPE:
                assert prop.get("$ref") == _TYPE_REF_BY_INPUT_TYPE[inp.type], (
                    f"{name}.{iname}: $ref drift ({prop})"
                )
            elif inp.type in _TYPE_NAME_BY_INPUT_TYPE:
                assert prop.get("type") == _TYPE_NAME_BY_INPUT_TYPE[inp.type], (
                    f"{name}.{iname}: type drift ({prop})"
                )
            elif inp.type == "enum":
                assert prop.get("enum") == inp.values, f"{name}.{iname}: enum drift"
            elif inp.type == "enum_list":
                assert prop.get("type") == "array", f"{name}.{iname}: enum_list drift"
                assert prop.get("items", {}).get("enum") == inp.values, (
                    f"{name}.{iname}: enum_list values drift"
                )
            if inp.default is not None:
                assert prop.get("default") == inp.default, (
                    f"{name}.{iname}: default drift"
                )

        if profile_key:
            prof_prop = props[profile_key]
            assert prof_prop.get("enum") == list(manifest.profiles), (
                f"{name}: profile enum drift"
            )
            if manifest.default_profile:
                assert prof_prop.get("default") == manifest.default_profile, (
                    f"{name}: profile default drift"
                )
