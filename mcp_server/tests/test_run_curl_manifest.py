"""Manifest, argv, input-safety, approval, scope, and conformance tests for run_curl (S5)."""

from __future__ import annotations

import ipaddress
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from mcp_server.core.approval_manager import ApprovalManager
from mcp_server.core.artifact_manager import ArtifactManager
from mcp_server.core.audit_logger import AuditLogger
from mcp_server.core.errors import ErrorCode, PipelineStop, Status
from mcp_server.core.execution_service import ExecutionService
from mcp_server.core.manifest_loader import load_manifest_file
from mcp_server.core.manifest_validator import validate_loaded_tools
from mcp_server.core.models import (
    DedupPolicy,
    ExecutionJob,
    ExecutorOutput,
    Policies,
    ScopeConfig,
    ToolManifest,
)
from mcp_server.core.registry import Registry
from mcp_server.core.result_normalizer import ResultNormalizer
from mcp_server.core.scope_checker import ScopeDecision, parse_url
from mcp_server.core.state_store import StateStore
from mcp_server.core.tool_factory import build_argv, normalize_inputs, resolve_profile

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
CONFIG_DIR = REPO_ROOT / "mcp_server" / "config"
SCHEMAS_DIR = REPO_ROOT / "mcp_server" / "schemas"
LEGACY_SCOPE_PATH = REPO_ROOT / "mcp_server" / "tests" / "fixtures" / "scope_legacy.json"
EXPECTED_CURL_IMAGE = "neuropwn/curl:8.14.1-r1"


def _policies() -> Policies:
    return Policies.model_validate(
        json.loads((CONFIG_DIR / "policies.json").read_text(encoding="utf-8"))
    )


def _load_curl_manifest() -> ToolManifest:
    policies = _policies()
    loaded, load_issues = load_manifest_file(CONFIG_DIR / "tools.jsonl")
    assert not load_issues
    valid, val_issues = validate_loaded_tools(loaded, policies)
    assert not val_issues
    by_name = {item.manifest.name: item.manifest for item in valid}
    assert "run_curl" in by_name
    return by_name["run_curl"]


def _offline_resolver(host: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    if host in {"localhost", "127.0.0.1"}:
        return [ipaddress.ip_address("127.0.0.1")]
    return [ipaddress.ip_address("93.184.216.34")]


def _url_dec(url: str) -> ScopeDecision:
    parsed = parse_url(url)
    return ScopeDecision(
        normalized=parsed.normalized,
        host=parsed.host,
        port=parsed.port,
        ips=[ipaddress.ip_address("127.0.0.1")],
        is_ip=parsed.is_ip,
    )


class _RecordingExecutor:
    def __init__(self) -> None:
        self.calls: list[ExecutionJob] = []

    def run(self, job: ExecutionJob) -> ExecutorOutput:
        self.calls.append(job)
        return ExecutorOutput(
            stdout="HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}",
            stderr="",
            exit_code=0,
            duration_ms=5,
        )


def test_run_curl_manifest_valid_and_image_tag_matches_dockerfile() -> None:
    m = _load_curl_manifest()
    assert m.image == EXPECTED_CURL_IMAGE
    assert m.image_build == "docker/images/curl"
    assert m.profile_alias == "method"
    assert m.default_profile == "GET"
    assert m.destructive is False
    assert m.capabilities == []
    assert m.output is not None and m.output.parser == "http_response"
    assert m.profiles is not None
    assert set(m.profiles.keys()) == {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}
    for write_m in ("POST", "PUT", "PATCH", "DELETE"):
        assert m.profiles[write_m].destructive in (None, False)
    # Verify Dockerfile LABEL matches manifest image tag
    df = (REPO_ROOT / "docker" / "images" / "curl" / "Dockerfile").read_text(encoding="utf-8")
    assert 'org.opencontainers.image.version="8.14.1-r1"' in df


def test_run_curl_exact_argv_per_method_with_headers_and_body() -> None:
    m = _load_curl_manifest()
    url = "http://127.0.0.1:3000/api/items"

    # GET
    norm_get = normalize_inputs(
        m,
        "GET",
        {"url": url, "method": "GET", "headers": {"Accept": "application/json"}},
    )
    argv_get = build_argv(m, "GET", norm_get, {"url": _url_dec(url)}, rate=10)
    assert argv_get == [
        "-sS",
        "-g",
        "--path-as-is",
        "-i",
        "--max-redirs",
        "0",
        "--max-time",
        "20",
        "--proto",
        "=http,https",
        "-X",
        "GET",
        "-H",
        "Accept: application/json",
        url,
    ]

    # HEAD uses -I (no -i / -X HEAD)
    norm_head = normalize_inputs(m, "HEAD", {"url": url, "method": "HEAD"})
    argv_head = build_argv(m, "HEAD", norm_head, {"url": _url_dec(url)}, rate=10)
    assert "-I" in argv_head
    assert "-i" not in argv_head
    assert "-X" not in argv_head
    assert argv_head[-1] == url

    # POST with headers and leading-dash body (kept as ONE argv element after --data-raw)
    norm_post = normalize_inputs(
        m,
        "POST",
        {
            "url": url,
            "method": "POST",
            "headers": {"Content-Type": "application/json"},
            "body": "-oN /tmp/x; id",
        },
    )
    argv_post = build_argv(m, "POST", norm_post, {"url": _url_dec(url)}, rate=10)
    assert argv_post == [
        "-sS",
        "-g",
        "--path-as-is",
        "-i",
        "--max-redirs",
        "0",
        "--max-time",
        "20",
        "--proto",
        "=http,https",
        "-X",
        "POST",
        "-H",
        "Content-Type: application/json",
        "--data-raw",
        "-oN /tmp/x; id",
        url,
    ]
    # Forbidden flags never present
    for bad_flag in ("-L", "--location", "-K", "--proxy", "-o", "-T", "--upload-file", "-F"):
        assert bad_flag not in argv_post


def test_run_curl_input_security_rejections_and_examples_conformance() -> None:
    m = _load_curl_manifest()
    url = "http://127.0.0.1:3000/"

    # Body on GET / HEAD / OPTIONS -> INVALID_INPUT
    for read_method in ("GET", "HEAD", "OPTIONS"):
        with pytest.raises(PipelineStop) as exc_info:
            normalize_inputs(m, read_method, {"url": url, "method": read_method, "body": "x"})
        assert exc_info.value.code == ErrorCode.INVALID_INPUT

    # Sending 'profile' instead of 'method' -> INVALID_INPUT
    with pytest.raises(PipelineStop) as exc_info:
        resolve_profile(m, {"url": url, "profile": "GET"})
    assert exc_info.value.code == ErrorCode.INVALID_INPUT

    # Hostile headers, URLs with creds/non-http/spaces
    bad_inputs: list[dict[str, Any]] = [
        {"url": url, "headers": {"X-Bad": "a\r\nInjected: 1"}},
        {"url": url, "headers": {"hOsT": "evil.com"}},
        {"url": url, "headers": {"Content-Length": "5"}},
        {"url": "http://user:pass@127.0.0.1:3000/"},
        {"url": "ftp://127.0.0.1/file"},
        {"url": "file:///etc/passwd"},
        {"url": "http://127.0.0.1:3000/a b"},
    ]
    for bad in bad_inputs:
        with pytest.raises(PipelineStop) as exc_info:
            prof = resolve_profile(m, bad)
            normalize_inputs(m, prof, bad)
        assert exc_info.value.code == ErrorCode.INVALID_INPUT, f"Bad input accepted: {bad}"

    # Conformance: every run_curl example in examples.json
    examples = json.loads((SCHEMAS_DIR / "examples.json").read_text(encoding="utf-8"))["requests"]
    valid_count = 0
    for name, req in examples["valid"].items():
        if req["tool"] == "run_curl":
            prof = resolve_profile(m, req["arguments"])
            norm = normalize_inputs(m, prof, req["arguments"])
            assert norm["profile"] == req["arguments"].get("method", "GET"), name
            valid_count += 1
    invalid_count = 0
    for name, req in examples["invalid_with_reason"].items():
        if req.get("tool") == "run_curl":
            with pytest.raises(PipelineStop) as exc_info:
                prof = resolve_profile(m, req["arguments"])
                normalize_inputs(m, prof, req["arguments"])
            assert exc_info.value.code == ErrorCode.INVALID_INPUT, name
            invalid_count += 1
    assert valid_count == 2
    assert invalid_count == 4


def test_run_curl_approval_scope_and_allowed_ports_enforcement(tmp_path: Path) -> None:
    policies = _policies().model_copy(
        update={"dedup": DedupPolicy(enabled=False, window_seconds=0)}
    )
    loaded, _ = load_manifest_file(CONFIG_DIR / "tools.jsonl")
    valid, issues = validate_loaded_tools(loaded, policies)
    assert not issues
    registry = Registry(valid)

    raw_scope = json.loads(LEGACY_SCOPE_PATH.read_text(encoding="utf-8"))
    raw_scope["allowed_tools"] = ["run_curl"]
    raw_scope["allow_private_ips"] = True
    scope_box = [ScopeConfig.model_validate(raw_scope)]

    now = [datetime(2026, 12, 6, 12, 0, tzinfo=UTC)]
    storage = tmp_path / "storage"
    store = StateStore(storage / "state.db", clock=lambda: now[0])
    rec = _RecordingExecutor()
    svc = ExecutionService(
        registry=registry,
        executors={"docker": rec},
        scope_loader=lambda: scope_box[0],
        policies_loader=lambda: policies,
        state_store=store,
        audit=AuditLogger(storage / "audit.jsonl"),
        artifacts=ArtifactManager(storage, policies),
        normalizer=ResultNormalizer(),
        clock=lambda: now[0],
        resolver=_offline_resolver,
        mock_mode=False,
    )
    try:
        # 1. GET, HEAD, OPTIONS run directly without approval
        for method in ("GET", "HEAD", "OPTIONS"):
            r = svc.execute("run_curl", {"url": "http://127.0.0.1:3000/", "method": method})
            assert r.status == Status.SUCCESS, f"{method} failed: {r.error}"
        assert len(rec.calls) == 3

        # 2. POST, PUT, PATCH, DELETE require human approval first, then run once approved
        mgr = ApprovalManager(store, scope_box[0], clock=lambda: now[0])
        for method in ("POST", "PUT", "PATCH", "DELETE"):
            r1 = svc.execute("run_curl", {"url": "http://127.0.0.1:3000/api", "method": method})
            assert r1.status == Status.APPROVAL_REQUIRED
            assert r1.approval is not None
            mgr.approve(r1.approval.approval_id, decided_by="aly")
            r2 = svc.execute("run_curl", {"url": "http://127.0.0.1:3000/api", "method": method})
            assert r2.status == Status.SUCCESS
            assert r2.approval is None
        assert len(rec.calls) == 7

        # 3. Custom blocked_http_methods_without_approval in scope (e.g. block OPTIONS too)
        scope_box[0] = scope_box[0].model_copy(
            update={"blocked_http_methods_without_approval": ["OPTIONS", "PUT", "DELETE", "PATCH"]}
        )
        r_opt = svc.execute("run_curl", {"url": "http://127.0.0.1:3000/", "method": "OPTIONS"})
        assert r_opt.status == Status.APPROVAL_REQUIRED

        # 4. Out-of-scope URL never reaches executor
        before = len(rec.calls)
        r_oos = svc.execute("run_curl", {"url": "https://evil.example.com/", "method": "GET"})
        assert r_oos.status == Status.DENIED
        assert r_oos.error is not None and r_oos.error.code == ErrorCode.SCOPE_DENIED
        assert len(rec.calls) == before

        # 5. allowed_ports enforced via URL port
        scope_box[0] = scope_box[0].model_copy(
            update={
                "allowed_ports": ["3000"],
                "blocked_http_methods_without_approval": ["PUT", "DELETE", "PATCH"],
            }
        )
        r_bad_port = svc.execute("run_curl", {"url": "http://127.0.0.1:8080/", "method": "GET"})
        assert r_bad_port.status == Status.DENIED
        assert r_bad_port.error is not None and r_bad_port.error.code == ErrorCode.PORT_DENIED
        r_ok_port = svc.execute("run_curl", {"url": "http://127.0.0.1:3000/", "method": "GET"})
        assert r_ok_port.status == Status.SUCCESS
    finally:
        store.close()
