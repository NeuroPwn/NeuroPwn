"""Regression tests for security, contract, and functional fixes across NeuroPwn."""

from __future__ import annotations

import ipaddress
import json
import os
import stat
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.agent_loader import AgentLoader
from core.brain import SchemaRegistry
from core.cli import target_in_scope
from core.orchestrator import GlobalState, LeadBoardBridge, MemoryBridge, Orchestrator
from mcp_server.core.docker_runner import build_docker_command
from mcp_server.core.errors import ScopeDenied
from mcp_server.core.models import (
    DockerPolicy,
    ExecutionJob,
    Limits,
    Policies,
    ScopeConfig,
    ToolManifest,
)
from mcp_server.core.scope_checker import ScopeChecker, parse_target
import reporting.report_generator as rg
import verification.poc_bundler as pb
import verification.verifier as vf


def _patch_evidence_roots(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    proj = tmp_path / "proj"
    ev_root = proj / "data" / "evidence"
    ev_root.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(pb, "PROJECT_ROOT", proj)
    monkeypatch.setattr(pb, "EVIDENCE_ROOT", ev_root)
    monkeypatch.setattr(vf, "PROJECT_ROOT", proj)
    monkeypatch.setattr(vf, "EVIDENCE_ROOT", ev_root)
    return proj


def test_poc_capture_and_verify_real_run_curl_shape_and_quoting(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    proj = _patch_evidence_roots(monkeypatch, tmp_path)

    def live_shaped_curl(tool: str, args: dict[str, Any]) -> dict[str, Any]:
        assert tool == "run_curl"
        return {
            "status": "success",
            "data": {
                "request_summary": {"method": args["method"], "url": args["url"]},
                "status_code": 500,
                "response_headers": {
                    "Content-Type": "application/json",
                    "Set-Cookie": "session=supersecret; HttpOnly",
                },
                "body_excerpt": '{"error":"SQLITE_ERROR","session_token":"secret123"}',
                "body_truncated": False,
                "body_bytes": 52,
                "response_sha256": "abc",
                "redirect_location": None,
            },
            "error": None,
        }

    cap = pb.capture_poc_bundle(
        {
            "finding_id": "WEB-101",
            "target": "http://localhost:3000",
            "poc_request": {
                "method": "POST",
                "url": "http://localhost:3000/search",
                "headers": {"Authorization": "Bearer topsecret"},
                "body": "q=' OR 1=1-- $(id)",
            },
        },
        call_tool=live_shaped_curl,
    )
    assert cap["status"] == "success"
    assert cap["evidence_bundle_path"] == "data/evidence/poc_WEB-101/"
    assert "Authorization" in cap["redacted_fields"]
    assert "Set-Cookie" in cap["redacted_fields"]
    assert "session_token" in cap["redacted_fields"]
    # Single quote / subshell inside body must be properly escaped by shlex.quote
    assert "$(id)" in cap["curl_command"]
    assert "'\"'\"'" in cap["curl_command"]
    resp_text = (proj / "data/evidence/poc_WEB-101/response.http").read_text(encoding="utf-8")
    assert "SQLITE_ERROR" in resp_text
    assert "supersecret" not in resp_text
    assert "secret123" not in resp_text

    ver = vf.verify_poc_bundle(
        {
            "evidence_bundle_path": cap["evidence_bundle_path"],
            "confirmation_marker": "SQLITE_ERROR",
        },
        call_tool=live_shaped_curl,
    )
    assert ver["status"] == "success"
    assert ver["marker_in_original"] is True
    assert ver["marker_in_replay"] is True
    assert ver["reproduced"] is True


def test_poc_approval_required_handles_null_data_and_surfaces_id(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _patch_evidence_roots(monkeypatch, tmp_path)

    def approval_curl(tool: str, args: dict[str, Any]) -> dict[str, Any]:
        return {
            "status": "approval_required",
            "data": None,
            "approval": {"approval_id": "appr-feedface", "state": "pending", "expires_at": "2026-12-09T12:00:00Z"},
            "error": {"code": "APPROVAL_REQUIRED", "message": "Human approval required (appr-feedface)"},
        }

    cap = pb.capture_poc_bundle(
        {
            "finding_id": "WEB-102",
            "target": "http://localhost:3000",
            "poc_request": {"method": "POST", "url": "http://localhost:3000/items", "body": "a=1"},
        },
        call_tool=approval_curl,
    )
    assert cap["status"] == "approval_required"
    assert cap["approval_id"] == "appr-feedface"
    assert Orchestrator._wants_approval(cap) is True
    assert Orchestrator._extract_approval_id(cap) == "appr-feedface"


@pytest.mark.parametrize(
    "bad_id",
    ["../escape", "..\\escape", "/abs", "a/b", "a..b", ".hidden", "C:drive", ""],
)
def test_poc_bundler_rejects_traversal_finding_ids(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, bad_id: str
) -> None:
    _patch_evidence_roots(monkeypatch, tmp_path)
    res = pb.capture_poc_bundle(
        {
            "finding_id": bad_id,
            "target": "http://localhost:3000",
            "poc_request": {"method": "GET", "url": "http://localhost:3000/"},
        },
        call_tool=pb.MockToolCaller(),
    )
    assert res["status"] == "invalid_input"
    assert res["evidence_bundle_path"] is None


@pytest.mark.parametrize(
    "bad_path",
    [
        "../outside",
        "data/evidence/../../etc",
        "/etc/passwd",
        "C:\\Windows\\System32",
        "data/reports/foo",
        "data/evidence/",
    ],
)
def test_verifier_rejects_traversal_paths(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, bad_path: str
) -> None:
    _patch_evidence_roots(monkeypatch, tmp_path)
    res = vf.verify_poc_bundle(
        {"evidence_bundle_path": bad_path, "confirmation_marker": "x"},
        call_tool=pb.MockToolCaller(),
    )
    assert res["status"] == "invalid_input"
    assert res["reproduced"] is False


def test_orchestrator_skips_non_executed_memory_logging_and_frames_output(tmp_path: Path) -> None:
    seen_messages: list[dict[str, str]] = []

    class CaptureBrain:
        def __init__(self) -> None:
            self.turns = [
                ("tool_call", {"tool": "query_findings_db", "arguments": {"target": "http://localhost:3000"}}),
                ("tool_call", {"tool": "run_nmap", "arguments": {"target": "127.0.0.1"}}),
                (
                    "final_answer",
                    {
                        "agent": "recon_agent",
                        "status": "blocked",
                        "target": "http://localhost:3000",
                        "opsec_level": "QUIET",
                        "summary": "denied by scope",
                        "recommended_next_agent": None,
                        "errors": ["scope denied"],
                    },
                ),
            ]

        def generate_agent_turn(self, schema_key, system_prompt, messages, **kwargs):
            seen_messages.extend(messages)
            return self.turns.pop(0)

    def denied_handler(tool: str, args: dict[str, Any]) -> dict[str, Any]:
        return {"status": "denied", "error": {"code": "SCOPE_DENIED", "message": "blocked"}}

    db_path = tmp_path / "findings.db"
    mem = MemoryBridge(db_path)
    orch = Orchestrator(
        AgentLoader(ROOT / "agents"),
        CaptureBrain(),
        GlobalState("http://localhost:3000"),
        memory=mem,
        leads=LeadBoardBridge(db_path),
        external_handler=denied_handler,
    )
    orch.run_agent(orch.loader.load("recon_agent"), "scan")

    # Denied call must NOT mark run_nmap as already_executed
    q = mem.query_findings("http://localhost:3000", tool_name="run_nmap")
    assert q["already_executed"] is False
    # Tool outputs passed to model must carry untrusted boundary markers
    framed = [m["content"] for m in seen_messages if "<<<UNTRUSTED_TOOL_OUTPUT" in m.get("content", "")]
    assert framed
    assert all("<<<END_UNTRUSTED_TOOL_OUTPUT" in msg for msg in framed)


def test_global_state_merges_multi_host_ports_and_cve_rag_findings() -> None:
    state = GlobalState("http://localhost:3000")
    state.ingest(
        "recon_agent",
        {
            "services": [
                {"host": "a.lab", "port": 80, "protocol": "tcp", "service": "http"},
                {"host": "b.lab", "port": 80, "protocol": "tcp", "service": "http"},
            ]
        },
    )
    assert len(state.assets["services"]) == 2

    state.ingest(
        "cve_rag_agent",
        {
            "findings": [{"cve_id": "CVE-2021-41773", "severity": "HIGH"}],
        },
    )
    assert any(v.get("cve_id") == "CVE-2021-41773" for v in state.vulnerabilities)


def test_cve_rag_schema_accepts_cve_agent_findings_without_warnings() -> None:
    reg = SchemaRegistry(ROOT / "config" / "output_schemas.json")
    errors, warnings = reg.validate(
        "cve_rag_agent",
        {
            "agent": "cve_rag_agent",
            "status": "success",
            "target": "Apache 2.4.49",
            "opsec_level": "QUIET",
            "summary": "1 CVE matched",
            "recommended_next_agent": None,
            "errors": [],
            "findings": [],
            "no_data": False,
            "confidence": "tool-verified",
            "sources": ["knowledge-base:vulnerabilities"],
        },
    )
    assert errors == []
    assert "unknown field 'findings'" not in " ".join(warnings)


def test_cli_scope_and_config_json_hardened() -> None:
    cfg = json.loads((ROOT / "config" / "config.json").read_text(encoding="utf-8"))
    assert isinstance(cfg, dict)

    scope = {
        "in_scope": ["*.example.com", "10.20.0.0/24", "127.0.0.1"],
        "out_of_scope": ["10.20.0.99", "*.gov"],
    }
    assert target_in_scope("api.example.com", scope)[0] is True
    assert target_in_scope("evilexample.com", scope)[0] is False
    assert target_in_scope("10.20.0.5", scope)[0] is True
    assert target_in_scope("10.20.0.99", scope)[0] is False
    assert target_in_scope("::ffff:127.0.0.1", scope)[0] is True


def test_report_generator_escapes_markdown_and_handles_missing_keys(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(rg, "PROJECT_ROOT", tmp_path)
    monkeypatch.setattr(rg, "REPORTS_ROOT", tmp_path / "data" / "reports")

    res = rg.generate_reports(
        {
            "engagement": {"target": "http://localhost:3000"},
            "proven_findings": [
                {
                    "title": "Injected | Pipe\nNewline",
                    "final_severity": "critical",
                    "poc": {
                        "request_excerpt": "GET / HTTP/1.1\n```evil```\n# Injected",
                        "response_excerpt": "HTTP/1.1 200",
                        "curl_command": "curl 'http://localhost:3000/'",
                    },
                }
            ],
            "suppressed_findings": [],
        }
    )
    assert res["status"] == "success"
    assert any("missing 'finding_id'" in e for e in res["errors"])
    report_md = (tmp_path / res["executive_report_path"]).read_text(encoding="utf-8")
    assert "Injected \\| Pipe Newline" in report_md
    assert "````http" in report_md


@pytest.mark.parametrize(
    "bad_ip",
    [
        "100.100.100.200",
        "168.63.129.16",
        "169.254.169.254",
        "64:ff9b::169.254.169.254",
        "64:ff9b::127.0.0.1",
        "64:ff9b::10.0.0.1",
        "2002:a9fe:a9fe::",
    ],
)
def test_scope_checker_blocks_artex_never_and_transition_ips(bad_ip: str) -> None:
    scope = ScopeConfig.model_validate(
        {
            "schema_version": 1,
            "engagement_id": "test-001",
            "allowed_targets": ["example.com", "0.0.0.0/0", "64:ff9b::/96", "2002::/16"],
            "excluded_targets": [],
            "max_rate_rps": 5,
            "allow_private_ips": False,
        }
    )
    checker = ScopeChecker(scope, resolver=lambda _h: {ipaddress.ip_address(bad_ip)})
    with pytest.raises(ScopeDenied):
        checker.check(parse_target("example.com"))

    with pytest.raises(ScopeDenied):
        checker.check(parse_target(bad_ip))


def test_scope_checker_blocks_cgnat_and_benchmarking_via_dns() -> None:
    scope = ScopeConfig.model_validate(
        {
            "schema_version": 1,
            "engagement_id": "test-001",
            "allowed_targets": ["example.com"],
            "excluded_targets": [],
            "max_rate_rps": 5,
            "allow_private_ips": False,
        }
    )
    for reserved_ip in ("100.64.0.1", "198.18.0.1"):
        checker = ScopeChecker(scope, resolver=lambda _h, ip=reserved_ip: {ipaddress.ip_address(ip)})
        with pytest.raises(ScopeDenied):
            checker.check(parse_target("example.com"))


def test_docker_runner_optional_egress_proxy_and_offline_bypass() -> None:
    base_policies = json.loads((ROOT / "mcp_server" / "config" / "policies.json").read_text(encoding="utf-8"))
    base_policies["docker"]["egress_proxy"] = "http://127.0.0.1:8080"
    policies = Policies.model_validate(base_policies)

    net_manifest = ToolManifest.model_validate(
        {
            "schema_version": 1,
            "name": "run_httpx",
            "description": "Probe one HTTP URL cleanly.",
            "kind": "docker",
            "opsec": "MODERATE",
            "image": "neuropwn/httpx:1.13.0-r1",
            "entrypoint": "httpx",
            "inputs": [{"name": "url", "type": "url", "description": "URL"}],
            "argv": ["-u", {"input": "url"}],
            "output": {"mode": "stdout", "format": "jsonl", "parser": "jsonl"},
        }
    )
    net_job = ExecutionJob(
        execution_id="exec-20261209T120000Z-abcdef12",
        engagement_id="lab-001",
        manifest=net_manifest,
        argv=["-u", "http://127.0.0.1/"],
        inputs={"url": "http://127.0.0.1/"},
        limits=Limits(timeout_s=60, memory_mb=256, cpus=1.0, pids=128, max_output_bytes=100_000),
        rate=2,
    )
    cmd = build_docker_command(net_job, policies, net_job.execution_id, "10001:10001")
    assert "HTTP_PROXY=http://127.0.0.1:8080" in cmd
    assert "HTTPS_PROXY=http://127.0.0.1:8080" in cmd

    offline_manifest = net_manifest.model_copy(update={"name": "run_jwt_scan", "network": "none"})
    offline_job = net_job.model_copy(update={"manifest": offline_manifest})
    offline_cmd = build_docker_command(offline_job, policies, offline_job.execution_id, "10001:10001")
    assert "HTTP_PROXY=http://127.0.0.1:8080" not in offline_cmd


def _symlink_or_patch(
    monkeypatch: pytest.MonkeyPatch,
    link_path: Path,
    target_path: Path,
    *,
    is_dir: bool = False,
) -> None:
    """Create an OS symlink when permitted, or simulate symlink semantics on Windows."""
    try:
        os.symlink(target_path, link_path, target_is_directory=is_dir)
    except (OSError, NotImplementedError):
        if is_dir:
            link_path.mkdir(parents=True, exist_ok=True)
        else:
            link_path.parent.mkdir(parents=True, exist_ok=True)
            link_path.write_text("SIMULATED_SYMLINK", encoding="utf-8")

        real_lstat = os.lstat
        real_resolve = Path.resolve
        link_str = str(link_path)

        def _fake_lstat(p: Any, *args: Any, **kwargs: Any) -> Any:
            st = real_lstat(p, *args, **kwargs)
            if os.path.normcase(os.path.abspath(os.fspath(p))) == os.path.normcase(os.path.abspath(link_str)):
                vals = list(st)
                vals[0] = (st.st_mode & ~0o170000) | stat.S_IFLNK
                return os.stat_result(vals)
            return st

        def _fake_resolve(self: Path, strict: bool = False) -> Path:
            if os.path.normcase(os.path.abspath(os.fspath(self))) == os.path.normcase(os.path.abspath(link_str)):
                return real_resolve(target_path, strict=strict)
            return real_resolve(self, strict=strict)

        monkeypatch.setattr(os, "lstat", _fake_lstat)
        monkeypatch.setattr(Path, "resolve", _fake_resolve)


def test_poc_bundler_rejects_symlinked_bundle_dir(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    proj = _patch_evidence_roots(monkeypatch, tmp_path)
    outside = tmp_path / "outside_dir"
    outside.mkdir()
    evil_dir = proj / "data" / "evidence" / "poc_WEB-SYM"
    _symlink_or_patch(monkeypatch, evil_dir, outside, is_dir=True)

    res = pb.capture_poc_bundle(
        {
            "finding_id": "WEB-SYM",
            "target": "http://localhost:3000",
            "poc_request": {"method": "GET", "url": "http://localhost:3000/"},
        },
        call_tool=pb.MockToolCaller(canned_body="SQLITE_ERROR", canned_status_code=500),
    )
    assert res["status"] == "error"
    assert any("unsafe symlink" in e for e in res["errors"])
    assert res["evidence_bundle_path"] is None
    assert not (outside / "request.http").exists()
    assert not (outside / "response.http").exists()
    assert not (outside / "meta.json").exists()


@pytest.mark.parametrize("victim_file", ["meta.json", "response.http"])
def test_verifier_rejects_symlinked_meta_or_response(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, victim_file: str
) -> None:
    proj = _patch_evidence_roots(monkeypatch, tmp_path)
    mock = pb.MockToolCaller(canned_body="SQLITE_ERROR", canned_status_code=500)
    cap = pb.capture_poc_bundle(
        {
            "finding_id": "WEB-SYMFILE",
            "target": "http://localhost:3000",
            "poc_request": {"method": "GET", "url": "http://localhost:3000/"},
        },
        call_tool=mock,
    )
    assert cap["status"] == "success"

    outside_file = tmp_path / "outside_secret.txt"
    outside_file.write_text('{"replay_arguments":{"url":"http://localhost:3000/"}}\nSQLITE_ERROR', encoding="utf-8")
    victim = proj / "data" / "evidence" / "poc_WEB-SYMFILE" / victim_file
    victim.unlink()
    _symlink_or_patch(monkeypatch, victim, outside_file, is_dir=False)

    ver = vf.verify_poc_bundle(
        {
            "evidence_bundle_path": cap["evidence_bundle_path"],
            "confirmation_marker": "SQLITE_ERROR",
        },
        call_tool=mock,
    )
    assert ver["status"] in ("invalid_input", "error")
    assert any("unsafe symlink" in e for e in ver["errors"])
    assert ver["reproduced"] is False


def test_capture_and_verify_succeed_when_project_root_is_symlinked(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    real_proj = tmp_path / "real_proj"
    (real_proj / "data" / "evidence").mkdir(parents=True)
    sym_proj = tmp_path / "sym_proj"

    try:
        os.symlink(real_proj, sym_proj, target_is_directory=True)
    except (OSError, NotImplementedError):
        sym_proj.mkdir()
        (sym_proj / "data" / "evidence").mkdir(parents=True)
        real_resolve = Path.resolve
        sym_prefix = str(sym_proj)

        def _fake_resolve(self: Path, strict: bool = False) -> Path:
            s = str(self)
            if s == sym_prefix or s.startswith(sym_prefix + os.sep):
                rel = os.path.relpath(s, sym_prefix)
                mapped = real_proj if rel == "." else (real_proj / rel)
                return real_resolve(mapped, strict=strict)
            return real_resolve(self, strict=strict)

        # Keep real files readable at real_proj too if resolve redirects writes/reads
        monkeypatch.setattr(Path, "resolve", _fake_resolve)

    sym_ev = sym_proj / "data" / "evidence"
    monkeypatch.setattr(pb, "PROJECT_ROOT", sym_proj)
    monkeypatch.setattr(pb, "EVIDENCE_ROOT", sym_ev)
    monkeypatch.setattr(vf, "PROJECT_ROOT", sym_proj)
    monkeypatch.setattr(vf, "EVIDENCE_ROOT", sym_ev)

    mock = pb.MockToolCaller(canned_body="SQLITE_ERROR", canned_status_code=500)
    cap = pb.capture_poc_bundle(
        {
            "finding_id": "WEB-SYMROOT",
            "target": "http://localhost:3000",
            "poc_request": {"method": "GET", "url": "http://localhost:3000/"},
        },
        call_tool=mock,
    )
    assert cap["status"] == "success"
    assert cap["evidence_bundle_path"] == "data/evidence/poc_WEB-SYMROOT/"

    ver = vf.verify_poc_bundle(
        {
            "evidence_bundle_path": cap["evidence_bundle_path"],
            "confirmation_marker": "SQLITE_ERROR",
        },
        call_tool=mock,
    )
    assert ver["status"] == "success"
    assert ver["marker_in_original"] is True
    assert ver["marker_in_replay"] is True
    assert ver["reproduced"] is True
