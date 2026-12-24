"""Regression tests for bug fixes, RAG disabled mode, brain parsing, and report output confinement."""

from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any

import pytest

from core.agent_loader import AgentLoader
from core.brain import LLMClient, extract_json
from core.orchestrator import (
    GlobalState,
    LeadBoardBridge,
    MemoryBridge,
    Orchestrator,
    ToolContext,
    ToolGateway,
)
from reporting import report_generator as rg

ROOT = Path(__file__).resolve().parents[1]


def test_extract_json_strips_think_tags() -> None:
    raw = '<think>{"draft": true}</think>\n{"tool": "run_nmap", "arguments": {"target": "127.0.0.1"}}'
    assert extract_json(raw) == {"tool": "run_nmap", "arguments": {"target": "127.0.0.1"}}


def test_llm_client_strips_chat_completions_suffix() -> None:
    client = LLMClient(
        mode="local",
        base_url="http://localhost:11434/v1/chat/completions",
        model="qwen2.5:7b",
    )
    assert client.base_url == "http://localhost:11434/v1"


def test_rag_disabled_short_circuits_gateway_and_agent(tmp_path: Path) -> None:
    db_path = tmp_path / "findings.db"
    loader = AgentLoader(ROOT / "agents")
    brain = LLMClient(mode="mock")
    state = GlobalState("http://127.0.0.1:3000", {"engagement": "lab", "in_scope": ["127.0.0.1"]})
    events: list[dict[str, Any]] = []
    orch = Orchestrator(
        loader,
        brain,
        state,
        memory=MemoryBridge(db_path),
        leads=LeadBoardBridge(db_path),
        rag_mode="disabled",
        event_callback=events.append,
    )
    gw_res = orch.gateway.execute(
        "cve_rag_search",
        {"technology": "nginx", "query": "nginx"},
        ToolContext(agent_name="cve_rag_agent", allowed_tools=("cve_rag_search",)),
    )
    assert gw_res["status"] == "no_data"
    assert gw_res["meta"]["source"] == "disabled"

    env = orch.run_agent(loader.load("cve_rag_agent"), "Enrich Express 4.18")
    assert env["status"] == "success"
    assert env["enriched_cves"] == []
    assert any(ev["type"] == "agent_done" and ev["agent"] == "cve_rag_agent" for ev in events)


def test_memory_bridge_upsert_finding_no_duplicate_execution(tmp_path: Path) -> None:
    db_path = tmp_path / "findings.db"
    mem = MemoryBridge(db_path)
    mem.upsert_finding(
        "http://127.0.0.1:3000",
        "WEB-001",
        tool_name="run_curl",
        result_summary="Candidate issue",
        source_agent="web_pentest_agent",
    )
    mem.upsert_finding(
        "http://127.0.0.1:3000",
        "WEB-001",
        tool_name="run_curl",
        result_summary="Candidate issue repeated",
        source_agent="web_pentest_agent",
    )
    res = mem.query_findings("http://127.0.0.1:3000", finding_ids=["WEB-001"])
    assert len(res["records"]) == 1


def test_update_lead_status_normalizes_empty_reason(tmp_path: Path) -> None:
    db_path = tmp_path / "findings.db"
    mem = MemoryBridge(db_path)
    leads = LeadBoardBridge(db_path)
    lead_id = leads.add_lead("http://127.0.0.1:3000", "recon_agent", "Check /api")
    gw = ToolGateway(mem, leads, None)  # type: ignore[arg-type]
    res = gw.execute(
        "update_lead_status",
        {"lead_id": lead_id, "new_status": "investigating", "reason": "null"},
        ToolContext(agent_name="operator", state_checked=True, allowed_tools=("update_lead_status",)),
    )
    assert res["status"] == "success"


def test_stop_event_halts_orchestrator(tmp_path: Path) -> None:
    db_path = tmp_path / "findings.db"
    stop = threading.Event()
    stop.set()
    orch = Orchestrator(
        AgentLoader(ROOT / "agents"),
        LLMClient(mode="mock"),
        GlobalState("http://127.0.0.1:3000", {"engagement": "lab", "in_scope": ["127.0.0.1"]}),
        memory=MemoryBridge(db_path),
        leads=LeadBoardBridge(db_path),
        stop_event=stop,
    )
    out = orch.run()
    assert out["status"] == "blocked"


def test_report_generator_output_dir_and_confinement(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    proj = tmp_path / "proj"
    reports_root = proj / "data" / "reports"
    monkeypatch.setattr(rg, "PROJECT_ROOT", proj)
    monkeypatch.setattr(rg, "REPORTS_ROOT", reports_root)

    payload = {
        "engagement": {"target": "http://127.0.0.1:3000", "date": "2026-12-22", "scope_summary": "local"},
        "proven_findings": [],
        "suppressed_findings": [],
    }
    res = rg.generate_reports(payload, output_dir="juice-shop")
    assert res["status"] == "success"
    assert res["executive_report_path"] == "data/reports/juice-shop/critical_executive_report.md"
    assert "Target: `http://127.0.0.1:3000`" in (
        proj / res["secondary_archive_path"]
    ).read_text(encoding="utf-8")

    bad = rg.generate_reports(payload, output_dir="../escape")
    assert bad["status"] == "error"
    assert json.loads(json.dumps(bad["counts_by_severity"]))["suppressed"] == 0


def test_empty_action_required_does_not_trigger_feedback_loop(tmp_path: Path) -> None:
    calls: list[str] = []

    class FakeBrain:
        mode = "mock"
        transport = None

        def generate_agent_turn(self, schema_key, system_prompt, messages, **kwargs):
            calls.append(schema_key)
            return (
                "final_answer",
                {
                    "agent": schema_key,
                    "status": "success",
                    "target": "http://127.0.0.1:3000",
                    "opsec_level": "QUIET",
                    "summary": "done",
                    "action_required": "null",
                    "recommended_next_agent": "verifier_agent",
                    "errors": [],
                },
            )

    db_path = tmp_path / "findings.db"
    orch = Orchestrator(
        AgentLoader(ROOT / "agents"),
        FakeBrain(),  # type: ignore[arg-type]
        GlobalState("http://127.0.0.1:3000", {"engagement": "lab", "in_scope": ["127.0.0.1"]}),
        memory=MemoryBridge(db_path),
        leads=LeadBoardBridge(db_path),
    )
    res = orch.run_agent(AgentLoader(ROOT / "agents").load("recon_agent"), "Map surface")
    assert res["status"] == "success"
    assert calls == ["recon_agent"]


def test_result_normalizer_preserves_body_excerpt_up_to_20k() -> None:
    from mcp_server.core.models import ResponsePolicy
    from mcp_server.core.result_normalizer import ResultNormalizer

    normalizer = ResultNormalizer()
    body = "A" * 5000 + "MARKER_PAST_300"
    clean, trunc = normalizer.normalize_data(
        {"body_excerpt": body, "other": "B" * 500},
        ResponsePolicy(max_string_chars=300, max_items=500),
    )
    assert "MARKER_PAST_300" in clean["body_excerpt"]
    assert len(clean["other"]) == 300
    assert trunc is True


def test_execute_delegation_handles_multiple_sequential_approvals(tmp_path: Path) -> None:
    import json

    from core.agent_loader import AgentLoader
    from core.orchestrator import GlobalState, LeadBoardBridge, MemoryBridge, Orchestrator

    class _Brain:
        mode = "mock"
        transport = None

        def __init__(self, turns: list) -> None:
            self.turns = list(turns)
            self.payloads: list[str] = []

        def generate_agent_turn(self, schema, system_prompt, messages, **kwargs):  # type: ignore[no-untyped-def]
            self.payloads.append(messages[0]["content"])
            return self.turns.pop(0)

    seen_approvals: list[tuple[str, str | None]] = []

    def _approve_cb(agent_name: str, delegation: dict, approval_id: str | None = None) -> bool:
        seen_approvals.append((agent_name, approval_id))
        return True

    responses = [
        {"status": "approval_required", "approval_id": "appr-11111111"},
        {"status": "success", "data": {}},
        {"status": "approval_required", "approval_id": "appr-22222222"},
        {"status": "success", "data": {}},
    ]
    calls: list[tuple[str, dict]] = []

    def _handler(tool_name: str, args: dict) -> dict:
        calls.append((tool_name, args))
        return responses.pop(0)

    target = "http://127.0.0.1:8000"
    nuclei_args = {"target": target, "severity": ["high"]}
    nikto_args = {"url": target, "timeout_s": 10}
    brain = _Brain([
        ("tool_call", {"tool": "query_findings_db", "arguments": {"target": target}}),
        ("tool_call", {"tool": "run_nuclei", "arguments": nuclei_args}),
        ("final_answer", {"status": "blocked", "summary": "wait nuclei", "errors": ["appr-11111111"]}),
        ("tool_call", {"tool": "query_findings_db", "arguments": {"target": target}}),
        ("tool_call", {"tool": "run_nuclei", "arguments": nuclei_args}),
        ("tool_call", {"tool": "run_nikto", "arguments": nikto_args}),
        ("final_answer", {"status": "blocked", "summary": "wait nikto", "errors": ["appr-22222222"]}),
        ("tool_call", {"tool": "query_findings_db", "arguments": {"target": target}}),
        ("tool_call", {"tool": "run_nikto", "arguments": nikto_args}),
        ("final_answer", {"status": "success", "summary": "all scans done", "errors": []}),
    ])
    db_path = tmp_path / "findings.db"
    orch = Orchestrator(
        AgentLoader(ROOT / "agents"),
        brain,  # type: ignore[arg-type]
        GlobalState(target, {"engagement": "lab", "in_scope": ["127.0.0.1"], "out_of_scope": []}),
        memory=MemoryBridge(db_path),
        leads=LeadBoardBridge(db_path),
        external_handler=_handler,
        approval_callback=_approve_cb,
    )
    env = orch._execute_delegation({"target_agent": "vuln_scanner_agent", "task": "scan target"})
    assert env["status"] == "success"
    assert seen_approvals == [
        ("vuln_scanner_agent", "appr-11111111"),
        ("vuln_scanner_agent", "appr-22222222"),
    ]
    assert len(calls) == 4
    assert "run_nuclei" in brain.payloads[3] and "appr-11111111" in brain.payloads[3]
    assert "run_nikto" in brain.payloads[7] and "appr-22222222" in brain.payloads[7]
    assert all("approve" not in p.lower() for p in brain.payloads)
    assert all("approve" not in json.dumps(c).lower() for c in calls)


def test_execute_delegation_does_not_loop_on_same_approval_id(tmp_path: Path) -> None:
    from core.agent_loader import AgentLoader
    from core.orchestrator import GlobalState, LeadBoardBridge, MemoryBridge, Orchestrator

    class _Brain:
        mode = "mock"
        transport = None

        def __init__(self, turns: list) -> None:
            self.turns = list(turns)

        def generate_agent_turn(self, schema, system_prompt, messages, **kwargs):  # type: ignore[no-untyped-def]
            return self.turns.pop(0)

    seen: list[str | None] = []

    def _approve_cb(agent_name: str, delegation: dict, approval_id: str | None = None) -> bool:
        seen.append(approval_id)
        return True

    def _handler(tool_name: str, args: dict) -> dict:
        return {"status": "approval_required", "approval_id": "appr-same0001"}

    target = "http://127.0.0.1:8000"
    brain = _Brain([
        ("tool_call", {"tool": "query_findings_db", "arguments": {"target": target}}),
        ("tool_call", {"tool": "run_nuclei", "arguments": {"target": target}}),
        ("final_answer", {"status": "blocked", "summary": "still blocked", "errors": ["appr-same0001"]}),
        ("tool_call", {"tool": "query_findings_db", "arguments": {"target": target}}),
        ("tool_call", {"tool": "run_nuclei", "arguments": {"target": target}}),
        ("final_answer", {"status": "blocked", "summary": "still blocked", "errors": ["appr-same0001"]}),
    ])
    db_path = tmp_path / "findings.db"
    orch = Orchestrator(
        AgentLoader(ROOT / "agents"),
        brain,  # type: ignore[arg-type]
        GlobalState(target, {"engagement": "lab", "in_scope": ["127.0.0.1"], "out_of_scope": []}),
        memory=MemoryBridge(db_path),
        leads=LeadBoardBridge(db_path),
        external_handler=_handler,
        approval_callback=_approve_cb,
    )
    env = orch._execute_delegation({"target_agent": "vuln_scanner_agent", "task": "scan target"})
    assert env["status"] == "blocked"
    assert seen == ["appr-same0001"]


def test_execute_delegation_waits_for_partial_status_with_approval_id(tmp_path: Path) -> None:
    from core.agent_loader import AgentLoader
    from core.orchestrator import GlobalState, LeadBoardBridge, MemoryBridge, Orchestrator

    class _Brain:
        mode = "mock"
        transport = None

        def __init__(self, turns: list) -> None:
            self.turns = list(turns)

        def generate_agent_turn(self, schema, system_prompt, messages, **kwargs):  # type: ignore[no-untyped-def]
            return self.turns.pop(0)

    seen: list[str | None] = []

    def _approve_cb(agent_name: str, delegation: dict, approval_id: str | None = None) -> bool:
        seen.append(approval_id)
        return True

    responses = [
        {"status": "tool_failed", "errors": ["boom"]},
        {"status": "approval_required", "approval_id": "appr-part0001"},
        {"status": "success", "data": {}},
    ]

    def _handler(tool_name: str, args: dict) -> dict:
        return responses.pop(0)

    target = "http://127.0.0.1:8000"
    brain = _Brain([
        ("tool_call", {"tool": "query_findings_db", "arguments": {"target": target}}),
        ("tool_call", {"tool": "run_nuclei", "arguments": {"target": target}}),
        ("tool_call", {"tool": "run_nikto", "arguments": {"url": target}}),
        ("final_answer", {"status": "partial", "summary": "nuclei failed, nikto waiting", "errors": ["appr-part0001"]}),
        ("tool_call", {"tool": "query_findings_db", "arguments": {"target": target}}),
        ("tool_call", {"tool": "run_nikto", "arguments": {"url": target}}),
        ("final_answer", {"status": "success", "summary": "nikto complete", "errors": []}),
    ])
    db_path = tmp_path / "findings.db"
    orch = Orchestrator(
        AgentLoader(ROOT / "agents"),
        brain,  # type: ignore[arg-type]
        GlobalState(target, {"engagement": "lab", "in_scope": ["127.0.0.1"], "out_of_scope": []}),
        memory=MemoryBridge(db_path),
        leads=LeadBoardBridge(db_path),
        external_handler=_handler,
        approval_callback=_approve_cb,
    )
    env = orch._execute_delegation({"target_agent": "vuln_scanner_agent", "task": "scan target"})
    assert env["status"] == "success"
    assert seen == ["appr-part0001"]


def test_orchestrator_rag_mode_remote_overrides_env_disabled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from core.agent_loader import AgentLoader
    from core.orchestrator import GlobalState, LeadBoardBridge, MemoryBridge, Orchestrator
    from memory.rag import remote_client

    monkeypatch.setenv("RAG_MODE", "disabled")
    captured: list[dict] = []

    def _fake_remote_search(call: dict) -> dict:
        captured.append(call)
        return {
            "tool": "cve_rag_search",
            "status": "no_data",
            "result": {"vulnerabilities": [], "exploits": []},
            "meta": {"result_limit": 20, "total_vulnerabilities": 0, "total_exploits": 0},
        }

    monkeypatch.setattr(remote_client, "remote_search", _fake_remote_search)
    db_path = tmp_path / "findings.db"
    orch = Orchestrator(
        AgentLoader(ROOT / "agents"),
        object(),  # type: ignore[arg-type]
        GlobalState("http://127.0.0.1:3000", {"engagement": "lab", "in_scope": ["127.0.0.1"]}),
        memory=MemoryBridge(db_path),
        leads=LeadBoardBridge(db_path),
        rag_mode="remote",
    )
    res = orch.gateway._cve_rag_search({"technology": "log4j", "query": "CVE-2021-44228"})
    assert res["status"] == "no_data"
    assert len(captured) == 1
    assert captured[0]["tool"] == "cve_rag_search"




