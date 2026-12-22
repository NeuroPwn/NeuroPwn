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

