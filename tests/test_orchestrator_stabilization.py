"""Regression tests for the orchestrator/agents/scope-approval stabilization patch.

Groups:
  1. ``ToolGateway.execute()`` hard ``allowed_tools`` enforcement.
  2. Human-only out-of-band approval workflow (no ``approve`` key ever travels
     anywhere; ``approval_required``/``APPROVAL_DENIED`` responses are preserved;
     agents stop cleanly; exactly one no-approve re-run after out-of-band approval).
  3. Scope / storage path unification (``NEUROPWN_SCOPE_FILE`` resolution and the
     ``scripts/approve.py`` lookup chain, matching ``mcp_server/main.py`` storage).
  4. Agent prompt conformance (``recon_agent.md`` / ``web_pentest_agent.md`` /
     ``operator.md`` against CONTRACTS.md and tools.jsonl ground truth).
"""

from __future__ import annotations

import importlib.util
import json
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core.agent_loader import AgentLoader
from core.cli import DEFAULT_SCOPE, PROJECT_ROOT, _effective_approve_all, load_scope, resolve_scope_path
from core.orchestrator import (
    GlobalState,
    LeadBoardBridge,
    MemoryBridge,
    Orchestrator,
    ToolContext,
    ToolGateway,
)

TARGET = "http://localhost:3000"
LOUD_CALL = {"target": TARGET}
APPROVAL_REQUIRED = {
    "status": "approval_required",
    "approval": {
        "approval_id": "appr-deadbeef",
        "state": "pending",
        "expires_at": "2026-12-09T10:00:00Z",
    },
}
APPROVAL_DENIED = {
    "status": "denied",
    "error": {"code": "APPROVAL_DENIED", "message": "human rejected the call"},
}


# --------------------------------------------------------------------------
# Test doubles
# --------------------------------------------------------------------------
class RecordingHandler:
    """Stands in for the MCP transport: records every forwarded tool call."""

    def __init__(self, responses=None):
        self.calls = []
        self.responses = list(responses or [])

    def __call__(self, tool, args):
        self.calls.append({"tool": tool, "arguments": dict(args)})
        if self.responses:
            return self.responses.pop(0)
        return {"status": "success", "data": {"ok": True}}


class ScriptedBrain:
    """Deterministic brain: plays a canned sequence of (kind, obj) turns and
    captures every task payload it is shown (for approve-key assertions)."""

    def __init__(self, turns):
        self.turns = list(turns)
        self.payloads = []

    def generate_agent_turn(self, schema_key, system_prompt, messages,
                            temperature=0.0, max_repairs=1, allowed_tools=None):
        for msg in messages:
            if isinstance(msg, dict) and msg.get("role") == "user":
                try:
                    parsed = json.loads(msg["content"])
                except (TypeError, ValueError):
                    continue
                if isinstance(parsed, dict) and "task" in parsed:
                    self.payloads.append(parsed)
        if self.turns:
            return self.turns.pop(0)
        return ("final_answer", {"status": "success", "summary": "done", "errors": []})


def _gateway(handler, tmp_path, orchestrator=None):
    db = str(tmp_path / "findings.db")
    return ToolGateway(MemoryBridge(db), LeadBoardBridge(db), orchestrator,
                       external_handler=handler)


def _orchestrator(tmp_path, brain, handler=None, approval_callback=None):
    db = str(tmp_path / "findings.db")
    return Orchestrator(
        AgentLoader(str(ROOT / "agents")),
        brain,
        GlobalState(TARGET, {"engagement": "stabilization-test"}),
        memory=MemoryBridge(db),
        leads=LeadBoardBridge(db),
        external_handler=handler or RecordingHandler(),
        approval_callback=approval_callback,
    )


def _load_approve_module():
    spec = importlib.util.spec_from_file_location(
        "approve_script", ROOT / "scripts" / "approve.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _write_scope(path: Path, engagement: str) -> None:
    data = json.loads((ROOT / "mcp_server" / "config" / "scope.example.json").read_text())
    data["engagement"] = engagement
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data))


# --------------------------------------------------------------------------
# 1. allowed_tools hard check
# --------------------------------------------------------------------------
def test_allowed_tools_permits_listed_tool(tmp_path):
    handler = RecordingHandler()
    gw = _gateway(handler, tmp_path)
    ctx = ToolContext(agent_name="recon_agent", allowed_tools=("run_httpx",))
    result = gw.execute("run_httpx", {"url": TARGET}, ctx)
    assert result["status"] == "success"
    assert handler.calls == [{"tool": "run_httpx", "arguments": {"url": TARGET}}]


def test_allowed_tools_rejects_unlisted_tool_even_if_globally_callable(tmp_path):
    # run_nmap is a real EXTERNAL_TOOLS member and unrestricted by CALLABLE_BY,
    # yet it is not in this agent's allowed_tools -> must be rejected.
    handler = RecordingHandler()
    gw = _gateway(handler, tmp_path)
    ctx = ToolContext(agent_name="recon_agent", allowed_tools=("run_httpx",))
    result = gw.execute("run_nmap", {"target": "127.0.0.1"}, ctx)
    assert result["status"] == "error"
    assert "not in allowed_tools for agent 'recon_agent'" in result["errors"][0]
    assert handler.calls == []


def test_allowed_tools_hard_check_beats_callable_by(tmp_path):
    # query_findings_db is CALLABLE_BY "operator"; an allowed_tools list that
    # omits it must still reject the operator.
    handler = RecordingHandler()
    gw = _gateway(handler, tmp_path)
    ctx = ToolContext(agent_name="operator", allowed_tools=("delegate_to_agent",))
    result = gw.execute("query_findings_db", {"target": TARGET}, ctx)
    assert result["status"] == "error"
    assert "not in allowed_tools for agent 'operator'" in result["errors"][0]


def test_empty_allowed_tools_keeps_legacy_unrestricted(tmp_path):
    handler = RecordingHandler()
    gw = _gateway(handler, tmp_path)
    ctx = ToolContext(agent_name="recon_agent", allowed_tools=())
    result = gw.execute("run_nmap", {"target": "127.0.0.1"}, ctx)
    assert result["status"] == "success"
    assert len(handler.calls) == 1


# --------------------------------------------------------------------------
# 2. Human-only out-of-band approval workflow
# --------------------------------------------------------------------------
def test_loud_tool_forwarded_without_any_approve_key(tmp_path):
    handler = RecordingHandler([{"status": "success", "data": {}}])
    gw = _gateway(handler, tmp_path)
    ctx = ToolContext(agent_name="vuln_scanner_agent", state_checked=True,
                      allowed_tools=("run_nuclei",))
    result = gw.execute("run_nuclei", dict(LOUD_CALL), ctx)
    assert result["status"] == "success"
    assert handler.calls == [{"tool": "run_nuclei", "arguments": dict(LOUD_CALL)}]
    assert "approve" not in json.dumps(handler.calls)


def test_approval_required_response_preserved_with_approval_id(tmp_path):
    handler = RecordingHandler([dict(APPROVAL_REQUIRED)])
    gw = _gateway(handler, tmp_path)
    ctx = ToolContext(agent_name="vuln_scanner_agent", state_checked=True,
                      allowed_tools=("run_nuclei",))
    result = gw.execute("run_nuclei", dict(LOUD_CALL), ctx)
    assert result["status"] == "approval_required"
    assert result["approval"] == APPROVAL_REQUIRED["approval"]
    assert result["approval_id"] == "appr-deadbeef"
    assert handler.calls == [{"tool": "run_nuclei", "arguments": dict(LOUD_CALL)}]


def test_approval_required_stops_agent_cleanly_with_approval_id(tmp_path):
    handler = RecordingHandler([dict(APPROVAL_REQUIRED)])
    brain = ScriptedBrain([
        ("tool_call", {"tool": "query_findings_db", "arguments": {"target": TARGET}}),
        ("tool_call", {"tool": "run_nuclei", "arguments": dict(LOUD_CALL)}),
        ("final_answer", {"status": "blocked", "summary": "pending human approval",
                          "errors": ["awaiting out-of-band approval"]}),
    ])
    orch = _orchestrator(tmp_path, brain, handler)
    env = orch.run_agent(orch.loader.load("vuln_scanner_agent"), "scan the lab")
    assert env["status"] == "blocked"
    # approval_id is surfaced even when the agent omits the key from its answer.
    assert env.get("approval_id") == "appr-deadbeef"
    assert all("approve" not in p for p in brain.payloads)


def test_approval_denied_response_preserved_verbatim(tmp_path):
    handler = RecordingHandler([dict(APPROVAL_DENIED)])
    gw = _gateway(handler, tmp_path)
    ctx = ToolContext(agent_name="vuln_scanner_agent", state_checked=True,
                      allowed_tools=("run_nuclei",))
    result = gw.execute("run_nuclei", dict(LOUD_CALL), ctx)
    assert result == APPROVAL_DENIED


def test_agent_cannot_self_approve_via_arguments(tmp_path):
    handler = RecordingHandler()
    gw = _gateway(handler, tmp_path)
    ctx = ToolContext(agent_name="vuln_scanner_agent", state_checked=True,
                      allowed_tools=("run_nuclei",))
    result = gw.execute("run_nuclei", {"target": TARGET, "approve": True}, ctx)
    assert result["status"] == "error"
    assert "human-only" in result["errors"][0]
    assert handler.calls == []


def test_delegate_context_cannot_smuggle_approve_key(tmp_path):
    brain = ScriptedBrain([
        ("final_answer", {"status": "success", "summary": "ok", "errors": []}),
    ])
    handler = RecordingHandler()
    orch = _orchestrator(tmp_path, brain, handler)
    ctx = ToolContext(agent_name="operator", allowed_tools=("delegate_to_agent",))
    result = orch.gateway.execute("delegate_to_agent", {
        "agent_name": "vuln_scanner_agent",
        "task": "scan",
        "context": {"approve": True},
    }, ctx)
    assert result["status"] == "success"
    assert brain.payloads, "sub-agent must have received a payload"
    assert "approve" not in brain.payloads[0]


def test_pending_approval_call_is_never_retried(tmp_path):
    handler = RecordingHandler([dict(APPROVAL_REQUIRED)])
    brain = ScriptedBrain([
        ("tool_call", {"tool": "query_findings_db", "arguments": {"target": TARGET}}),
        ("tool_call", {"tool": "run_nuclei", "arguments": dict(LOUD_CALL)}),
        ("tool_call", {"tool": "run_nuclei", "arguments": dict(LOUD_CALL)}),  # retry attempt
        ("final_answer", {"status": "blocked", "summary": "waiting",
                          "errors": ["approval appr-deadbeef pending"]}),
    ])
    orch = _orchestrator(tmp_path, brain, handler)
    env = orch.run_agent(orch.loader.load("vuln_scanner_agent"), "scan the lab")
    # Only the first LOUD call reached the MCP; the identical retry was short-circuited.
    assert len(handler.calls) == 1
    assert env["status"] == "blocked"


def test_out_of_band_approval_reruns_same_delegation_once_without_approve(tmp_path):
    approval_calls = []

    def approval_callback(agent_name, delegation, approval_id=None):
        approval_calls.append((agent_name, delegation.get("task"), approval_id))
        return True  # simulated human approval via scripts/approve.py

    handler = RecordingHandler([dict(APPROVAL_REQUIRED), {"status": "success", "data": {}}])
    brain = ScriptedBrain([
        # Run 1: LOUD call comes back approval_required -> agent stops blocked.
        ("tool_call", {"tool": "query_findings_db", "arguments": {"target": TARGET}}),
        ("tool_call", {"tool": "run_nuclei", "arguments": dict(LOUD_CALL)}),
        ("final_answer", {"status": "blocked", "summary": "needs approval",
                          "errors": ["awaiting approval appr-deadbeef"]}),
        # Run 2 (after out-of-band human approval): same call succeeds.
        ("tool_call", {"tool": "query_findings_db", "arguments": {"target": TARGET}}),
        ("tool_call", {"tool": "run_nuclei", "arguments": dict(LOUD_CALL)}),
        ("final_answer", {"status": "success", "summary": "scan complete", "errors": []}),
    ])
    orch = _orchestrator(tmp_path, brain, handler, approval_callback=approval_callback)
    env = orch._execute_delegation({"target_agent": "vuln_scanner_agent", "task": "scan"})
    assert env["status"] == "success"
    assert approval_calls == [("vuln_scanner_agent", "scan", "appr-deadbeef")]
    # Exactly one re-run: 2 forwarded calls total, identical, and no approve key anywhere.
    assert len(handler.calls) == 2
    assert handler.calls[0] == handler.calls[1] == {"tool": "run_nuclei", "arguments": dict(LOUD_CALL)}
    assert all("approve" not in json.dumps(c) for c in handler.calls)
    assert all("approve" not in p for p in brain.payloads)


def test_without_human_approval_delegation_is_not_rerun(tmp_path):
    def approval_callback(agent_name, delegation, approval_id=None):
        return False  # human rejected / never approved

    handler = RecordingHandler([dict(APPROVAL_REQUIRED)])
    brain = ScriptedBrain([
        ("tool_call", {"tool": "query_findings_db", "arguments": {"target": TARGET}}),
        ("tool_call", {"tool": "run_nuclei", "arguments": dict(LOUD_CALL)}),
        ("final_answer", {"status": "blocked", "summary": "needs approval",
                          "errors": ["awaiting approval appr-deadbeef"]}),
        # These turns must never run:
        ("final_answer", {"status": "success", "summary": "WRONG", "errors": []}),
    ])
    orch = _orchestrator(tmp_path, brain, handler, approval_callback=approval_callback)
    env = orch._execute_delegation({"target_agent": "vuln_scanner_agent", "task": "scan"})
    assert env["status"] == "blocked"
    assert env.get("approval_id") == "appr-deadbeef"
    assert len(handler.calls) == 1
    assert len(brain.turns) == 1  # one scripted turn left over -> run 2 never happened


# --------------------------------------------------------------------------
# 3. Scope / storage path unification
# --------------------------------------------------------------------------
def test_cli_scope_env_override_and_explicit_priority(tmp_path, monkeypatch):
    import core.cli as cli_mod

    monkeypatch.setattr(cli_mod, "MCP_LOCAL_SCOPE", tmp_path / "no_local_scope.json")
    monkeypatch.setenv("NEUROPWN_SCOPE_FILE", "team/custom.json")
    assert resolve_scope_path(None) == PROJECT_ROOT / "team" / "custom.json"
    monkeypatch.setenv("NEUROPWN_SCOPE_FILE", str(tmp_path / "abs.json"))
    assert resolve_scope_path(None) == tmp_path / "abs.json"
    explicit = tmp_path / "explicit.json"
    assert resolve_scope_path(explicit) == explicit  # explicit --scope wins
    monkeypatch.delenv("NEUROPWN_SCOPE_FILE", raising=False)
    assert resolve_scope_path(None) == DEFAULT_SCOPE


def test_cli_scope_env_missing_fails_closed(tmp_path, monkeypatch):
    monkeypatch.setenv("NEUROPWN_SCOPE_FILE", str(tmp_path / "nope.json"))
    with pytest.raises(Exception):
        load_scope(resolve_scope_path(None))


def test_approve_scope_env_missing_fails_closed_without_fallback(tmp_path, monkeypatch):
    mod = _load_approve_module()
    config_dir = tmp_path / "mcp_server" / "config"
    # Every fallback candidate exists and would otherwise be usable.
    _write_scope(config_dir / "scope.json", "cfg-local")
    _write_scope(tmp_path / "config" / "scope.json", "cfg-root")
    _write_scope(config_dir / "scope.example.json", "cfg-example")
    monkeypatch.setattr(mod, "REPO_ROOT", tmp_path)
    monkeypatch.setenv("NEUROPWN_SCOPE_FILE", str(tmp_path / "missing.json"))
    with pytest.raises(mod.ScopeConfigError):
        mod._load_scope_for_cli(config_dir)


def test_approve_scope_lookup_chain_order(tmp_path, monkeypatch):
    mod = _load_approve_module()
    monkeypatch.delenv("NEUROPWN_SCOPE_FILE", raising=False)
    monkeypatch.setattr(mod, "REPO_ROOT", tmp_path)

    config_dir = tmp_path / "mcp_server" / "config"
    _write_scope(config_dir / "scope.json", "cfg-local")
    _write_scope(tmp_path / "config" / "scope.json", "cfg-root")
    _write_scope(config_dir / "scope.example.json", "cfg-example")
    assert mod._load_scope_for_cli(config_dir).engagement_id == "cfg-local"

    (config_dir / "scope.json").unlink()
    assert mod._load_scope_for_cli(config_dir).engagement_id == "cfg-root"

    (tmp_path / "config" / "scope.json").unlink()
    assert mod._load_scope_for_cli(config_dir).engagement_id == "cfg-example"


def test_storage_dir_resolution_matches_mcp_server(monkeypatch):
    import mcp_server.main as mcp_main
    mod = _load_approve_module()
    monkeypatch.delenv("NEUROPWN_STORAGE_DIR", raising=False)
    default = "mcp_server/storage"
    assert mod._resolve_dir("NEUROPWN_STORAGE_DIR", default) == mcp_main._resolve_dir(
        "NEUROPWN_STORAGE_DIR", default)
    monkeypatch.setenv("NEUROPWN_STORAGE_DIR", "var/custom_storage")
    assert mod._resolve_dir("NEUROPWN_STORAGE_DIR", default) == mcp_main._resolve_dir(
        "NEUROPWN_STORAGE_DIR", default)


def test_approve_all_gated_to_mock_llm_only(capsys):
    assert _effective_approve_all(True, True) is True
    assert _effective_approve_all(True, False) is False
    err = capsys.readouterr().err
    assert "restricted to offline --mock-llm" in err
    assert _effective_approve_all(False, False) is False


# --------------------------------------------------------------------------
# 4. Agent prompt conformance
# --------------------------------------------------------------------------
def test_recon_agent_prompt_matches_contracts():
    text = (ROOT / "agents" / "recon_agent.md").read_text()
    assert "-sC" not in text                       # no NSE/safe scripts via run_nmap
    assert "-sI" not in text                       # covers -sIL
    assert "--connect-timeout" not in text
    assert "--max-time" not in text
    assert "not a `urls` array" in text             # run_httpx takes a single url
    assert "single `url`" in text
    assert "{url, method, headers, body, include_body, max_body_bytes}" in text
    for profile in ("`quick`", "`basic`", "`full_tcp`"):
        assert profile in text                     # run_nmap profiles documented


def test_web_pentest_agent_prompt_matches_contracts():
    text = (ROOT / "agents" / "web_pentest_agent.md").read_text()
    assert "-sI" not in text
    jwt_lines = [ln for ln in text.splitlines() if "run_jwt_scan" in ln]
    assert jwt_lines
    assert all("wordlist" not in ln for ln in jwt_lines)  # strictly {token, checks[]}
    assert "{token, checks[]}" in text
    # run_ffuf wordlist guidance stays (it is real) and names the default.
    assert "common.txt" in text


def test_operator_prompt_has_no_approval_flag():
    text = (ROOT / "agents" / "operator.md").read_text()
    assert '"approve"' not in text                 # no tool-call approve key anywhere
    assert "scripts/approve.py" in text            # out-of-band flow documented
    assert "no approval flag" in text
    assert "requires_approval" in text             # output-schema annotation is legitimate


def test_agent_loader_injects_scoped_tool_schemas_only():
    loader = AgentLoader(str(ROOT / "agents"))
    recon_prompt = loader.build_system_prompt(loader.load("recon_agent"))
    assert "<allowed_tool_schemas>" in recon_prompt
    schemas_section = recon_prompt.split("<allowed_tool_schemas>", 1)[1].split(
        "</allowed_tool_schemas>", 1
    )[0]
    assert '"run_dig"' in schemas_section and '"domain"' in schemas_section
    assert '"generate_reports"' not in schemas_section  # never leak other agents' tools

    report_prompt = loader.build_system_prompt(loader.load("report_agent"))
    assert '"generate_reports"' in report_prompt
    assert '"proven_findings"' in report_prompt

    verifier_prompt = loader.build_system_prompt(loader.load("verifier_agent"))
    assert '"negative_control"' in verifier_prompt


def test_orchestrator_never_records_literal_none_summary(tmp_path):
    handler = RecordingHandler([
        {"status": "success", "data": {"status_code": 200, "body_excerpt": "ok"}},
    ])
    brain = ScriptedBrain([
        ("tool_call", {"tool": "query_findings_db", "arguments": {"target": TARGET}}),
        ("tool_call", {"tool": "run_curl", "arguments": {"url": TARGET, "method": "GET"}}),
        ("final_answer", {"agent": "recon_agent", "status": "success", "target": TARGET,
                          "opsec_level": "MODERATE", "summary": "ok",
                          "recommended_next_agent": None, "errors": []}),
    ])
    orch = _orchestrator(tmp_path, brain, handler)
    orch.run_agent(orch.loader.load("recon_agent"), "probe")
    recs = orch.memory.query_findings(TARGET, tool_name="run_curl")["records"]
    assert recs and recs[0]["result_summary"] == "HTTP 200"


def test_llm_client_reads_neuropwn_llm_timeout_env(monkeypatch):
    from core.brain import LLMClient, LLMError

    monkeypatch.delenv("NEUROPWN_LLM_TIMEOUT", raising=False)
    assert LLMClient(mode="mock").timeout == 90

    monkeypatch.setenv("NEUROPWN_LLM_TIMEOUT", "120")
    assert LLMClient(mode="mock").timeout == 120
    assert LLMClient(mode="mock", timeout=45).timeout == 45

    monkeypatch.setenv("NEUROPWN_LLM_TIMEOUT", "bad")
    with pytest.raises(LLMError):
        LLMClient(mode="mock")


def test_get_leads_coerces_null_string_filter(tmp_path):
    handler = RecordingHandler()
    gw = _gateway(handler, tmp_path)
    gw.leads.add_lead(TARGET, "recon_agent", "open lead", priority="high", suggested_agent="web_pentest_agent")
    ctx = ToolContext(agent_name="web_pentest_agent", state_checked=True,
                      allowed_tools=("get_leads",))
    for placeholder in ("null", "NULL", "none", ""):
        res = gw.execute("get_leads", {"target": TARGET, "status_filter": placeholder}, ctx)
        assert res["status"] == "success"
        assert len(res["leads"]) == 1


def test_orchestrator_run_preserves_blocked_when_phase_complete(tmp_path):
    brain = ScriptedBrain([
        ("final_answer", {
            "agent": "operator",
            "status": "blocked",
            "target": TARGET,
            "opsec_level": "QUIET",
            "phase": "complete",
            "summary": "Reporting timed out",
            "delegations": [],
            "active_lead_ids": [],
            "recommended_next_agent": None,
            "errors": ["LLM timeout"],
        }),
    ])
    orch = _orchestrator(tmp_path, brain)
    out = orch.run()
    assert out["status"] == "blocked"
    assert out["phase"] == "complete"


def test_brain_http_retries_transient_timeout_and_503(monkeypatch):
    import urllib.request
    from io import BytesIO
    import core.brain as brain_mod

    monkeypatch.setattr(brain_mod.time, "sleep", lambda _s: None)
    seen_reqs = []

    class _Resp:
        def __enter__(self):
            return BytesIO(b'{"choices":[{"message":{"content":"{\\"ok\\": true}"}}],"usage":{}}')
        def __exit__(self, *a):
            return False

    def fake_urlopen(req, timeout=30):
        seen_reqs.append(req)
        # Simulate proxy handler mutating selector on failed attempt
        req.selector = "https://mutated.invalid/v1/chat/completions"
        if len(seen_reqs) == 1:
            raise TimeoutError("simulated read timeout")
        if len(seen_reqs) == 2:
            raise urllib.error.HTTPError(req.full_url, 503, "Service Unavailable", {}, None)
        return _Resp()

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    client = brain_mod.LLMClient(mode="local", base_url="http://localhost:11434/v1", model="qwen2.5:14b")
    content, _ = client._http("sys", [{"role": "user", "content": "hi"}], 0.0, True)
    assert len(seen_reqs) == 3
    assert len({id(r) for r in seen_reqs}) == 3  # fresh Request per attempt
    assert content == '{"ok": true}'
