"""Tests for restored original filenames and zero-edit Orchestrator MCP bridge."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from core.orchestrator import LeadBoardBridge, MemoryBridge, ToolContext, ToolGateway
from mcp_server import server
from mcp_server.parsers import ParseContext
from mcp_server.parsers.ffuf_parser import parse_ffuf_output
from mcp_server.parsers.nmap_parser import parse as nmap_parse_alias
from mcp_server.parsers.nmap_parser import parse_nmap_xml
from mcp_server.parsers.nuclei_parser import parse_nuclei_jsonl
from mcp_server.parsers.web_parsers import parse_http_response
from mcp_server.scope_checker import ScopeChecker, load_scope, parse_target
from mcp_server.tools import RECON_TOOLS, SCAN_TOOLS, WEB_TOOLS

REPO_ROOT = Path(__file__).resolve().parents[2]
DEMO_SCOPE = REPO_ROOT / "docs" / "scope_demo.json"
NMAP_SAMPLE = (
    REPO_ROOT / "mcp_server" / "tests" / "fixtures" / "nmap" / "open_ports_versions.xml"
)
CURL_SAMPLE = REPO_ROOT / "mcp_server" / "tests" / "fixtures" / "curl" / "200_json.txt"


def test_restored_original_module_facades() -> None:
    """Restored filenames expose real implementations or clear planned stubs."""
    assert callable(server.handle_tool_call)
    assert callable(server.execute_tool_call)
    assert callable(server.call_tool)
    assert callable(server.create_mcp_server)

    scope_cfg = load_scope(DEMO_SCOPE)
    checker = ScopeChecker(scope_cfg)
    assert checker.check(parse_target("127.0.0.1")).host == "127.0.0.1"

    xml_text = NMAP_SAMPLE.read_text(encoding="utf-8")
    parsed_nmap = parse_nmap_xml(xml_text, "", ParseContext(tool="run_nmap", profile="quick"))
    assert nmap_parse_alias is parse_nmap_xml
    assert parsed_nmap["hosts"]
    assert parsed_nmap["summary"]["open_ports"] > 0

    http_text = CURL_SAMPLE.read_text(encoding="utf-8")
    parsed_http = parse_http_response(
        http_text,
        "",
        ParseContext(
            tool="run_curl",
            profile="GET",
            inputs={"method": "GET", "url": "http://localhost:3000/"},
        ),
    )
    assert parsed_http["status_code"] == 200

    assert RECON_TOOLS["run_dig"] == "planned"
    assert SCAN_TOOLS["run_nmap"] == "enabled"
    assert WEB_TOOLS["run_curl"] == "enabled"

    with pytest.raises(NotImplementedError):
        parse_ffuf_output("{}", "", ParseContext(tool="run_ffuf"))
    with pytest.raises(NotImplementedError):
        parse_nuclei_jsonl("{}", "", ParseContext(tool="run_nuclei"))


def test_bridge_lazy_single_session_and_toolgateway_auto_discovery(tmp_path: Path) -> None:
    """ToolGateway discovers mcp_server.server automatically and reuses one stdio session."""
    storage = tmp_path / "storage"
    bridge = server.configure_bridge(
        mock=True,
        scope_file=DEMO_SCOPE,
        storage_dir=storage,
        log_level="WARNING",
    )
    try:
        # Lazy: configuring or importing never spawns a subprocess prematurely.
        assert bridge.is_connected is False

        gateway = ToolGateway(MemoryBridge(), LeadBoardBridge(), orchestrator=None)  # type: ignore[arg-type]
        assert gateway.external_handler is not None

        ctx = ToolContext(agent_name="recon_agent", state_checked=True)
        res1 = gateway.execute("run_nmap", {"target": "127.0.0.1", "profile": "quick"}, ctx)
        assert res1["status"] == "success"
        assert res1["tool"] == "run_nmap"
        assert bridge.is_connected is True
        first_client = bridge._client

        # Second call reuses the exact same persistent NeuroPwnClient session.
        res2 = gateway.execute(
            "run_curl",
            {"url": "http://127.0.0.1:3000/rest/products/search?q=apple", "method": "GET"},
            ctx,
        )
        assert res2["status"] == "success"
        assert res2["tool"] == "run_curl"
        assert bridge._client is first_client

        # Out-of-band approval works through the bridge + real stdio server.
        gated = gateway.execute("run_nmap", {"target": "127.0.0.1", "profile": "full_tcp"}, ctx)
        assert gated["status"] == "approval_required"
        approval_id = gated["approval"]["approval_id"]

        bridge.record_approval(approval_id, by="human-operator")
        replayed = gateway.execute(
            "run_nmap", {"target": "127.0.0.1", "profile": "full_tcp"}, ctx
        )
        assert replayed["status"] == "success"

        # Clean evidence read back under tmp storage_dir.
        if res1.get("evidence_file"):
            ev = bridge.read_evidence(res1["evidence_file"])
            assert ev.untrusted is True
            assert os.path.sep not in ev.path
    finally:
        server.shutdown_bridge()
        assert bridge.is_connected is False
