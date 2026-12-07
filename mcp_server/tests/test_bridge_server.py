"""Tests for restored original filenames and zero-edit Orchestrator MCP bridge."""

from __future__ import annotations

import json
import os
import shutil
import stat
import sys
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


def _write_fake_docker_shim(
    shim_dir: Path,
    nmap_xml_path: Path,
    curl_txt_path: Path,
) -> tuple[str, str]:
    """Create an OS-appropriate Docker CLI shim and return (bin_dir, exe_name)."""
    shim_dir.mkdir(parents=True, exist_ok=True)
    shim_py = shim_dir / "fake_docker.py"
    shim_py.write_text(
        (
            "import sys\n"
            "from pathlib import Path\n\n"
            f"NMAP_BYTES = Path({str(nmap_xml_path)!r}).read_bytes()\n"
            f"CURL_BYTES = Path({str(curl_txt_path)!r}).read_bytes()\n"
            "args = sys.argv[1:]\n"
            "cmd = args[0] if args else ''\n"
            "if cmd == 'version':\n"
            "    sys.stdout.write('29.10.1\\n')\n"
            "    sys.exit(0)\n"
            "if cmd == 'image' and len(args) > 1 and args[1] == 'inspect':\n"
            "    sys.stdout.write('[]\\n')\n"
            "    sys.exit(0)\n"
            "if cmd == 'ps':\n"
            "    sys.exit(0)\n"
            "if cmd == 'run':\n"
            "    joined = ' '.join(args)\n"
            "    if 'neuropwn/nmap:' in joined:\n"
            "        sys.stdout.buffer.write(NMAP_BYTES)\n"
            "    elif 'neuropwn/curl:' in joined:\n"
            "        sys.stdout.buffer.write(CURL_BYTES)\n"
            "    sys.exit(0)\n"
            "sys.stderr.write(f'unsupported fake docker invocation: {args}\\n')\n"
            "sys.exit(1)\n"
        ),
        encoding="utf-8",
    )

    if os.name == "nt":
        shim_name = "fake_docker.cmd"
        shim_bin = shim_dir / shim_name
        shim_bin.write_text(
            f'@echo off\r\n"{sys.executable}" "{shim_py}" %*\r\n',
            encoding="utf-8",
        )
        return str(shim_dir), shim_name

    shim_name = "fake_docker.sh"
    shim_bin = shim_dir / shim_name
    shim_bin.write_text(
        f'#!/bin/sh\nexec "{sys.executable}" "{shim_py}" "$@"\n',
        encoding="utf-8",
    )
    shim_bin.chmod(shim_bin.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return str(shim_dir), shim_name


def test_bridge_live_mode_stdio_without_mock_flag(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Bridge in live mode (mock=False) enforces live discovery, scope, and gates."""
    monkeypatch.delenv("NEUROPWN_MOCK", raising=False)
    bridge = server.configure_bridge(
        mock=False,
        scope_file=DEMO_SCOPE,
        storage_dir=tmp_path / "storage",
        log_level="WARNING",
    )
    try:
        assert bridge.is_connected is False

        st = bridge.status()
        assert st["mock"] is False
        assert st["engagement_id"] == "neuropwn-local-lab"
        assert st["burp_configured"] is False
        assert set(st["enabled_tools"]) == {"run_nmap", "run_curl"}

        names = {tool["name"] for tool in bridge.list_tools()}
        assert names == {"neuropwn_status", "run_nmap", "run_curl"}

        gateway = ToolGateway(MemoryBridge(), LeadBoardBridge(), orchestrator=None)  # type: ignore[arg-type]
        ctx = ToolContext(agent_name="recon_agent", state_checked=True)

        denied = gateway.execute("run_nmap", {"target": "evil.example", "profile": "quick"}, ctx)
        assert denied["status"] == "denied"
        assert denied["error"]["code"] == "SCOPE_DENIED"
        assert denied["metadata"]["mock"] is False

        gated = gateway.execute("run_nmap", {"target": "127.0.0.1", "profile": "full_tcp"}, ctx)
        assert gated["status"] == "approval_required"
        assert gated["metadata"]["mock"] is False

        live_res = gateway.execute("run_nmap", {"target": "127.0.0.1", "profile": "quick"}, ctx)
        assert live_res["metadata"]["mock"] is False
        if live_res["status"] != "success":
            assert live_res["status"] == "error"
            assert live_res["error"]["code"] in {"DOCKER_UNAVAILABLE", "IMAGE_MISSING"}
    finally:
        server.shutdown_bridge()
        assert bridge.is_connected is False


def test_bridge_live_mode_end_to_end_with_fake_docker_binary(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Live-mode bridge (mock=False) drives DockerRunner, parsers, and approval loop."""
    monkeypatch.delenv("NEUROPWN_MOCK", raising=False)
    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    shutil.copy2(REPO_ROOT / "mcp_server" / "config" / "tools.jsonl", cfg_dir / "tools.jsonl")

    policies_raw = json.loads(
        (REPO_ROOT / "mcp_server" / "config" / "policies.json").read_text(encoding="utf-8")
    )
    shim_dir, shim_name = _write_fake_docker_shim(tmp_path / "bin", NMAP_SAMPLE, CURL_SAMPLE)
    monkeypatch.setenv("PATH", f"{shim_dir}{os.pathsep}{os.environ.get('PATH', '')}")
    policies_raw["docker"]["bin"] = shim_name
    (cfg_dir / "policies.json").write_text(json.dumps(policies_raw), encoding="utf-8")

    bridge = server.configure_bridge(
        mock=False,
        scope_file=DEMO_SCOPE,
        config_dir=cfg_dir,
        storage_dir=tmp_path / "storage",
        log_level="WARNING",
    )
    try:
        assert bridge.status()["mock"] is False

        gateway = ToolGateway(MemoryBridge(), LeadBoardBridge(), orchestrator=None)  # type: ignore[arg-type]
        ctx = ToolContext(agent_name="recon_agent", state_checked=True)

        nmap_res = gateway.execute("run_nmap", {"target": "127.0.0.1", "profile": "quick"}, ctx)
        assert nmap_res["status"] == "success"
        assert nmap_res["metadata"]["mock"] is False
        assert nmap_res["data"]["summary"]["open_ports"] > 0
        first_client = bridge._client
        assert first_client is not None
        assert nmap_res["evidence_file"]
        assert bridge.read_evidence(nmap_res["evidence_file"]).untrusted is True

        curl_res = gateway.execute(
            "run_curl",
            {"url": "http://127.0.0.1:3000/rest/products/search?q=apple", "method": "GET"},
            ctx,
        )
        assert curl_res["status"] == "success"
        assert curl_res["metadata"]["mock"] is False
        assert curl_res["data"]["status_code"] == 200
        assert bridge._client is first_client

        gated = gateway.execute("run_nmap", {"target": "127.0.0.1", "profile": "full_tcp"}, ctx)
        assert gated["status"] == "approval_required"
        assert gated["metadata"]["mock"] is False
        approval_id = gated["approval"]["approval_id"]

        bridge.record_approval(approval_id, by="human-operator")
        replayed = gateway.execute(
            "run_nmap", {"target": "127.0.0.1", "profile": "full_tcp"}, ctx
        )
        assert replayed["status"] == "success"
        assert replayed["metadata"]["mock"] is False
        assert bridge._client is first_client
    finally:
        server.shutdown_bridge()
        assert bridge.is_connected is False


@pytest.mark.docker
@pytest.mark.live
def test_live_bridge_docker_against_local_lab(tmp_path: Path) -> None:
    """Opt-in live Docker bridge run against an authorized local lab container."""
    assert os.getenv("NEUROPWN_LIVE_TESTS") == "1"
    lab_host = os.getenv("NEUROPWN_LAB_HOST", "").strip()
    lab_port_raw = os.getenv("NEUROPWN_LAB_PORT", "").strip()
    if not lab_host or not lab_port_raw:
        pytest.fail("Set NEUROPWN_LAB_HOST and NEUROPWN_LAB_PORT for live Docker bridge test.")
    lab_port = int(lab_port_raw)

    scope_path = tmp_path / "live_scope.json"
    scope_path.write_text(
        json.dumps(
            {
                "engagement": "neuropwn-live-bridge",
                "in_scope": [lab_host],
                "out_of_scope": [],
                "rules": {
                    "max_rate_rps": 5,
                    "no_destructive_actions": True,
                    "passive_first": False,
                },
                "mcp": {
                    "allowed_tools": ["run_nmap", "run_curl"],
                    "allowed_ports": [str(lab_port)],
                    "allow_private_ips": True,
                    "approval_ttl_seconds": 300,
                },
            }
        ),
        encoding="utf-8",
    )

    bridge = server.configure_bridge(
        mock=False,
        scope_file=scope_path,
        storage_dir=tmp_path / "storage",
        log_level="WARNING",
    )
    try:
        gateway = ToolGateway(MemoryBridge(), LeadBoardBridge(), orchestrator=None)  # type: ignore[arg-type]
        ctx = ToolContext(agent_name="recon_agent", state_checked=True)

        nmap_res = gateway.execute(
            "run_nmap",
            {"target": lab_host, "profile": "basic", "ports": str(lab_port)},
            ctx,
        )
        assert nmap_res["status"] == "success"
        assert nmap_res["metadata"]["mock"] is False
        assert nmap_res["evidence_file"]
        assert bridge.read_evidence(nmap_res["evidence_file"]).text

        curl_res = gateway.execute(
            "run_curl",
            {"url": f"http://{lab_host}:{lab_port}/", "method": "GET"},
            ctx,
        )
        assert curl_res["status"] == "success"
        assert curl_res["metadata"]["mock"] is False
        assert curl_res["data"]["status_code"] == 200
        assert curl_res["evidence_file"]
    finally:
        server.shutdown_bridge()
        assert bridge.is_connected is False


def test_bridge_shutdown_has_zero_cancel_scope_errors(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Bridge connect and close execute inside one task with zero CancelScope errors."""
    bridge = server.configure_bridge(
        mock=True,
        scope_file=DEMO_SCOPE,
        storage_dir=tmp_path / "storage",
        log_level="WARNING",
    )
    try:
        res = bridge.call_tool("run_nmap", {"target": "127.0.0.1", "profile": "quick"})
        assert res["status"] == "success"
        assert bridge.is_connected is True
    finally:
        with caplog.at_level("DEBUG", logger="mcp_server.server"):
            server.shutdown_bridge()

    assert bridge.is_connected is False
    lowered = caplog.text.lower()
    assert "cancel scope" not in lowered
    assert "cancelscope" not in lowered
    assert "ignoring error while closing" not in lowered
