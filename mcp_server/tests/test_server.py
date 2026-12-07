"""End-to-end MCP stdio protocol tests running python -m mcp_server.main --mock."""

from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from mcp_server.core.models import ExecutionResult

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
SHIPPED_CONFIG = REPO_ROOT / "mcp_server" / "config"


def _prepare_temp_env(tmp_path: Path, *, max_rate_rps: int = 50) -> tuple[Path, Path]:
    cfg = tmp_path / "config"
    storage = tmp_path / "storage"
    cfg.mkdir()
    shutil.copy(SHIPPED_CONFIG / "tools.jsonl", cfg / "tools.jsonl")
    shutil.copy(SHIPPED_CONFIG / "policies.json", cfg / "policies.json")

    scope = json.loads((SHIPPED_CONFIG / "scope.example.json").read_text(encoding="utf-8"))
    scope["rules"]["max_rate_rps"] = max_rate_rps
    scope["mcp"]["allow_private_ips"] = True
    (cfg / "scope.json").write_text(json.dumps(scope), encoding="utf-8")
    return cfg, storage


@pytest.mark.anyio
async def test_mcp_stdio_mock_e2e_discovery_calls_and_resilience(tmp_path: Path) -> None:
    cfg_dir, storage_dir = _prepare_temp_env(tmp_path)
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

    async with stdio_client(params) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            await session.initialize()

            # 1. Tool discovery
            listed = await session.list_tools()
            names = [tool.name for tool in listed.tools]
            assert names == ["neuropwn_status", "run_nmap", "run_curl"]
            nmap_tool = listed.tools[1]
            assert nmap_tool.input_schema["additionalProperties"] is False
            assert "OPSEC: MODERATE" in (nmap_tool.description or "")

            # 2. neuropwn_status call (returns its own small JSON status object)
            status_res = await session.call_tool("neuropwn_status", {})
            assert status_res.is_error is False
            status_obj = json.loads(status_res.content[0].text)
            assert status_obj["mock"] is True
            assert status_obj["engagement_id"] == "neuropwn-local-lab"
            assert status_obj["docker_health"] is None
            assert status_obj["adapter_health"] is None
            assert status_obj["burp_configured"] is False

            # 3. Mock run_nmap call
            nmap_res = await session.call_tool(
                "run_nmap",
                {"target": "127.0.0.1", "profile": "quick"},
            )
            assert nmap_res.is_error is False
            parsed_nmap = ExecutionResult.model_validate_json(nmap_res.content[0].text)
            assert parsed_nmap.status.value == "success"
            assert parsed_nmap.metadata.mock is True
            assert parsed_nmap.metadata.untrusted_output is True
            assert parsed_nmap.data["summary"]["open_ports"] == 1
            assert nmap_res.structured_content is not None

            # 4. Invalid arguments
            bad_args = await session.call_tool("run_nmap", {"target": "-oN"})
            assert bad_args.is_error is True
            bad_obj = ExecutionResult.model_validate_json(bad_args.content[0].text)
            assert bad_obj.status.value == "invalid_input"
            assert bad_obj.error is not None and bad_obj.error.code.value == "INVALID_INPUT"

            # 5. Out-of-scope target
            oos_res = await session.call_tool("run_nmap", {"target": "8.8.8.8"})
            assert oos_res.is_error is True
            oos_obj = ExecutionResult.model_validate_json(oos_res.content[0].text)
            assert oos_obj.status.value == "denied"
            assert oos_obj.error is not None and oos_obj.error.code.value == "SCOPE_DENIED"

            # 6. Unknown tool
            unk_res = await session.call_tool("no_such_tool", {"target": "127.0.0.1"})
            assert unk_res.is_error is True
            unk_obj = ExecutionResult.model_validate_json(unk_res.content[0].text)
            assert unk_obj.status.value == "invalid_input"
            assert unk_obj.error is not None and unk_obj.error.code.value == "UNKNOWN_TOOL"

            # 7. Burst of 20 calls (with dedup hits + distinct IP checks)
            for idx in range(20):
                burst_res = await session.call_tool(
                    "run_nmap",
                    {"target": "127.0.0.1", "profile": "quick" if idx % 2 == 0 else "basic"},
                )
                burst_obj = ExecutionResult.model_validate_json(burst_res.content[0].text)
                assert burst_obj.success is True

            # 8. Server still alive and responsive after bad calls & burst
            final_status = await session.call_tool("neuropwn_status", {})
            assert final_status.is_error is False
