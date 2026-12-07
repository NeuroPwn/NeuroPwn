"""Demonstrate zero-edit Orchestrator ToolGateway <-> STDIO MCP integration.

Shows how ``core.orchestrator.ToolGateway`` automatically discovers
``mcp_server.server.handle_tool_call`` and runs tool calls through a single
persistent STDIO MCP subprocess (``NeuroPwnClient``) without editing any file
under ``core/``.

Run from repository root:
    python scripts/example_orchestrator_bridge.py
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.orchestrator import LeadBoardBridge, MemoryBridge, ToolContext, ToolGateway  # noqa: E402
from mcp_server.server import configure_bridge, get_bridge, shutdown_bridge  # noqa: E402


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="neuropwn-bridge-demo-") as tmp_storage:
        configure_bridge(
            mock=True,
            scope_file=REPO_ROOT / "docs" / "scope_demo.json",
            storage_dir=tmp_storage,
            log_level="WARNING",
        )

        try:
            gateway = ToolGateway(MemoryBridge(), LeadBoardBridge(), orchestrator=None)  # type: ignore[arg-type]
            if gateway.external_handler is None:
                print("[ERROR] ToolGateway did not discover mcp_server.server external handler.")
                return 1

            ctx = ToolContext(agent_name="recon_agent", state_checked=True)

            print("1) Executing run_nmap (quick, mock STDIO MCP via ToolGateway)...")
            nmap_res = gateway.execute("run_nmap", {"target": "127.0.0.1", "profile": "quick"}, ctx)
            print(
                json.dumps(
                    {
                        "status": nmap_res.get("status"),
                        "tool": nmap_res.get("tool"),
                        "evidence_file": nmap_res.get("evidence_file"),
                        "summary": (nmap_res.get("data") or {}).get("summary"),
                    },
                    indent=2,
                )
            )

            print("2) Executing gated call run_nmap (full_tcp) -> expects approval_required...")
            gated = gateway.execute("run_nmap", {"target": "127.0.0.1", "profile": "full_tcp"}, ctx)
            print(
                json.dumps(
                    {
                        "status": gated.get("status"),
                        "approval": gated.get("approval"),
                        "error": gated.get("error"),
                    },
                    indent=2,
                )
            )

            approval = gated.get("approval") or {}
            approval_id = approval.get("approval_id")
            if approval_id:
                print(f"3) Recording human out-of-band approval for {approval_id}...")
                get_bridge().record_approval(approval_id, by="human-operator")
                print("4) Replaying exact same tool call...")
                replayed = gateway.execute(
                    "run_nmap", {"target": "127.0.0.1", "profile": "full_tcp"}, ctx
                )
                print(
                    json.dumps(
                        {
                            "status": replayed.get("status"),
                            "success": replayed.get("success"),
                            "evidence_file": replayed.get("evidence_file"),
                        },
                        indent=2,
                    )
                )
        finally:
            shutdown_bridge()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
