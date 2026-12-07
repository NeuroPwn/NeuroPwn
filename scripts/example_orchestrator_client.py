"""Example orchestrator client showing how core/orchestrator.py calls NeuroPwn MCP."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from mcp_server.client import NeuroPwnClient  # noqa: E402


async def run_demo() -> int:
    """Connect in mock mode, list tools, run nmap, handle approval_required, read evidence."""
    scope_file = REPO_ROOT / "docs" / "scope_demo.json"
    async with NeuroPwnClient(scope_file=scope_file, mock=True) as client:
        tools = await client.list_tools()
        print("Discovered tools:", [t["name"] for t in tools])

        status = await client.status()
        print("Engagement:", status.get("engagement_id"), "mock:", status.get("mock"))

        # 1. Authorized quick scan
        res = await client.call("run_nmap", {"target": "127.0.0.1", "profile": "quick"})
        print(f"run_nmap quick -> status={res.status.value}, evidence={res.evidence_file}")
        if res.evidence_file:
            ev = client.read_evidence(res, max_bytes=200)
            print(f"Evidence preview (untrusted={ev.untrusted}): {ev.text[:120]!r}")

        # 2. LOUD full_tcp scan -> approval_required (stop and show human approval instructions)
        loud = await client.call("run_nmap", {"target": "127.0.0.1", "profile": "full_tcp"})
        print(f"run_nmap full_tcp -> status={loud.status.value}")
        if loud.status.value == "approval_required" and loud.approval is not None:
            print(
                f"Action paused for human decision. Approve out-of-band with:\n"
                f"  python scripts/approve.py approve {loud.approval.approval_id}"
            )
    return 0


def main() -> int:
    return asyncio.run(run_demo())


if __name__ == "__main__":
    raise SystemExit(main())
