"""Full end-to-end MCP stdio flow test (S7 Task 2).

Exercises a real `python -m mcp_server.main --mock --transport stdio` server process
and validates every step against execution_result.json, audit.jsonl, state.db,
stored results/<engagement>/<execution_id>.json, and evidence_file on disk.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = Path(__file__).resolve().parents[2]
CONFIG_DIR = ROOT / "mcp_server" / "config"
SCHEMAS_DIR = ROOT / "mcp_server" / "schemas"


def _assert_step_persisted(
    *,
    payload: dict[str, Any],
    validator: Draft202012Validator,
    storage: Path,
    expected_status: str,
    expect_evidence: bool,
) -> None:
    errors = list(validator.iter_errors(payload))
    assert not errors, f"Schema errors for {payload.get('tool')}/{expected_status}: {errors}"
    assert payload["status"] == expected_status

    exec_id = payload["execution_id"]
    eng_id = payload["engagement_id"]

    # 1. Audit log contains matching entry
    audit_lines = (
        (storage / "audit_logs" / "audit.jsonl")
        .read_text(encoding="utf-8")
        .strip()
        .splitlines()
    )
    audit_entries = [json.loads(line) for line in audit_lines]
    matching_audit = [entry for entry in audit_entries if entry["execution_id"] == exec_id]
    assert len(matching_audit) == 1
    assert matching_audit[0]["status"] == expected_status

    # 2. state.db contains matching executions row
    conn = sqlite3.connect(str(storage / "state" / "state.db"))
    try:
        row = conn.execute(
            "SELECT execution_id, engagement_id, tool, status, result_path "
            "FROM executions WHERE execution_id = ?",
            (exec_id,),
        ).fetchone()
    finally:
        conn.close()
    assert row is not None
    assert row[1] == eng_id
    assert row[3] == expected_status
    assert row[4]

    # 3. Stored result JSON file exists on disk and parses cleanly
    stored_result = storage / row[4]
    assert stored_result.is_file()
    stored_payload = json.loads(stored_result.read_text(encoding="utf-8"))
    assert stored_payload["execution_id"] == exec_id
    assert stored_payload["status"] == expected_status

    # 4. Evidence file check
    if expect_evidence:
        assert isinstance(payload["evidence_file"], str) and payload["evidence_file"]
        assert (storage / payload["evidence_file"]).is_file()
    else:
        assert payload["evidence_file"] is None


@pytest.mark.anyio
async def test_e2e_full_mock_mcp_flow_with_real_approve_cli(tmp_path: Path) -> None:
    """Discovery -> status -> nmap quick -> dedup -> denied -> full_tcp -> approve -> curl."""
    result_schema = json.loads((SCHEMAS_DIR / "execution_result.json").read_text(encoding="utf-8"))
    validator = Draft202012Validator(result_schema)

    config = tmp_path / "config"
    storage = tmp_path / "storage"
    config.mkdir()
    shutil.copy(CONFIG_DIR / "policies.json", config / "policies.json")
    shutil.copy(CONFIG_DIR / "tools.jsonl", config / "tools.jsonl")
    shutil.copy(ROOT / "docs" / "scope_demo.json", config / "scope.json")

    env = os.environ.copy()
    env["NEUROPWN_CONFIG_DIR"] = str(config)
    env["NEUROPWN_STORAGE_DIR"] = str(storage)
    env["NEUROPWN_LOG_LEVEL"] = "WARNING"
    env.pop("NEUROPWN_SCOPE_FILE", None)

    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "mcp_server.main", "--mock", "--transport", "stdio"],
        env=env,
        cwd=str(ROOT),
    )

    async with stdio_client(params) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            await session.initialize()

            # 1. Tool discovery
            listed = await session.list_tools()
            tool_names = {tool.name for tool in listed.tools}
            assert tool_names == {"neuropwn_status", "run_nmap", "run_curl"}

            # 2. neuropwn_status
            st_res = await session.call_tool("neuropwn_status", {})
            status_obj = json.loads(st_res.content[0].text)
            assert status_obj["mock"] is True
            assert status_obj["engagement_id"] == "neuropwn-local-lab"
            assert set(status_obj["enabled_tools"]) == {"run_nmap", "run_curl"}

            # 3. run_nmap quick -> success
            r_quick = json.loads(
                (
                    await session.call_tool(
                        "run_nmap", {"target": "127.0.0.1", "profile": "quick"}
                    )
                )
                .content[0]
                .text
            )
            _assert_step_persisted(
                payload=r_quick,
                validator=validator,
                storage=storage,
                expected_status="success",
                expect_evidence=True,
            )

            # 4. Repeat exact same call -> deduplicated
            r_dedup = json.loads(
                (
                    await session.call_tool(
                        "run_nmap", {"target": "127.0.0.1", "profile": "quick"}
                    )
                )
                .content[0]
                .text
            )
            _assert_step_persisted(
                payload=r_dedup,
                validator=validator,
                storage=storage,
                expected_status="deduplicated",
                expect_evidence=True,
            )
            assert r_dedup["deduplicated_from"] == r_quick["execution_id"]

            # 5. Out-of-scope target -> denied
            r_denied = json.loads(
                (
                    await session.call_tool(
                        "run_nmap", {"target": "evil.example", "profile": "quick"}
                    )
                )
                .content[0]
                .text
            )
            _assert_step_persisted(
                payload=r_denied,
                validator=validator,
                storage=storage,
                expected_status="denied",
                expect_evidence=False,
            )
            assert r_denied["error"]["code"] == "SCOPE_DENIED"

            # 6. run_nmap full_tcp -> approval_required
            r_appr = json.loads(
                (
                    await session.call_tool(
                        "run_nmap", {"target": "127.0.0.1", "profile": "full_tcp"}
                    )
                )
                .content[0]
                .text
            )
            _assert_step_persisted(
                payload=r_appr,
                validator=validator,
                storage=storage,
                expected_status="approval_required",
                expect_evidence=False,
            )
            approval_id = r_appr["approval"]["approval_id"]

            # 7. Human approves out-of-band via real scripts/approve.py CLI
            proc = subprocess.run(  # noqa: S603
                [sys.executable, str(ROOT / "scripts" / "approve.py"), "approve", approval_id],
                env=env,
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                check=False,
                timeout=15,
            )
            assert proc.returncode == 0, f"approve.py failed: {proc.stderr}\n{proc.stdout}"

            # 8. Retry exact same run_nmap full_tcp -> success (one-time approval consumed)
            r_full = json.loads(
                (
                    await session.call_tool(
                        "run_nmap", {"target": "127.0.0.1", "profile": "full_tcp"}
                    )
                )
                .content[0]
                .text
            )
            _assert_step_persisted(
                payload=r_full,
                validator=validator,
                storage=storage,
                expected_status="success",
                expect_evidence=True,
            )

            # 9. run_curl GET -> success
            r_curl_get = json.loads(
                (
                    await session.call_tool(
                        "run_curl",
                        {
                            "url": "http://127.0.0.1:3000/rest/products/search?q=apple",
                            "method": "GET",
                        },
                    )
                )
                .content[0]
                .text
            )
            _assert_step_persisted(
                payload=r_curl_get,
                validator=validator,
                storage=storage,
                expected_status="success",
                expect_evidence=True,
            )

            # 10. run_curl POST -> approval_required
            r_curl_post = json.loads(
                (
                    await session.call_tool(
                        "run_curl",
                        {
                            "url": "http://127.0.0.1:3000/api/Feedbacks",
                            "method": "POST",
                            "headers": {"Content-Type": "application/json"},
                            "body": '{"comment":"test"}',
                        },
                    )
                )
                .content[0]
                .text
            )
            _assert_step_persisted(
                payload=r_curl_post,
                validator=validator,
                storage=storage,
                expected_status="approval_required",
                expect_evidence=False,
            )
