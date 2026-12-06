"""Synthetic component example only. Performs no scan and calls no model."""

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from memory.audit_log import AuditLog
from memory.db_manager import DatabaseManager, dispatch_memory_tool
from memory.lead_board import LeadBoard


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--db", required=True, help="Separate writable findings database"
    )
    options = parser.parse_args()
    db = DatabaseManager(options.db)
    db.initialize()
    execution = db.record_execution(
        "synthetic.example",
        "synthetic_component",
        {"synthetic": True},
        "Synthetic observation; no scan was executed",
        execution_id="synthetic-execution",
    )
    assert execution == db.record_execution(
        "synthetic.example",
        "synthetic_component",
        {"synthetic": True},
        "Synthetic observation; no scan was executed",
        execution_id="synthetic-execution",
    )
    db.record_finding(execution, finding_id="synthetic-finding")
    query = {"tool": "query_findings_db", "arguments": {"target": "synthetic.example"}}
    found = dispatch_memory_tool(query, caller_agent="report_agent", db_path=db.path)
    assert found["status"] == "success" and found["already_executed"]
    row = found["records"][0]
    assert all(row[k] is None for k in ("verdict", "cve_rag_data", "poc_bundle_path"))
    denied = dispatch_memory_tool(query, caller_agent="cve_rag_agent", db_path=db.path)
    assert denied["errors"] == ["memory_tool_not_allowed"]
    board = LeadBoard(db.path)
    lead = board.ingest_leads(
        "recon_agent",
        [
            {
                "target": "synthetic.example",
                "title": "Synthetic candidate",
                "priority": "low",
                "suggested_agent": "web_pentest_agent",
            }
        ],
    )[0]
    for status in ("investigating", "reported"):
        result = dispatch_memory_tool(
            {
                "tool": "update_lead_status",
                "arguments": {"lead_id": lead, "new_status": status},
            },
            caller_agent="operator",
            db_path=db.path,
        )
        assert result["status"] == "success"
    assert board.get_leads("synthetic.example")["leads"][0]["status"] == "reported"
    events = AuditLog(db.path).read_events()
    assert len(events) == 6
    print(
        json.dumps(
            {
                "status": "PASS",
                "origin": "SYNTHETIC_COMPONENT",
                "unknown_annotations_preserved": True,
                "role_denial_verified": True,
                "idempotency_verified": True,
                "audit_events": len(events),
            }
        )
    )


if __name__ == "__main__":
    main()
