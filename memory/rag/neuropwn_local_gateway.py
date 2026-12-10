"""Explicit opt-in Team ToolGateway subclass, not an Agent/orchestrator replacement.

Trusted application code supplies the engagement, ToolContext and initialized DB.
The original Team CLI and bridges are unchanged. Only RAG and Memory are enabled.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from core.orchestrator import ToolContext, ToolGateway
from memory.db_manager import AGENTS, DatabaseManager, dispatch_memory_tool
from memory.lead_board import LeadBoard
from .contracts import ToolCallValidationError, validate_tool_call
from .remote_client import remote_search

MAX_STORED_RAG_BYTES = 60_000


class LocalRagGateway(ToolGateway):
    """Retain Team execute permission/approval/state gates; choose owned dispatch.

    No initialization on construction, hidden global DB, network scans or LLM.
    Successful retrievals are persisted as UNPROVEN intelligence, never exposure.
    Caller identity/allowed_tools must come from trusted code, not tool JSON.
    """
    TOOLS = frozenset({"cve_rag_search", "query_findings_db", "get_leads", "update_lead_status"})

    def __init__(self, *, target: str, findings_db: str | Path):
        if not isinstance(target, str) or not target.strip():
            raise ValueError("explicit engagement target required")
        path = Path(findings_db)
        if not path.is_absolute():
            raise ValueError("explicit absolute findings DB required")
        self.target = target
        self.db = DatabaseManager(path)
        with self.db.connection():
            pass  # Validate an existing Memory identity; never initialize a DB.
        super().__init__(self.db, LeadBoard(path), None, external_handler=self._disabled)

    @staticmethod
    def _disabled(tool, args):
        return ToolGateway._error("opt-in gateway permits only RAG and Memory")

    def execute(self, tool, args, ctx):
        if not isinstance(ctx, ToolContext) or ctx.agent_name not in AGENTS:
            return self._error("trusted ToolContext required")
        if tool not in self.TOOLS or tool not in ctx.allowed_tools:
            return self._error("tool is outside this caller's allowed tools")
        if not isinstance(args, dict):
            return self._error("arguments must be an object")
        if "target" in args and args["target"] != self.target:
            return self._error("target is outside this engagement")
        if tool == "update_lead_status":
            if not isinstance(args.get("lead_id"), str):
                return self._error("lead_id must be a string")
            with self.db.connection() as conn:
                row = conn.execute("SELECT target FROM leads WHERE lead_id=?", (args.get("lead_id"),)).fetchone()
            if not row or row[0] != self.target:
                return self._error("lead is outside this engagement")
        result = super().execute(tool, args, ctx)
        if tool == "query_findings_db" and result.get("status") == "success":
            ctx.state_checked = True
        return result

    def _dispatch(self, tool, args, ctx):
        if tool != "cve_rag_search":
            return dispatch_memory_tool({"tool": tool, "arguments": dict(args)}, caller_agent=ctx.agent_name, db_path=self.db.path)
        try:
            call = validate_tool_call({"tool": tool, "arguments": dict(args)})
        except ToolCallValidationError:
            return self._error("invalid cve_rag_search arguments")
        if os.environ.get("RAG_MODE", "").lower() != "remote":
            return self._error("explicit remote mode required; no local/demo fallback")
        result = remote_search(call)
        # Only a successful authenticated backend response proves execution here.
        # Pre-dispatch/transport/ambiguous failures must not become executed scans.
        if result.get("status") not in {"success", "no_data"}:
            return result
        vulns = (result.get("result") or {}).get("vulnerabilities") or []
        count = len(vulns)
        summary = f"RAG retrieval returned {count} source records; target exposure unverified."
        execution = self.db.record_execution(self.target, tool, call["arguments"], summary, tool_status="success", source_agent=ctx.agent_name)
        stored_rag: dict = result
        if len(json.dumps(result, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) > MAX_STORED_RAG_BYTES:
            stored_rag = {
                "tool": result.get("tool"),
                "status": result.get("status"),
                "truncated": True,
                "result": {
                    "vulnerabilities": [
                        {
                            "cve_id": v.get("cve_id"),
                            "severity": v.get("severity"),
                            "cvss": v.get("cvss") if "cvss" in v else v.get("cvss_score"),
                            "published_year": v.get("published_year"),
                            "cwe_id": v.get("cwe_id"),
                        }
                        for v in vulns[:25]
                        if isinstance(v, dict)
                    ],
                },
                "meta": result.get("meta") or {},
            }
        self.db.record_finding(execution, verdict="UNPROVEN", cve_rag_data=stored_rag)
        return result

    def ingest_leads(self, *, source_agent, leads):
        """Trusted local integration hook; all lead metadata is supplied explicitly."""
        if not isinstance(leads, list) or any(not isinstance(x, dict) or x.get("target") != self.target for x in leads):
            raise ValueError("lead is outside this engagement")
        return self.leads.ingest_leads(source_agent, leads)
