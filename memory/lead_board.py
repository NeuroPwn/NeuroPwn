"""Persistent leads and forward-only status transitions, not a scan executor."""

from __future__ import annotations

import sqlite3
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ._common import (
    DATA_ACCESS_ERRORS,
    MemoryValidationError,
    normalize_timestamp,
    tool_error_response,
    validate_optional_text,
    validate_text,
)
from .audit_log import append_audit_event
from .db_manager import AGENTS, DatabaseManager, resolve_configured_db_path

STATUSES = frozenset({"open", "investigating", "killed", "reported"})
PRODUCERS = frozenset({"recon_agent", "vuln_scanner_agent", "web_pentest_agent"})
PRIORITIES = frozenset({"critical", "high", "medium", "low"})
TRANSITIONS = {
    "open": frozenset({"investigating", "killed", "reported"}),
    "investigating": frozenset({"killed", "reported"}),
    "killed": frozenset(),
    "reported": frozenset(),
}


@dataclass(frozen=True)
class _LeadDefinition:
    target: str
    summary: str
    priority: str
    suggested_agent: str


def _parse_lead(value: Any) -> _LeadDefinition:
    if not isinstance(value, dict):
        raise MemoryValidationError("invalid_lead")
    priority = value.get("priority")
    if not isinstance(priority, str) or priority not in PRIORITIES:
        raise MemoryValidationError("invalid_lead_priority")
    return _LeadDefinition(
        target=validate_text(value.get("target"), "target"),
        summary=validate_text(value.get("title"), "lead_title", 8192),
        priority=priority,
        suggested_agent=validate_text(
            value.get("suggested_agent"), "suggested_agent", 128
        ),
    )


class LeadBoard:
    def __init__(self, db_path=None):
        self.db = DatabaseManager(db_path)

    def ingest_leads(self, source_agent: str, leads: list[dict]) -> list[str]:
        """Orchestrator-only persistence of the supplied agent leads array.

        Exact (target, title) duplicates retain their original identity/status.
        Scope authorization is the orchestrator's job, before calling this helper.
        """
        if not isinstance(source_agent, str) or source_agent not in PRODUCERS:
            raise MemoryValidationError("invalid_lead_source_agent")
        if not isinstance(leads, list) or len(leads) > 500:
            raise MemoryValidationError("invalid_leads")
        validated = [_parse_lead(lead) for lead in leads]
        with self.db.connection(write=True) as conn:
            return [
                self._insert_or_reuse(conn, source_agent, lead) for lead in validated
            ]

    @staticmethod
    def _insert_lead_row(
        conn: sqlite3.Connection,
        *,
        target: str,
        source_agent: str,
        summary: str,
        priority: str,
        suggested_agent: str | None,
        lead_id: str | None = None,
    ) -> str:
        previous = conn.execute(
            "SELECT lead_id FROM leads WHERE target=? AND summary=?",
            (target, summary),
        ).fetchone()
        if previous:
            return previous["lead_id"]
        resolved_id = lead_id if lead_id is not None else "lead-" + uuid.uuid4().hex
        if lead_id is not None:
            existing = conn.execute(
                "SELECT target,summary FROM leads WHERE lead_id=?",
                (resolved_id,),
            ).fetchone()
            if existing and (
                existing["target"] != target or existing["summary"] != summary
            ):
                raise MemoryValidationError("lead_id_conflict")
        now = normalize_timestamp()
        conn.execute(
            "INSERT INTO leads(lead_id,target,source_agent,status,summary,priority,"
            "suggested_agent,created_at,updated_at) VALUES(?,?,?,'open',?,?,?,?,?)",
            (
                resolved_id,
                target,
                source_agent,
                summary,
                priority,
                suggested_agent,
                now,
                now,
            ),
        )
        append_audit_event(
            conn,
            "lead.created",
            {"lead_id": resolved_id, "priority": priority},
            actor=source_agent,
            target=target,
        )
        return resolved_id

    @staticmethod
    def _insert_or_reuse(
        conn: sqlite3.Connection, source_agent: str, lead: _LeadDefinition
    ) -> str:
        return LeadBoard._insert_lead_row(
            conn,
            target=lead.target,
            source_agent=source_agent,
            summary=lead.summary,
            priority=lead.priority,
            suggested_agent=lead.suggested_agent,
        )

    def add_lead(
        self,
        target: str,
        source_agent: str,
        summary: str,
        lead_id: str | None = None,
        *,
        priority: str = "medium",
        suggested_agent: str | None = None,
    ) -> str:
        """Orchestrator bridge helper: persist one lead with explicit defaults."""
        target_val = validate_text(target, "target")
        agent_val = validate_text(source_agent, "lead_source_agent", 128)
        if agent_val not in AGENTS and agent_val != "orchestrator":
            raise MemoryValidationError("invalid_lead_source_agent")
        summary_val = validate_text(summary, "lead_title", 8192)
        resolved_id = (
            validate_text(lead_id, "lead_id", 160) if lead_id is not None else None
        )
        if not isinstance(priority, str) or priority not in PRIORITIES:
            raise MemoryValidationError("invalid_lead_priority")
        suggested_val = validate_optional_text(
            suggested_agent, "suggested_agent", 128
        )
        with self.db.connection(write=True) as conn:
            return self._insert_lead_row(
                conn,
                target=target_val,
                source_agent=agent_val,
                summary=summary_val,
                priority=priority,
                suggested_agent=suggested_val,
                lead_id=resolved_id,
            )

    def ingest_agent_response(self, response: dict) -> list[str]:
        if not isinstance(response, dict):
            raise MemoryValidationError("invalid_agent_response")
        leads = response.get("leads", [])
        if not isinstance(leads, list):
            raise MemoryValidationError("invalid_leads")
        if not leads:
            return []
        return self.ingest_leads(response.get("agent"), leads)

    def get_leads(
        self, target: str, status_filter: str | None = None, max_results: int = 20
    ) -> dict[str, Any]:
        try:
            validate_text(target, "target")
            if status_filter is not None and (
                not isinstance(status_filter, str) or status_filter not in STATUSES
            ):
                raise MemoryValidationError("invalid_status_filter")
            if (
                isinstance(max_results, bool)
                or not isinstance(max_results, int)
                or max_results < 1
            ):
                raise MemoryValidationError("invalid_max_results")
            sql, values = (
                "SELECT lead_id,target,source_agent,status,summary,created_at,updated_at "
                "FROM leads WHERE target=?",
                [target],
            )
            if status_filter is not None:
                sql += " AND status=?"
                values.append(status_filter)
            sql += " ORDER BY created_at,lead_id LIMIT ?"
            values.append(max_results)
            with self.db.connection() as conn:
                leads = [dict(row) for row in conn.execute(sql, values)]
            return {"status": "success", "leads": leads, "errors": []}
        except DATA_ACCESS_ERRORS as exc:
            return tool_error_response("get_leads", exc)

    def update_lead_status(
        self,
        lead_id: str,
        new_status: str,
        reason: str | None = None,
        *,
        actor: str = "orchestrator",
    ) -> dict[str, Any]:
        try:
            validate_text(lead_id, "lead_id", 160)
            validate_text(actor, "actor", 128)
            if not isinstance(new_status, str) or new_status not in {
                "investigating",
                "killed",
                "reported",
            }:
                raise MemoryValidationError("invalid_new_status")
            if reason is not None:
                validate_text(reason, "reason", 8192)
            if new_status == "killed" and reason is None:
                raise MemoryValidationError("killed_requires_reason")
            with self.db.connection(write=True) as conn:
                lead = conn.execute(
                    "SELECT target,status FROM leads WHERE lead_id=?", (lead_id,)
                ).fetchone()
                if not lead:
                    raise MemoryValidationError("lead_not_found")
                old = lead["status"]
                if old != new_status and new_status not in TRANSITIONS[old]:
                    raise MemoryValidationError("invalid_lead_transition")
                if old != new_status:
                    conn.execute(
                        "UPDATE leads SET status=?,updated_at=? WHERE lead_id=?",
                        (new_status, normalize_timestamp(), lead_id),
                    )
                    append_audit_event(
                        conn,
                        "lead.status_changed",
                        {
                            "lead_id": lead_id,
                            "from": old,
                            "to": new_status,
                            "reason": reason,
                        },
                        target=lead["target"],
                        actor=actor,
                    )
            return {"status": "success", "lead_id": lead_id, "errors": []}
        except DATA_ACCESS_ERRORS as exc:
            return tool_error_response("update_lead_status", exc, lead_id=lead_id)


def add_lead(
    target: str,
    source_agent: str,
    summary: str,
    lead_id: str | None = None,
    *,
    priority: str = "medium",
    suggested_agent: str | None = None,
    db_path: str | Path | None = None,
) -> str:
    return LeadBoard(resolve_configured_db_path(db_path)).add_lead(
        target,
        source_agent,
        summary,
        lead_id,
        priority=priority,
        suggested_agent=suggested_agent,
    )


def get_leads(
    target: str,
    status_filter: str | None = None,
    max_results: int = 20,
    *,
    db_path=None,
) -> dict[str, Any]:
    return LeadBoard(resolve_configured_db_path(db_path)).get_leads(
        target, status_filter, max_results
    )


def update_lead_status(
    lead_id: str,
    new_status: str,
    reason: str | None = None,
    *,
    db_path=None,
    actor: str = "orchestrator",
) -> dict[str, Any]:
    return LeadBoard(resolve_configured_db_path(db_path)).update_lead_status(
        lead_id, new_status, reason, actor=actor
    )
