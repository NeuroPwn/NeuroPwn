"""Agent findings storage and the contract-compatible read-only lookup tool.

No network, retrieval-model import, scan execution, or automatic database creation
on reads. The orchestrator supplies trusted caller identity to dispatch_memory_tool.
"""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import threading
import uuid
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ._common import (
    DATA_ACCESS_ERRORS,
    MAX_SUMMARY_LENGTH,
    MemoryValidationError,
    hash_arguments,
    normalize_timestamp,
    serialize_json,
    tool_error_response,
    validate_optional_text,
    validate_summary,
    validate_text,
)
from .audit_log import append_audit_event

# Preserve the previously delivered helper import.
arguments_hash = hash_arguments

APPLICATION_ID = 1313885489
SCHEMA_VERSION = 1
RAN_STATUSES = frozenset({"success", "deduplicated", "tool_failed", "timeout"})
VERDICTS = frozenset({"PROVEN", "REFUTED", "UNPROVEN", "INCONCLUSIVE"})
AGENTS = frozenset(
    {
        "operator",
        "recon_agent",
        "vuln_scanner_agent",
        "web_pentest_agent",
        "api_security_agent",
        "cve_rag_agent",
        "verifier_agent",
        "report_agent",
    }
)
_TABLES = {"memory_metadata", "executed_actions", "findings", "leads", "audit_log"}
_UNSET = object()
_DB_LOCK = threading.RLock()
_CONFIGURED_DB_PATH: Path | None = None


def resolve_configured_db_path(db_path: str | Path | None = None) -> str | Path | None:
    """Preserve explicit/env DB overrides; otherwise reuse the path set by init_db()."""
    if db_path is not None:
        return db_path
    env_path = os.environ.get("NEUROPWN_FINDINGS_DB")
    if env_path:
        return env_path
    with _DB_LOCK:
        return _CONFIGURED_DB_PATH

_FINDINGS_QUERY = (
    "SELECT f.finding_id,e.tool_name,e.target,e.executed_at,"
    "COALESCE(f.result_summary,e.result_summary) AS result_summary,"
    "f.verdict,f.cve_rag_data,f.poc_bundle_path "
    "FROM executed_actions e LEFT JOIN findings f USING(execution_id) WHERE "
)


@dataclass(frozen=True)
class _ToolSpec:
    allowed_agents: frozenset[str]
    required_arguments: frozenset[str]
    allowed_arguments: frozenset[str]


_TOOL_SPECS = {
    "query_findings_db": _ToolSpec(
        AGENTS - {"cve_rag_agent"},
        frozenset({"target"}),
        frozenset({"target", "tool_name", "finding_ids", "since"}),
    ),
    "get_leads": _ToolSpec(
        frozenset(
            {"operator", "recon_agent", "vuln_scanner_agent", "web_pentest_agent"}
        ),
        frozenset({"target"}),
        frozenset({"target", "status_filter", "max_results"}),
    ),
    "update_lead_status": _ToolSpec(
        frozenset({"operator", "verifier_agent"}),
        frozenset({"lead_id", "new_status"}),
        frozenset({"lead_id", "new_status", "reason"}),
    ),
}


def _validate_annotations(
    verdict: str | None = None,
    cve_rag_data: dict[str, Any] | None = None,
    poc_bundle_path: str | None = None,
    cve_year: int | None = None,
    remediation: str | None = None,
) -> dict[str, Any]:
    if verdict is not None and (
        not isinstance(verdict, str) or verdict not in VERDICTS
    ):
        raise MemoryValidationError("invalid_verdict")
    if cve_rag_data is not None and not isinstance(cve_rag_data, dict):
        raise MemoryValidationError("invalid_cve_rag_data")
    if cve_year is not None and (
        isinstance(cve_year, bool)
        or not isinstance(cve_year, int)
        or not 1999 <= cve_year <= 9999
    ):
        raise MemoryValidationError("invalid_cve_year")
    return {
        "verdict": verdict,
        "cve_rag_data": serialize_json(cve_rag_data)
        if cve_rag_data is not None
        else None,
        "poc_bundle_path": validate_optional_text(poc_bundle_path, "poc_bundle_path"),
        "cve_year": cve_year,
        "remediation": validate_optional_text(
            remediation, "remediation", MAX_SUMMARY_LENGTH
        ),
    }


class DatabaseManager:
    def __init__(self, db_path: str | Path | None = None):
        configured = (
            db_path if db_path is not None else os.environ.get("NEUROPWN_FINDINGS_DB")
        )
        self.path = (
            Path(configured)
            if configured
            else Path(__file__).resolve().parents[1] / "data" / "findings.db"
        )
        self.path = self.path.resolve()

    def _open(self, mode: str) -> sqlite3.Connection:
        conn = sqlite3.connect(
            self.path.as_uri() + "?mode=" + mode,
            uri=True,
            timeout=10,
            isolation_level=None,
        )
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("PRAGMA busy_timeout=10000")
            if mode == "ro":
                conn.execute("PRAGMA query_only=ON")
        except BaseException:
            conn.close()
            raise
        return conn

    @staticmethod
    def _validate(conn: sqlite3.Connection) -> None:
        if (
            conn.execute("PRAGMA application_id").fetchone()[0] != APPLICATION_ID
            or conn.execute("PRAGMA user_version").fetchone()[0] != SCHEMA_VERSION
        ):
            raise MemoryValidationError("unsupported_memory_database")
        tables = {
            row[0]
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
        if not _TABLES <= tables:
            raise MemoryValidationError("incomplete_memory_schema")
        row = conn.execute(
            "SELECT value FROM memory_metadata WHERE key='component'"
        ).fetchone()
        if not row or row[0] != "neuropwn-agent-memory":
            raise MemoryValidationError("unsupported_memory_database")

    def initialize(self) -> Path:
        """Explicitly initialize an empty DB; refuse foreign/legacy schemas."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        conn = self._open("rwc")
        try:
            conn.execute("BEGIN IMMEDIATE")
            objects = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master "
                    "WHERE substr(name,1,7) COLLATE NOCASE <> 'sqlite_'"
                )
            }
            app_id = conn.execute("PRAGMA application_id").fetchone()[0]
            version = conn.execute("PRAGMA user_version").fetchone()[0]
            if objects or app_id or version:
                self._validate(conn)
            else:
                statement = ""
                for line in (
                    Path(__file__)
                    .with_name("schema.sql")
                    .read_text(encoding="utf-8")
                    .splitlines(True)
                ):
                    statement += line
                    if sqlite3.complete_statement(statement):
                        conn.execute(statement)
                        statement = ""
                if statement.strip():
                    raise MemoryValidationError("incomplete_schema_sql")
                self._validate(conn)
                self._audit(
                    conn,
                    "memory.initialized",
                    {"schema_version": SCHEMA_VERSION},
                    actor="system",
                )
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()
        return self.path

    @contextmanager
    def connection(self, *, write: bool = False) -> Iterator[sqlite3.Connection]:
        conn = self._open("rw" if write else "ro")
        try:
            self._validate(conn)
            conn.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield conn
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

    @staticmethod
    def _audit(
        conn, action, details, *, actor="orchestrator", target=None, occurred_at=None
    ) -> int:
        return append_audit_event(
            conn,
            action,
            details,
            actor=actor,
            target=target,
            occurred_at=occurred_at,
        )

    def record_execution(
        self,
        target: str,
        tool_name: str,
        arguments: dict,
        result_summary: str,
        *,
        execution_id: str | None = None,
        executed_at: str | None = None,
        tool_status: str = "success",
        evidence_file: str | None = None,
        artifacts: list | None = None,
        source_agent: str = "orchestrator",
    ) -> str:
        """Internal recorder for calls that actually ran, not approval/denial results."""
        validate_text(target, "target")
        validate_text(tool_name, "tool_name", 128)
        validate_summary(result_summary)
        if not isinstance(tool_status, str) or tool_status not in RAN_STATUSES:
            raise MemoryValidationError("tool_did_not_run")
        if artifacts is not None and not isinstance(artifacts, list):
            raise MemoryValidationError("invalid_artifacts")
        execution_id = (
            validate_text(execution_id, "execution_id", 160)
            if execution_id is not None
            else "exec-" + uuid.uuid4().hex
        )
        record = {
            "execution_id": execution_id,
            "target": target,
            "tool_name": tool_name,
            "arguments_hash": hash_arguments(arguments),
            "executed_at": normalize_timestamp(executed_at),
            "tool_status": tool_status,
            "result_summary": result_summary,
            "evidence_file": validate_optional_text(evidence_file, "evidence_file"),
            "artifacts_json": serialize_json(
                artifacts if artifacts is not None else []
            ),
            "source_agent": validate_text(source_agent, "source_agent", 128),
        }
        with self.connection(write=True) as conn:
            previous = conn.execute(
                "SELECT * FROM executed_actions WHERE execution_id=?", (execution_id,)
            ).fetchone()
            if previous:
                compared = set(record) - (
                    {"executed_at"} if executed_at is None else set()
                )
                if any(previous[key] != record[key] for key in compared):
                    raise MemoryValidationError("execution_id_conflict")
                return execution_id
            conn.execute(
                "INSERT INTO executed_actions(execution_id,target,tool_name,arguments_hash,"
                "executed_at,tool_status,result_summary,evidence_file,artifacts_json,source_agent) "
                "VALUES(:execution_id,:target,:tool_name,:arguments_hash,:executed_at,"
                ":tool_status,:result_summary,:evidence_file,:artifacts_json,:source_agent)",
                record,
            )
            self._audit(
                conn,
                "execution.recorded",
                {
                    "execution_id": execution_id,
                    "tool_name": tool_name,
                    "arguments_hash": record["arguments_hash"],
                    "tool_status": tool_status,
                },
                actor=source_agent,
                target=target,
            )
        return execution_id

    def record_finding(
        self,
        execution_id: str,
        *,
        finding_id: str | None = None,
        result_summary: str | None = None,
        verdict=None,
        cve_rag_data=None,
        poc_bundle_path=None,
        cve_year=None,
        remediation=None,
    ) -> str:
        validate_text(execution_id, "execution_id", 160)
        finding_id = (
            validate_text(finding_id, "finding_id", 160)
            if finding_id is not None
            else "finding-" + uuid.uuid4().hex
        )
        annotation = _validate_annotations(
            verdict,
            cve_rag_data,
            poc_bundle_path,
            cve_year,
            remediation,
        )
        with self.connection(write=True) as conn:
            execution = conn.execute(
                "SELECT * FROM executed_actions WHERE execution_id=?", (execution_id,)
            ).fetchone()
            if not execution:
                raise MemoryValidationError("execution_not_found")
            summary = (
                execution["result_summary"]
                if result_summary is None
                else result_summary
            )
            validate_summary(summary)
            previous = conn.execute(
                "SELECT * FROM findings WHERE finding_id=?", (finding_id,)
            ).fetchone()
            if previous:
                if (
                    previous["execution_id"] != execution_id
                    or previous["result_summary"] != summary
                    or any(
                        value is not None and previous[key] != value
                        for key, value in annotation.items()
                    )
                ):
                    raise MemoryValidationError("finding_id_conflict")
                return finding_id
            record = {
                "finding_id": finding_id,
                "execution_id": execution_id,
                "result_summary": summary,
                **annotation,
            }
            conn.execute(
                "INSERT INTO findings(finding_id,execution_id,result_summary,verdict,"
                "cve_rag_data,poc_bundle_path,cve_year,remediation) "
                "VALUES(:finding_id,:execution_id,:result_summary,:verdict,:cve_rag_data,"
                ":poc_bundle_path,:cve_year,:remediation)",
                record,
            )
            self._audit(
                conn,
                "finding.recorded",
                {"finding_id": finding_id, "execution_id": execution_id},
                target=execution["target"],
            )
        return finding_id

    def annotate_finding(
        self,
        finding_id: str,
        *,
        verdict=_UNSET,
        cve_rag_data=_UNSET,
        poc_bundle_path=_UNSET,
        cve_year=_UNSET,
        remediation=_UNSET,
        actor="orchestrator",
    ) -> None:
        """Explicit annotations only; no inferred verdict, year, CVE or evidence path."""
        validate_text(finding_id, "finding_id", 160)
        supplied = {
            k: v
            for k, v in {
                "verdict": verdict,
                "cve_rag_data": cve_rag_data,
                "poc_bundle_path": poc_bundle_path,
                "cve_year": cve_year,
                "remediation": remediation,
            }.items()
            if v is not _UNSET
        }
        if not supplied:
            raise MemoryValidationError("no_annotations_supplied")
        validated = _validate_annotations(**supplied)
        updates = {key: validated[key] for key in supplied}
        with self.connection(write=True) as conn:
            row = conn.execute(
                "SELECT e.target FROM findings f "
                "JOIN executed_actions e USING(execution_id) WHERE f.finding_id=?",
                (finding_id,),
            ).fetchone()
            if not row:
                raise MemoryValidationError("finding_not_found")
            # Column names come only from this method's fixed annotation keywords.
            conn.execute(
                "UPDATE findings SET "
                + ",".join(key + "=?" for key in updates)
                + " WHERE finding_id=?",
                (*updates.values(), finding_id),
            )
            self._audit(
                conn,
                "finding.annotated",
                {
                    "finding_id": finding_id,
                    "fields": sorted(updates),
                    **({"verdict": verdict} if verdict is not _UNSET else {}),
                },
                actor=actor,
                target=row["target"],
            )

    def query_findings_db(
        self,
        target: str,
        tool_name: str | None = None,
        finding_ids: list[str] | None = None,
        since: str | None = None,
    ) -> dict[str, Any]:
        try:
            validate_text(target, "target")
            validate_optional_text(tool_name, "tool_name", 128)
            # Match the orchestrator fallback: an empty ID sequence means no
            # ID filter. Non-empty values still go through the strict list and
            # identifier validation below.
            if isinstance(finding_ids, (list, tuple)) and not finding_ids:
                finding_ids = None
            if finding_ids is not None:
                if (
                    not isinstance(finding_ids, list)
                    or not 1 <= len(finding_ids) <= 500
                ):
                    raise MemoryValidationError("invalid_finding_ids")
                for finding_id in finding_ids:
                    validate_text(finding_id, "finding_id", 160)
            clauses, values = ["e.target=?"], [target]
            if tool_name is not None:
                clauses.append("e.tool_name=?")
                values.append(tool_name)
            if since is not None:
                clauses.append("e.executed_at>=?")
                values.append(normalize_timestamp(since))
            where = " AND ".join(clauses)
            with self.connection() as conn:
                already = (
                    conn.execute(
                        "SELECT 1 FROM executed_actions e WHERE " + where + " LIMIT 1",
                        values,
                    ).fetchone()
                    is not None
                )
                if finding_ids is not None:
                    clauses.append(
                        "f.finding_id IN (" + ",".join("?" for _ in finding_ids) + ")"
                    )
                    values.extend(finding_ids)
                rows = conn.execute(
                    _FINDINGS_QUERY
                    + " AND ".join(clauses)
                    + " ORDER BY e.executed_at,e.execution_id,f.finding_id",
                    values,
                ).fetchall()
            records = [dict(row) for row in rows]
            for record in records:
                if record["cve_rag_data"] is not None:
                    record["cve_rag_data"] = json.loads(record["cve_rag_data"])
            return {
                "status": "success",
                "already_executed": already,
                "records": records,
                "errors": [],
            }
        except DATA_ACCESS_ERRORS as exc:
            return tool_error_response("query_findings_db", exc)


def init_db(db_path: str | Path | None = None) -> Path:
    """Orchestrator bridge helper: initialize DB and bind it as default bridge path."""
    if isinstance(db_path, str) and not db_path.strip():
        raise MemoryValidationError("invalid_db_path")
    manager = DatabaseManager(db_path)
    path = manager.initialize()
    with _DB_LOCK:
        global _CONFIGURED_DB_PATH
        _CONFIGURED_DB_PATH = path
    return path


def record_execution(
    target: str,
    tool_name: str,
    result_summary: str = "",
    finding_id: str | None = None,
    verdict: str | None = None,
    cve_rag_data: dict[str, Any] | None = None,
    poc_bundle_path: str | None = None,
    *,
    executed_at: str | None = None,
    arguments: dict[str, Any] | None = None,
    execution_id: str | None = None,
    tool_status: str = "success",
    evidence_file: str | None = None,
    artifacts: list[Any] | None = None,
    source_agent: str = "orchestrator",
    cve_year: int | None = None,
    remediation: str | None = None,
    db_path: str | Path | None = None,
) -> str:
    """Orchestrator bridge helper: record an execution and optional finding."""
    if finding_id is not None:
        validate_text(finding_id, "finding_id", 160)
    _validate_annotations(
        verdict, cve_rag_data, poc_bundle_path, cve_year, remediation
    )
    manager = DatabaseManager(resolve_configured_db_path(db_path))
    resolved_exec_id = manager.record_execution(
        target,
        tool_name,
        {} if arguments is None else arguments,
        result_summary,
        execution_id=execution_id,
        executed_at=executed_at,
        tool_status=tool_status,
        evidence_file=evidence_file,
        artifacts=artifacts,
        source_agent=source_agent,
    )
    if any(
        value is not None
        for value in (
            finding_id,
            verdict,
            cve_rag_data,
            poc_bundle_path,
            cve_year,
            remediation,
        )
    ):
        manager.record_finding(
            resolved_exec_id,
            finding_id=finding_id,
            result_summary=result_summary,
            verdict=verdict,
            cve_rag_data=cve_rag_data,
            poc_bundle_path=poc_bundle_path,
            cve_year=cve_year,
            remediation=remediation,
        )
    return resolved_exec_id


def query_findings(
    target: str,
    tool_name: str | None = None,
    finding_ids: Sequence[str] | None = None,
    since: str | None = None,
    *,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    """Orchestrator bridge alias over query_findings_db."""
    normalized_ids = list(finding_ids) if isinstance(finding_ids, tuple) else finding_ids
    return DatabaseManager(resolve_configured_db_path(db_path)).query_findings_db(
        target,
        tool_name,
        normalized_ids,  # type: ignore[arg-type]
        since,
    )


def query_findings_db(
    target: str,
    tool_name: str | None = None,
    finding_ids: list[str] | None = None,
    since: str | None = None,
    *,
    db_path: str | Path | None = None,
) -> dict[str, Any]:
    return DatabaseManager(resolve_configured_db_path(db_path)).query_findings_db(
        target, tool_name, finding_ids, since
    )


def dispatch_memory_tool(
    tool_call: Any, *, caller_agent: str, db_path: str | Path | None = None
) -> dict[str, Any]:
    """Internal trusted-orchestrator adapter; never an additional RAG MCP tool."""
    from .lead_board import get_leads, update_lead_status

    tool = tool_call.get("tool") if isinstance(tool_call, dict) else None
    arguments = tool_call.get("arguments") if isinstance(tool_call, dict) else None
    lead_id = arguments.get("lead_id") if isinstance(arguments, dict) else None
    if not isinstance(tool, str):
        return tool_error_response(None, "invalid_memory_tool_call")
    failure = tool_error_response(tool, "invalid_memory_tool_call", lead_id=lead_id)
    if (
        tool not in _TOOL_SPECS
        or not isinstance(arguments, dict)
        or set(tool_call) != {"tool", "arguments"}
    ):
        return failure
    specification = _TOOL_SPECS[tool]
    if (
        not isinstance(caller_agent, str)
        or caller_agent not in specification.allowed_agents
    ):
        return tool_error_response(tool, "memory_tool_not_allowed", lead_id=lead_id)
    if (
        not specification.required_arguments <= arguments.keys()
        or not arguments.keys() <= specification.allowed_arguments
    ):
        return failure
    handlers = {
        "query_findings_db": query_findings_db,
        "get_leads": get_leads,
        "update_lead_status": update_lead_status,
    }
    internal = {"actor": caller_agent} if tool == "update_lead_status" else {}
    return handlers[tool](**arguments, db_path=db_path, **internal)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Initialize a separate NeuroPwn findings DB"
    )
    parser.add_argument(
        "--db", help="Defaults to NEUROPWN_FINDINGS_DB or data/findings.db"
    )
    parser.add_argument("--init", action="store_true", required=True)
    options = parser.parse_args()
    DatabaseManager(options.db).initialize()
    print(json.dumps({"status": "initialized", "schema_version": SCHEMA_VERSION}))
