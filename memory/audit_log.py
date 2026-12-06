"""Local append-only audit trail; no new agent/MCP tool is registered.

Redaction covers known credential fields/patterns, not arbitrary secrets hidden
in free prose. Do not submit raw credential files or unredacted evidence here.
"""

from __future__ import annotations

import json
import re
import sqlite3
from typing import Any

from ._common import (
    MemoryValidationError,
    normalize_timestamp,
    serialize_json,
    validate_optional_text,
    validate_text,
)

_SECRET_KEY = re.compile(
    r"password|passwd|secret|token|api[-_]?key|authorization|cookie|session", re.I
)
_BEARER = re.compile(r"\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+", re.I)
_HEADER = re.compile(
    r"\b(Authorization|Proxy-Authorization|Cookie|Set-Cookie)[ \t]*:[^\r\n]*", re.I
)
_ASSIGNMENT = re.compile(
    r"((?:password|passwd|secret|token|api[_-]?key|authorization|cookie)\s*[=:]\s*)"
    r"(?:\"[^\"]*\"|'[^']*'|[^\s,;&]+)",
    re.I,
)
_URL_CREDENTIALS = re.compile(r"(https?://)[^/\s@]+@", re.I)
_URL_SECRET = re.compile(
    r"([?&](?:token|api[_-]?key|password|secret|access_token)=)[^&#\s]+", re.I
)


def redact_details(value: Any, _depth: int = 0) -> Any:
    if _depth > 24:
        raise MemoryValidationError("audit_details_too_deep")
    if isinstance(value, dict):
        if any(not isinstance(key, str) for key in value):
            raise MemoryValidationError("json_keys_must_be_strings")
        return {
            key: "[REDACTED]"
            if _SECRET_KEY.search(key)
            else redact_details(item, _depth + 1)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [redact_details(item, _depth + 1) for item in value]
    if isinstance(value, str):
        value = _HEADER.sub(lambda match: match.group(1) + ": [REDACTED]", value)
        value = _BEARER.sub(lambda match: match.group(1) + " [REDACTED]", value)
        value = _ASSIGNMENT.sub(lambda match: match.group(1) + "[REDACTED]", value)
        value = _URL_CREDENTIALS.sub(r"\1[REDACTED]@", value)
        return _URL_SECRET.sub(r"\1[REDACTED]", value)
    return value


def append_audit_event(
    connection: sqlite3.Connection,
    action: str,
    details: Any,
    *,
    actor: str = "orchestrator",
    target: str | None = None,
    occurred_at: str | None = None,
) -> int:
    """Append within the caller's transaction; never commits independently."""
    audit_target = validate_optional_text(target, "target")
    if audit_target is not None:
        audit_target = redact_details(audit_target)
    values = (
        normalize_timestamp(occurred_at),
        validate_text(actor, "actor", 128),
        validate_text(action, "action", 128),
        audit_target,
        serialize_json(redact_details(details), maximum=65536),
    )
    cursor = connection.execute(
        "INSERT INTO audit_log(occurred_at,actor,action,target,details_json) VALUES(?,?,?,?,?)",
        values,
    )
    if cursor.lastrowid is None:
        raise RuntimeError("Audit insertion returned no event ID")
    return cursor.lastrowid


class AuditLog:
    def __init__(self, db_path=None):
        # The standalone convenience wrapper constructs storage only when used.
        # The transaction writer above has no dependency on DatabaseManager.
        from .db_manager import DatabaseManager

        self.db = DatabaseManager(db_path)

    def append(
        self,
        action: str,
        details: Any,
        *,
        actor: str = "orchestrator",
        target: str | None = None,
        occurred_at: str | None = None,
    ) -> int:
        with self.db.connection(write=True) as conn:
            return append_audit_event(
                conn,
                action,
                details,
                actor=actor,
                target=target,
                occurred_at=occurred_at,
            )

    def read_events(
        self,
        *,
        target: str | None = None,
        after_id: int = 0,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        if target is not None:
            target = redact_details(validate_text(target, "target"))
        if (
            isinstance(after_id, bool)
            or not isinstance(after_id, int)
            or after_id < 0
            or isinstance(limit, bool)
            or not isinstance(limit, int)
            or not 1 <= limit <= 1000
        ):
            raise MemoryValidationError("invalid_audit_pagination")
        sql, values = "SELECT * FROM audit_log WHERE event_id>?", [after_id]
        if target is not None:
            sql += " AND target=?"
            values.append(target)
        sql += " ORDER BY event_id LIMIT ?"
        values.append(limit)
        with self.db.connection() as conn:
            events = [dict(row) for row in conn.execute(sql, values)]
        for event in events:
            event["details"] = json.loads(event.pop("details_json"))
        return events
