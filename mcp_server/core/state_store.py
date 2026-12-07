"""SQLite state store for executions and out-of-band human approvals (MASTER 5.13)."""

from __future__ import annotations

import sqlite3
import threading
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from mcp_server.core.errors import Status
from mcp_server.core.models import ApprovalState, OpsecLevel

ClockFn = Callable[[], datetime]


def default_utc_clock() -> datetime:
    """Return current timezone-aware UTC datetime."""
    return datetime.now(UTC)


def format_utc_iso(dt: datetime) -> str:
    """Format a datetime as canonical UTC ISO-8601 ending in Z."""
    utc_dt = dt.astimezone(UTC) if dt.tzinfo is not None else dt.replace(tzinfo=UTC)
    if utc_dt.microsecond:
        return utc_dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_utc_iso(ts: str) -> datetime:
    """Parse canonical UTC ISO-8601 Z string into timezone-aware datetime."""
    if ts.endswith("Z"):
        ts = ts[:-1] + "+00:00"
    dt = datetime.fromisoformat(ts)
    return dt.astimezone(UTC) if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


class StateStore:
    """Thread-safe SQLite store (WAL mode) for execution history and approvals."""

    def __init__(self, path: Path | str, clock: ClockFn | None = None) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._clock: ClockFn = clock or default_utc_clock
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(
            str(self.path),
            check_same_thread=False,
            timeout=10.0,
        )
        self._conn.row_factory = sqlite3.Row
        self._init_db()

    def _init_db(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA busy_timeout=5000")
            with self._conn:
                self._conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS executions (
                        execution_id TEXT PRIMARY KEY,
                        engagement_id TEXT NOT NULL,
                        tool TEXT NOT NULL,
                        fingerprint TEXT NOT NULL,
                        status TEXT NOT NULL,
                        error_code TEXT,
                        target_key TEXT NOT NULL,
                        opsec TEXT NOT NULL,
                        started_at TEXT NOT NULL,
                        finished_at TEXT NOT NULL,
                        duration_ms INTEGER NOT NULL,
                        result_path TEXT NOT NULL
                    )
                    """
                )
                self._conn.execute(
                    """
                    CREATE INDEX IF NOT EXISTS idx_exec_dedup
                    ON executions (engagement_id, fingerprint, status, finished_at)
                    """
                )
                self._conn.execute(
                    """
                    CREATE INDEX IF NOT EXISTS idx_exec_quiet
                    ON executions (engagement_id, target_key, opsec, status)
                    """
                )
                self._conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS approvals (
                        approval_id TEXT PRIMARY KEY,
                        engagement_id TEXT NOT NULL,
                        fingerprint TEXT NOT NULL,
                        tool TEXT NOT NULL,
                        inputs_json TEXT NOT NULL,
                        state TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        expires_at TEXT NOT NULL,
                        decided_at TEXT,
                        decided_by TEXT,
                        consumed_at TEXT
                    )
                    """
                )
                self._conn.execute(
                    """
                    CREATE INDEX IF NOT EXISTS idx_appr_fp
                    ON approvals (engagement_id, fingerprint, created_at)
                    """
                )

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        with self._lock:
            self._conn.close()

    def record_execution(
        self,
        *,
        execution_id: str,
        engagement_id: str,
        tool: str,
        fingerprint: str,
        status: Status | str,
        error_code: str | None,
        target_key: str,
        opsec: OpsecLevel | str,
        started_at: str,
        finished_at: str,
        duration_ms: int,
        result_path: str,
    ) -> None:
        """Insert one execution record into state.db."""
        status_val = status.value if isinstance(status, Status) else str(status)
        opsec_val = opsec.value if isinstance(opsec, OpsecLevel) else str(opsec)
        with self._lock:
            with self._conn:
                self._conn.execute(
                    """
                    INSERT INTO executions (
                        execution_id, engagement_id, tool, fingerprint, status,
                        error_code, target_key, opsec, started_at, finished_at,
                        duration_ms, result_path
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        execution_id,
                        engagement_id,
                        tool,
                        fingerprint,
                        status_val,
                        error_code,
                        target_key,
                        opsec_val,
                        started_at,
                        finished_at,
                        duration_ms,
                        result_path,
                    ),
                )

    def find_recent_success(
        self,
        engagement_id: str,
        fingerprint: str,
        window_s: int,
    ) -> dict[str, Any] | None:
        """Return latest successful execution within window_s seconds, or None."""
        if window_s <= 0:
            return None
        now = self._clock().astimezone(UTC)
        cutoff = now - timedelta(seconds=window_s)
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT execution_id, engagement_id, tool, fingerprint, status,
                       error_code, target_key, opsec, started_at, finished_at,
                       duration_ms, result_path
                FROM executions
                WHERE engagement_id = ? AND fingerprint = ? AND status = ?
                ORDER BY finished_at DESC, rowid DESC
                LIMIT 5
                """,
                (engagement_id, fingerprint, Status.SUCCESS.value),
            ).fetchall()

        for row in rows:
            finished_dt = parse_utc_iso(str(row["finished_at"]))
            if cutoff <= finished_dt <= now:
                return dict(row)
        return None

    def has_quiet_success(self, engagement_id: str, target_key: str) -> bool:
        """Return True iff a QUIET execution succeeded for target_key in engagement."""
        with self._lock:
            row = self._conn.execute(
                """
                SELECT 1 FROM executions
                WHERE engagement_id = ? AND target_key = ? AND opsec = ? AND status = ?
                LIMIT 1
                """,
                (
                    engagement_id,
                    target_key,
                    OpsecLevel.QUIET.value,
                    Status.SUCCESS.value,
                ),
            ).fetchone()
        return row is not None

    def create_approval(
        self,
        *,
        approval_id: str,
        engagement_id: str,
        fingerprint: str,
        tool: str,
        inputs_json: str,
        ttl_seconds: int,
    ) -> dict[str, Any]:
        """Insert a new pending approval record."""
        now = self._clock().astimezone(UTC)
        created_at = format_utc_iso(now)
        expires_at = format_utc_iso(now + timedelta(seconds=ttl_seconds))
        with self._lock:
            with self._conn:
                self._conn.execute(
                    """
                    INSERT INTO approvals (
                        approval_id, engagement_id, fingerprint, tool, inputs_json,
                        state, created_at, expires_at, decided_at, decided_by, consumed_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL)
                    """,
                    (
                        approval_id,
                        engagement_id,
                        fingerprint,
                        tool,
                        inputs_json,
                        ApprovalState.PENDING.value,
                        created_at,
                        expires_at,
                    ),
                )
            row = self._conn.execute(
                "SELECT * FROM approvals WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
        if row is None:
            raise RuntimeError(f"Approval record {approval_id!r} missing after insert.")
        return dict(row)

    def get_approval(self, approval_id: str) -> dict[str, Any] | None:
        """Fetch an approval record by approval_id."""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM approvals WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def list_approvals(self, *, include_all: bool = False) -> list[dict[str, Any]]:
        """List pending unexpired approvals, or all approval records if include_all=True."""
        now = self._clock().astimezone(UTC)
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM approvals ORDER BY created_at DESC, rowid DESC"
            ).fetchall()

        records = [dict(row) for row in rows]
        if include_all:
            return records
        return [
            rec
            for rec in records
            if rec["state"] == ApprovalState.PENDING.value
            and parse_utc_iso(str(rec["expires_at"])) > now
        ]

    def find_approved_unconsumed(
        self,
        engagement_id: str,
        fingerprint: str,
    ) -> dict[str, Any] | None:
        """Return an unexpired, unconsumed approved record for (engagement, fingerprint)."""
        now = self._clock().astimezone(UTC)
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM approvals
                WHERE engagement_id = ? AND fingerprint = ?
                  AND state = ? AND consumed_at IS NULL
                ORDER BY created_at DESC, rowid DESC
                """,
                (engagement_id, fingerprint, ApprovalState.APPROVED.value),
            ).fetchall()

        for row in rows:
            if parse_utc_iso(str(row["expires_at"])) > now:
                return dict(row)
        return None

    def latest_for_fingerprint(
        self,
        engagement_id: str,
        fingerprint: str,
    ) -> dict[str, Any] | None:
        """Return the latest approval record for (engagement_id, fingerprint)."""
        with self._lock:
            row = self._conn.execute(
                """
                SELECT * FROM approvals
                WHERE engagement_id = ? AND fingerprint = ?
                ORDER BY created_at DESC, rowid DESC
                LIMIT 1
                """,
                (engagement_id, fingerprint),
            ).fetchone()
        return dict(row) if row is not None else None

    def set_state(
        self,
        approval_id: str,
        state: ApprovalState | str,
        decided_by: str,
    ) -> dict[str, Any] | None:
        """Transition a pending unexpired approval to approved or denied."""
        new_state = state.value if isinstance(state, ApprovalState) else str(state)
        if new_state not in {ApprovalState.APPROVED.value, ApprovalState.DENIED.value}:
            raise ValueError(f"Invalid decision state: {new_state!r}")

        now = self._clock().astimezone(UTC)
        now_iso = format_utc_iso(now)
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM approvals WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
            if row is None:
                return None
            if row["state"] != ApprovalState.PENDING.value:
                return None
            if parse_utc_iso(str(row["expires_at"])) <= now:
                return None
            with self._conn:
                cur = self._conn.execute(
                    """
                    UPDATE approvals
                    SET state = ?, decided_at = ?, decided_by = ?
                    WHERE approval_id = ? AND state = ?
                    """,
                    (new_state, now_iso, decided_by, approval_id, ApprovalState.PENDING.value),
                )
            if cur.rowcount != 1:
                return None
            updated = self._conn.execute(
                "SELECT * FROM approvals WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
        return dict(updated) if updated is not None else None

    def mark_consumed(self, approval_id: str) -> bool:
        """Atomically mark an approved unexpired record as consumed once."""
        now = self._clock().astimezone(UTC)
        now_iso = format_utc_iso(now)
        with self._lock:
            row = self._conn.execute(
                "SELECT state, expires_at, consumed_at FROM approvals WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
            if row is None:
                return False
            if row["state"] != ApprovalState.APPROVED.value or row["consumed_at"] is not None:
                return False
            if parse_utc_iso(str(row["expires_at"])) <= now:
                return False
            with self._conn:
                cur = self._conn.execute(
                    """
                    UPDATE approvals
                    SET consumed_at = ?
                    WHERE approval_id = ? AND state = ? AND consumed_at IS NULL
                    """,
                    (now_iso, approval_id, ApprovalState.APPROVED.value),
                )
        return cur.rowcount == 1
