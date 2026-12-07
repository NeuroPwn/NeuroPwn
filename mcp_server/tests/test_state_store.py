"""Tests for SQLite StateStore execution tracking, approvals, and concurrency."""

from __future__ import annotations

import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path

from mcp_server.core.errors import Status
from mcp_server.core.models import ApprovalState, OpsecLevel
from mcp_server.core.state_store import StateStore, format_utc_iso


def test_state_store_executions_dedup_window_and_quiet_lookup(tmp_path: Path) -> None:
    now = [datetime(2026, 1, 5, 10, 0, 0, tzinfo=UTC)]
    store = StateStore(tmp_path / "state" / "state.db", clock=lambda: now[0])
    try:
        fp = "a" * 64
        store.record_execution(
            execution_id="exec-20260105T100000Z-11111111",
            engagement_id="lab-001",
            tool="httpx_probe",
            fingerprint=fp,
            status=Status.SUCCESS,
            error_code=None,
            target_key="juice.lab.test",
            opsec=OpsecLevel.QUIET,
            started_at=format_utc_iso(now[0]),
            finished_at=format_utc_iso(now[0]),
            duration_ms=100,
            result_path="results/lab-001/exec-20260105T100000Z-11111111.json",
        )
        assert store.has_quiet_success("lab-001", "juice.lab.test") is True
        assert store.has_quiet_success("lab-001", "other.lab.test") is False

        assert store.find_recent_success("lab-001", fp, window_s=60) is not None

        now[0] += timedelta(seconds=60)
        assert store.find_recent_success("lab-001", fp, window_s=60) is not None

        now[0] += timedelta(seconds=1)
        assert store.find_recent_success("lab-001", fp, window_s=60) is None
    finally:
        store.close()


def test_state_store_approval_lifecycle_and_atomic_consume(tmp_path: Path) -> None:
    now = [datetime(2026, 1, 5, 10, 0, 0, tzinfo=UTC)]
    store = StateStore(tmp_path / "state.db", clock=lambda: now[0])
    try:
        fp = "b" * 64
        rec = store.create_approval(
            approval_id="appr-1234abcd",
            engagement_id="lab-001",
            fingerprint=fp,
            tool="run_nmap",
            inputs_json='{"target":"127.0.0.1"}',
            ttl_seconds=300,
        )
        assert rec["state"] == ApprovalState.PENDING.value
        assert len(store.list_approvals(include_all=False)) == 1

        updated = store.set_state("appr-1234abcd", ApprovalState.APPROVED, decided_by="aly")
        assert updated is not None
        assert updated["state"] == ApprovalState.APPROVED.value

        # Cannot decide again once approved
        assert store.set_state("appr-1234abcd", ApprovalState.DENIED, decided_by="aly") is None

        found = store.find_approved_unconsumed("lab-001", fp)
        assert found is not None

        assert store.mark_consumed("appr-1234abcd") is True
        assert store.mark_consumed("appr-1234abcd") is False
        assert store.find_approved_unconsumed("lab-001", fp) is None
    finally:
        store.close()


def test_state_store_concurrent_writes_from_8_threads(tmp_path: Path) -> None:
    fixed_now = datetime(2026, 1, 5, 10, 0, 5, tzinfo=UTC)
    store = StateStore(tmp_path / "concurrent.db", clock=lambda: fixed_now)
    errors: list[Exception] = []

    def worker(idx: int) -> None:
        try:
            for step in range(5):
                exec_id = f"exec-20260105T100000Z-{idx:04x}{step:04x}"
                store.record_execution(
                    execution_id=exec_id,
                    engagement_id="lab-001",
                    tool="run_nmap",
                    fingerprint=f"{idx:064x}",
                    status=Status.SUCCESS,
                    error_code=None,
                    target_key="127.0.0.1",
                    opsec=OpsecLevel.MODERATE,
                    started_at="2026-01-05T10:00:00Z",
                    finished_at="2026-01-05T10:00:01Z",
                    duration_ms=10,
                    result_path=f"results/lab-001/{exec_id}.json",
                )
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    try:
        threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert errors == []
        for idx in range(8):
            assert store.find_recent_success("lab-001", f"{idx:064x}", 3600) is not None
    finally:
        store.close()
