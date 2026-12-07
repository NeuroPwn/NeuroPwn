"""Tests for ApprovalManager and out-of-band CLI scripts/approve.py."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

from mcp_server.core.approval_manager import ApprovalManager
from mcp_server.core.fingerprint import compute
from mcp_server.core.models import ApprovalState, ScopeConfig
from mcp_server.core.state_store import StateStore

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
APPROVE_SCRIPT = REPO_ROOT / "scripts" / "approve.py"
CONFIG_DIR = REPO_ROOT / "mcp_server" / "config"


LEGACY_SCOPE_PATH = REPO_ROOT / "mcp_server" / "tests" / "fixtures" / "scope_legacy.json"


def _scope(**overrides: object) -> ScopeConfig:
    raw = json.loads(LEGACY_SCOPE_PATH.read_text(encoding="utf-8"))
    raw.update(overrides)
    return ScopeConfig.model_validate(raw)


def test_approval_pending_reuse_approve_consume_once_and_deny(tmp_path: Path) -> None:
    now = [datetime(2026, 1, 5, 10, 0, 0, tzinfo=UTC)]
    store = StateStore(tmp_path / "state.db", clock=lambda: now[0])
    try:
        mgr = ApprovalManager(store, _scope(), clock=lambda: now[0])
        fp = compute("lab-001", "run_nmap", {"target": "127.0.0.1", "profile": "full_tcp"})

        p1 = mgr.create_pending(
            engagement_id="lab-001",
            fingerprint=fp,
            tool="run_nmap",
            inputs={"target": "127.0.0.1", "Authorization": "Bearer secret123"},
        )
        p2 = mgr.create_pending(
            engagement_id="lab-001",
            fingerprint=fp,
            tool="run_nmap",
            inputs={"target": "127.0.0.1"},
        )
        # Reuses unexpired pending record and redacts inputs
        assert p1["approval_id"] == p2["approval_id"]
        assert "secret123" not in p1["inputs_json"]
        assert mgr.find_usable("lab-001", fp) is None

        # Approve and consume once
        mgr.approve(p1["approval_id"], decided_by="aly")
        usable = mgr.find_usable("lab-001", fp)
        assert usable is not None
        assert mgr.consume(p1["approval_id"]) is True
        assert mgr.consume(p1["approval_id"]) is False
        assert mgr.find_usable("lab-001", fp) is None

        # Deny flow and expiry
        fp_deny = compute("lab-001", "run_nmap", {"target": "10.10.0.2", "profile": "full_tcp"})
        d1 = mgr.create_pending(
            engagement_id="lab-001",
            fingerprint=fp_deny,
            tool="run_nmap",
            inputs={"target": "10.10.0.2"},
        )
        mgr.deny(d1["approval_id"], decided_by="aly")
        assert mgr.denied_for("lab-001", fp_deny) is not None

        # Expiry turns denied record absent
        now[0] += timedelta(seconds=901)
        assert mgr.denied_for("lab-001", fp_deny) is None
    finally:
        store.close()


def test_approve_argument_cannot_grant_approval(tmp_path: Path) -> None:
    """Passing an approve=true-style field in inputs never grants approval."""
    store = StateStore(tmp_path / "state.db")
    try:
        mgr = ApprovalManager(store, _scope())
        fp = compute("lab-001", "burp_send_request", {"url": "http://127.0.0.1/", "approve": True})
        assert mgr.find_usable("lab-001", fp) is None
        pending = mgr.create_pending(
            engagement_id="lab-001",
            fingerprint=fp,
            tool="burp_send_request",
            inputs={"url": "http://127.0.0.1/", "approve": True},
        )
        assert pending["state"] == ApprovalState.PENDING.value
        assert mgr.find_usable("lab-001", fp) is None
    finally:
        store.close()


def test_approve_cli_subprocess_workflow(tmp_path: Path) -> None:
    storage_dir = tmp_path / "storage"
    store = StateStore(storage_dir / "state" / "state.db")
    mgr = ApprovalManager(store, _scope())
    fp = compute("lab-001", "run_nmap", {"target": "127.0.0.1"})
    rec = mgr.create_pending(
        engagement_id="lab-001",
        fingerprint=fp,
        tool="run_nmap",
        inputs={"target": "127.0.0.1", "token": "secret-val"},
    )
    appr_id = rec["approval_id"]
    store.close()

    env = os.environ.copy()
    env["NEUROPWN_STORAGE_DIR"] = str(storage_dir)
    env["NEUROPWN_CONFIG_DIR"] = str(CONFIG_DIR)
    env.pop("NEUROPWN_SCOPE_FILE", None)

    def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603
            [sys.executable, str(APPROVE_SCRIPT), *args],
            capture_output=True,
            text=True,
            env=env,
            timeout=10,
            check=False,
        )

    listed = _run_cli("list")
    assert listed.returncode == 0
    assert appr_id in listed.stdout

    shown = _run_cli("show", appr_id)
    assert shown.returncode == 0
    assert "secret-val" not in shown.stdout
    assert "[REDACTED]" in shown.stdout

    approved = _run_cli("approve", appr_id, "--by", "reviewer")
    assert approved.returncode == 0
    assert "Approved" in approved.stdout

    # Second decision must fail with non-zero exit code
    second = _run_cli("deny", appr_id, "--by", "reviewer")
    assert second.returncode != 0
    assert "already decided" in second.stdout

    # Expired record refusal
    past = datetime.now(UTC) - timedelta(seconds=1200)
    store2 = StateStore(storage_dir / "state" / "state.db", clock=lambda: past)
    mgr2 = ApprovalManager(store2, _scope(approval={"ttl_seconds": 60}), clock=lambda: past)
    exp_rec = mgr2.create_pending(
        engagement_id="lab-001",
        fingerprint="e" * 64,
        tool="run_nmap",
        inputs={"target": "127.0.0.1"},
    )
    store2.close()

    exp_res = _run_cli("approve", exp_rec["approval_id"])
    assert exp_res.returncode != 0
    assert "expired" in exp_res.stdout.lower()
