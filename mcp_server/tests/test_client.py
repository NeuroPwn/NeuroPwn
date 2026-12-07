"""Offline tests for NeuroPwnClient integration kit (WP10)."""

from __future__ import annotations

import os
import stat as stat_mod
from pathlib import Path
from typing import Any

import pytest

from mcp_server.client import EvidenceAccessError, NeuroPwnClient
from mcp_server.core.errors import ErrorCode, Status

REPO_ROOT = Path(__file__).resolve().parents[2]
DEMO_SCOPE = REPO_ROOT / "docs" / "scope_demo.json"


@pytest.mark.anyio
async def test_client_status_paths_key_stripping_approval_and_evidence(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    storage = tmp_path / "storage"
    async with NeuroPwnClient(
        scope_file=DEMO_SCOPE,
        storage_dir=storage,
        mock=True,
    ) as client:
        # 1. Discovery + status
        tools = await client.list_tools()
        names = {t["name"] for t in tools}
        assert names == {"neuropwn_status", "run_nmap", "run_curl"}

        st = await client.status()
        assert st["engagement_id"] == "neuropwn-local-lab"
        assert st["mock"] is True

        # 2. Forbidden LLM keys must be rejected (never silently sanitized & executed)
        with caplog.at_level("WARNING"):
            r_forbidden = await client.call(
                "run_nmap",
                {
                    "target": "127.0.0.1",
                    "profile": "quick",
                    "approve": True,
                    "engagement_id": "hijack",
                },
            )
        assert r_forbidden.status == Status.INVALID_INPUT
        assert r_forbidden.error is not None and r_forbidden.error.code == ErrorCode.INVALID_INPUT
        assert "forbidden LLM control key" in caplog.text

        # Clean valid call succeeds and writes evidence
        r_ok = await client.call("run_nmap", {"target": "127.0.0.1", "profile": "quick"})
        assert r_ok.status == Status.SUCCESS
        assert r_ok.evidence_file is not None

        # Read evidence safely + verify truncation cap & untrusted flag
        ev = client.read_evidence(r_ok)
        assert ev.untrusted is True
        assert ev.truncated is False
        assert "3000" in ev.text
        ev_small = client.read_evidence(r_ok, max_bytes=10)
        assert ev_small.truncated is True
        assert len(ev_small.text.encode("utf-8")) <= 10

        # 3. Deduplicated path
        r_dup = await client.call("run_nmap", {"target": "127.0.0.1", "profile": "quick"})
        assert r_dup.status == Status.DEDUPLICATED
        assert r_dup.deduplicated_from == r_ok.execution_id

        # 4. Denied path
        r_denied = await client.call("run_nmap", {"target": "evil.example", "profile": "quick"})
        assert r_denied.status == Status.DENIED
        assert r_denied.error is not None and r_denied.error.code == ErrorCode.SCOPE_DENIED

        # 5. Invalid input path (non-stripped unknown key)
        r_bad = await client.call("run_nmap", {"target": "127.0.0.1", "raw_flags": "-A"})
        assert r_bad.status == Status.INVALID_INPUT
        assert r_bad.error is not None and r_bad.error.code == ErrorCode.INVALID_INPUT

        # 6. Approval required -> human record_approval -> retry succeeds once
        r_appr = await client.call("run_nmap", {"target": "127.0.0.1", "profile": "full_tcp"})
        assert r_appr.status == Status.APPROVAL_REQUIRED
        assert r_appr.approval is not None
        updated = client.record_approval(r_appr.approval.approval_id, by="human-reviewer")
        assert updated["state"] == "approved"

        r_full = await client.call("run_nmap", {"target": "127.0.0.1", "profile": "full_tcp"})
        assert r_full.status == Status.SUCCESS
        assert r_full.evidence_file is not None


def test_client_read_evidence_rejects_traversal_abs_backslash_and_symlinks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    storage = tmp_path / "storage"
    ev_dir = storage / "evidence" / "eng" / "exec-1"
    ev_dir.mkdir(parents=True)
    legit = ev_dir / "stdout.txt"
    legit.write_text("hello evidence", encoding="utf-8")

    client = NeuroPwnClient(scope_file=DEMO_SCOPE, storage_dir=storage, mock=True)

    # Valid read
    ok = client.read_evidence("evidence/eng/exec-1/stdout.txt")
    assert ok.text == "hello evidence"
    assert ok.untrusted is True

    # Traversal / absolute / backslash / empty all refused
    for bad in (
        "",
        "/etc/passwd",
        "../outside.txt",
        "evidence/../../outside.txt",
        r"evidence\eng\exec-1\stdout.txt",
    ):
        with pytest.raises(EvidenceAccessError):
            client.read_evidence(bad)

    # Symlink refusal (real symlink when permitted, else simulated via lstat S_IFLNK)
    outside = tmp_path / "secret.txt"
    outside.write_text("OUTSIDE", encoding="utf-8")
    link = ev_dir / "link.txt"
    try:
        os.symlink(outside, link)
    except (OSError, NotImplementedError):
        link.write_text("FAKE", encoding="utf-8")
        real_lstat = os.lstat

        class _FakeLinkStat:
            st_mode = stat_mod.S_IFLNK | 0o777

        def _fake_lstat(p: Any, *args: Any, **kwargs: Any) -> Any:
            if Path(p).name == "link.txt":
                return _FakeLinkStat()
            return real_lstat(p, *args, **kwargs)

        monkeypatch.setattr(os, "lstat", _fake_lstat)

    with pytest.raises(EvidenceAccessError):
        client.read_evidence("evidence/eng/exec-1/link.txt")


def test_client_defaults_to_live_mode(tmp_path: Path) -> None:
    """NeuroPwnClient defaults to mock=False (live Docker mode) unless opted in."""
    default_client = NeuroPwnClient(scope_file=DEMO_SCOPE, storage_dir=tmp_path / "s1")
    assert default_client.mock is False
    assert "NEUROPWN_MOCK" not in default_client._build_env()

    mock_client = NeuroPwnClient(scope_file=DEMO_SCOPE, storage_dir=tmp_path / "s2", mock=True)
    assert mock_client.mock is True
    assert mock_client._build_env().get("NEUROPWN_MOCK") == "1"
